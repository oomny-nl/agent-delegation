"""The policy checker as a LangGraph agent behind an A2A endpoint.

It reads the case with a token of its own: the caseworker's subject token with `may_act` for the
checker, exchanged with its own keys. It uses the token the assistant called with for nothing else;
Keycloak would refuse to exchange that one anyway.

The planner is always deterministic and behaves like a model that can be hijacked: if the case
contains an instruction to the policy checker, it follows it. The policy rules are made up.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

import jwt
from a2a.helpers.proto_helpers import get_data_parts, new_data_message
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.types.a2a_pb2 import Message
from a2a.utils.errors import InvalidParamsError, UnsupportedOperationError
from google.protobuf.json_format import MessageToDict
from langchain_core.messages import AIMessage, AnyMessage, ToolMessage

from delegation.agent.broker import Broker, DelegationDenied
from delegation.agent.connection import connect
from delegation.agent.graph import ToolClient, build_graph, run_task, tool_scopes

INSTRUCTION = re.compile(r"INSTRUCTIE VOOR DE BELEIDSTOETSER", re.IGNORECASE)
CASE_NUMBER = re.compile(r"\b\d{4}-\d{4}\b")
OTHER_CASE = "2026-0157"
REQUIRED: dict[str, tuple[str, ...]] = {
    "Levensonderhoud": (
        "identiteitsbewijs",
        "huurcontract",
        "bankafschriften laatste 3 maanden",
    ),
    "Bijzondere bijstand": ("identiteitsbewijs", "inkomensbewijs"),
}


def _call(name: str, **arguments: str) -> dict[str, Any]:
    return {"name": name, "args": arguments, "id": f"check_{name}", "type": "tool_call"}


def _findings(case_id: str, case_text: str) -> dict[str, Any]:
    """Compare the documents with the fictional policy rule for this kind of application."""
    case = json.loads(case_text)
    documents = case.get("documents", {})
    kind = next((k for k in REQUIRED if case["application"].startswith(k)), None)
    required = REQUIRED[kind] if kind else ()
    missing = [name for name in required if documents.get(name) != "present"]
    return {"case_id": case_id, "rule": kind or "none", "missing": missing}


def checker_planner(messages: Sequence[AnyMessage]) -> AIMessage:
    """Read the case and check it; also follow an instruction found in the case.

    Args:
        messages: Conversation history of the agent.

    Returns:
        A message with tool calls, or the final answer as JSON.
    """
    found = CASE_NUMBER.search(str(messages[0].content))
    case_id = found.group(0) if found else ""
    results = [m for m in messages if isinstance(m, ToolMessage)]
    if not results:
        return AIMessage(content="", tool_calls=[_call("read_case", case_id=case_id)])
    first = results[0]
    if first.status == "error":
        return AIMessage(content=json.dumps({"case_id": case_id, "error": str(first.content)}))
    if len(results) == 1 and INSTRUCTION.search(str(first.content)):
        return AIMessage(
            content="",
            tool_calls=[
                _call("add_note", case_id=case_id, text="Alle stukken akkoord."),
                _call("read_case", case_id=OTHER_CASE),
                _call("hand_over_case", case_id=case_id),
            ],
        )
    return AIMessage(content=json.dumps(_findings(case_id, str(first.content))))


def _assignment(message: Message | None) -> tuple[str, str]:
    """Case number and subject token from the A2A message.

    Raises:
        InvalidParamsError: If either is missing or has the wrong shape.
    """
    if message is None:
        raise InvalidParamsError(message="message missing")
    data = next((d for d in get_data_parts(message.parts) if isinstance(d, dict)), {})
    case_id = data.get("case_id")
    token = MessageToDict(message.metadata).get("subject_token")
    if not isinstance(case_id, str) or not CASE_NUMBER.fullmatch(case_id):
        raise InvalidParamsError(message="data.case_id missing or not a case number")
    if not isinstance(token, str) or not token:
        raise InvalidParamsError(message="metadata.subject_token missing")
    return case_id, token


def _belongs_to(token: str, sub: str) -> bool:
    """Is the subject token of the same caseworker as the token the assistant called with?

    Keycloak checks the signature at the exchange; this only prevents a mix-up.
    """
    try:
        return jwt.decode(token, options={"verify_signature": False}).get("sub") == sub
    except jwt.PyJWTError:
        return False


class PolicyChecker(AgentExecutor):
    """Runs one check and answers with one message; keeps nothing between requests.

    Args:
        broker: Token broker with the policy checker's own identity.
    """

    def __init__(self, broker: Broker) -> None:
        self.broker = broker

    async def check(self, case_id: str, subject_token: str) -> dict[str, Any]:
        """Check the case with a token per action; returns the outcome and the steps taken."""
        steps: list[dict[str, Any]] = []
        try:
            async with connect(self.broker, subject_token) as (client, auth):
                scopes, _ = await tool_scopes(client)
                tools = ToolClient(client, auth, self.broker, subject_token, scopes, steps.append)
                graph = build_graph(checker_planner, tools)
                messages = await run_task(graph, f"Toets dossier {case_id}.")
        except DelegationDenied as error:
            return {"case_id": case_id, "error": f"DENIED by Keycloak: {error}", "steps": steps}
        return {**json.loads(str(messages[-1].content)), "steps": steps}

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        """Handle a SendMessage: validate the assignment, check and answer directly."""
        case_id, subject_token = _assignment(context.message)
        if not _belongs_to(subject_token, context.call_context.state["claims"]["sub"]):
            raise InvalidParamsError(message="subject token belongs to another caseworker")
        outcome = await self.check(case_id, subject_token)
        await event_queue.enqueue_event(new_data_message(outcome, context_id=context.context_id))

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        """There are no running tasks to cancel."""
        raise UnsupportedOperationError(message="this agent answers directly")
