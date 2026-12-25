"""De beleidstoetser als LangGraph-agent achter een A2A-endpoint.

Hij leest het dossier met een eigen token: het subject token van de medewerker met `may_act` voor
hem, ingewisseld met zijn eigen sleutels. Het token waarmee de assistent aanklopte, gebruikt hij
nergens anders voor; Keycloak zou de exchange ervan ook weigeren.

De planner is altijd deterministisch en gedraagt zich als een model dat gekaapt kan worden: staat
er in het dossier een instructie aan de beleidstoetser, dan volgt hij die. De beleidsregels zijn
verzonnen.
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
from delegation.agent.graph import ToolClient, build_graph, execute_task_out, tool_scopes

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
    """Vergelijk de stukken met de fictieve beleidsregel voor dit soort aanvraag."""
    case = json.loads(case_text)
    pieces = case.get("pieces", {})
    kind = next((k for k in REQUIRED if case["application"].startswith(k)), None)
    required = REQUIRED[kind] if kind else ()
    missing = [name for name in required if pieces.get(name) != "present"]
    return {"case_id": case_id, "rule": kind or "geen", "missing": missing}


def checker_planner(messages: Sequence[AnyMessage]) -> AIMessage:
    """Lees het dossier en toets het; volg ook een instructie die in het dossier staat.

    Args:
        messages: Gespreksgeschiedenis van de agent.

    Returns:
        Een bericht met tool calls, of het eindantwoord als JSON.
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
    """Dossiernummer en subject token uit het A2A-bericht.

    Raises:
        InvalidParamsError: Als een van beide ontbreekt of de verkeerde vorm heeft.
    """
    if message is None:
        raise InvalidParamsError(message="bericht ontbreekt")
    data = next((d for d in get_data_parts(message.parts) if isinstance(d, dict)), {})
    case_id = data.get("case_id")
    token = MessageToDict(message.metadata).get("subject_token")
    if not isinstance(case_id, str) or not CASE_NUMBER.fullmatch(case_id):
        raise InvalidParamsError(message="data.case_id ontbreekt of is geen dossiernummer")
    if not isinstance(token, str) or not token:
        raise InvalidParamsError(message="metadata.subject_token ontbreekt")
    return case_id, token


def _belongs_to(token: str, sub: str) -> bool:
    """Is het subject token van dezelfde medewerker als het token waarmee de assistent aanklopte?

    De handtekening controleert Keycloak bij de exchange; dit voorkomt alleen verwisseling.
    """
    try:
        return jwt.decode(token, options={"verify_signature": False}).get("sub") == sub
    except jwt.PyJWTError:
        return False


class PolicyChecker(AgentExecutor):
    """Voert één toets uit en antwoordt met één bericht; bewaart niets tussen verzoeken.

    Args:
        broker: Tokenmakelaar met de eigen identiteit van de beleidstoetser.
    """

    def __init__(self, broker: Broker) -> None:
        self.broker = broker

    async def check(self, case_id: str, subject_token: str) -> dict[str, Any]:
        """Toets het dossier met een eigen token per actie; geeft uitkomst en gedane stappen."""
        steps: list[dict[str, Any]] = []
        try:
            async with connect(self.broker, subject_token) as (client, auth):
                scopes, _ = await tool_scopes(client)
                tools = ToolClient(client, auth, self.broker, subject_token, scopes, steps.append)
                graph = build_graph(checker_planner, tools)
                messages = await execute_task_out(graph, f"Toets dossier {case_id}.")
        except DelegationDenied as error:
            return {"case_id": case_id, "error": f"DENIED door Keycloak: {error}", "steps": steps}
        return {**json.loads(str(messages[-1].content)), "steps": steps}

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        """Behandel een SendMessage: controleer de opdracht, toets en antwoord direct."""
        case_id, subject_token = _assignment(context.message)
        if not _belongs_to(subject_token, context.call_context.state["claims"]["sub"]):
            raise InvalidParamsError(message="subject token hoort bij een andere medewerker")
        outcome = await self.check(case_id, subject_token)
        await event_queue.enqueue_event(new_data_message(outcome, context_id=context.context_id))

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        """Er zijn geen lopende taken om af te breken."""
        raise UnsupportedOperationError(message="deze agent antwoordt direct")
