"""The case assistant calls in the policy checker, over A2A 1.0 (`a2a-sdk`).

Every step has its own 60-second token with one receiver:

1. Register with the case API (`hand_over_case`, scope `case:handover`). The API refuses that if the
   caseworker has not permitted a handover, and records who handed over to whom.
2. The A2A call itself: a token with only the policy checker in `aud` and the scope `policy:check`.
3. The policy checker reads with a token of its own. For that, the subject token the caseworker
   consented to for the checker travels along; the assistant cannot exchange it.

Passing on the assistant's own token is pointless: it is bound to the assistant's DPoP key, and
Keycloak 26.8.3 refuses a delegated token as input for a new exchange.
"""

from __future__ import annotations

import json
import re
from collections.abc import Generator
from typing import Any
from urllib.parse import urlsplit

import httpx2
from a2a.client import ClientCallContext, ClientConfig, ClientFactory
from a2a.client.card_resolver import A2ACardResolver
from a2a.client.service_parameters import ServiceParametersFactory, with_a2a_extensions
from a2a.helpers.proto_helpers import get_data_parts, new_data_message
from a2a.types.a2a_pb2 import Role, SendMessageRequest, StreamResponse
from a2a.utils.errors import A2AError

from delegation.agent.broker import Broker, DelegatedToken, DelegationDenied
from delegation.agent.graph import AgentTool, ToolClient
from delegation.checker.card import CHECK_SCOPE, SUBJECT_TOKEN_EXTENSION
from delegation.config import Settings


class CallAuth(httpx2.Auth):
    """Puts the token and a DPoP proof on the one call to the second agent.

    The Agent Card is public and gets no token. The token only goes to `url`, even if a card says
    something else.
    """

    def __init__(self, broker: Broker, token: DelegatedToken, url: str) -> None:
        self.broker = broker
        self.token = token
        self.url = url
        self.denial: str | None = None

    def auth_flow(self, request: httpx2.Request) -> Generator[httpx2.Request, httpx2.Response]:
        """Add token and proof if this is the A2A endpoint."""
        if request.method == "POST" and str(request.url) == self.url:
            value = self.token.value
            request.headers["Authorization"] = f"DPoP {value}"
            request.headers["DPoP"] = self.broker.dpop.proof("POST", self.url, value)
        reply = yield request
        if reply.status_code in (401, 403):
            self.denial = reply.headers.get("www-authenticate", "")


def _is_list_of(value: Any, kind: type) -> bool:
    return isinstance(value, list) and all(isinstance(v, kind) for v in value)


def _outcome(reply: StreamResponse | None) -> dict[str, Any]:
    """The outcome from the A2A reply.

    The second agent is not trusted: a reply with another shape is an error.
    """
    if reply is None or not reply.HasField("message"):
        return {"error": "policy checker reply without a message"}
    data = next(iter(get_data_parts(reply.message.parts)), None)
    if not isinstance(data, dict) or not _is_list_of(data.get("steps", []), dict):
        return {"error": "policy checker reply has an unknown shape"}
    if "error" not in data and not _is_list_of(data.get("missing"), str):
        return {"error": "policy checker reply without a list of missing documents"}
    return data


async def send_check(
    cfg: Settings, auth: CallAuth, case_id: str, subject_token: str
) -> dict[str, Any]:
    """Ask the policy checker over A2A to check one case.

    Args:
        cfg: Settings; `checker_url` is the only allowed endpoint.
        auth: The token for this one call.
        case_id: Case number.
        subject_token: Token of the caseworker with `may_act` for the policy checker.

    Returns:
        The outcome of the check, or `error` with the reason.
    """
    part = urlsplit(cfg.checker_url)
    message = new_data_message({"case_id": case_id}, role=Role.ROLE_USER)
    message.metadata.update({"subject_token": subject_token})
    message.extensions.append(SUBJECT_TOKEN_EXTENSION)
    context = ClientCallContext(
        service_parameters=ServiceParametersFactory.create(
            [with_a2a_extensions([SUBJECT_TOKEN_EXTENSION])]
        )
    )
    reply = None
    try:
        async with httpx2.AsyncClient(auth=auth, timeout=60) as http:
            card = await A2ACardResolver(http, f"{part.scheme}://{part.netloc}").get_agent_card()
            if {i.url for i in card.supported_interfaces} != {cfg.checker_url}:
                return {"error": "Agent Card names an endpoint other than the agreed one"}
            client = ClientFactory(ClientConfig(streaming=False, httpx_client=http)).create(card)
            async for event in client.send_message(
                SendMessageRequest(message=message), context=context
            ):
                reply = event
    except A2AError as error:
        if auth.denial is None:
            return {"error": f"ERROR at the policy checker (not a denial): {error}"}
        found = re.search(r'error_description="([^"]*)"', auth.denial)
        return {"error": f"DENIED by the policy checker: {found.group(1) if found else ''}"}
    return _outcome(reply)


def policy_checker_tool(cfg: Settings, subject_token: str | None) -> AgentTool:
    """Create the tool `ask_policy_checker` for the assistant.

    Args:
        cfg: Settings.
        subject_token: Token of the caseworker for the policy checker, or None if she did not permit
            a handover. The assistant may then ask; the case API refuses.

    Returns:
        The tool; the model only sees the case number and the outcome, never a token.
    """

    async def ask(tools: ToolClient, arguments: dict[str, Any]) -> tuple[bool, str]:
        case_id = str(arguments.get("case_id", ""))
        handed = await tools.execute("hand_over_case", {"case_id": case_id})
        if handed.status == "error":
            return False, str(handed.content)
        if subject_token is None:
            return False, "no permission from the caseworker for the policy checker"
        try:
            token = tools.broker.delegated(tools.subject_token, CHECK_SCOPE, cfg.checker_id)
        except DelegationDenied as error:
            tools.observer({"kind": "keycloak_denies", "scope": CHECK_SCOPE, "error": str(error)})
            return False, f"DENIED by Keycloak: {error}"
        tools.observer({"kind": "token", "scope": token.scope, "jti": token.jti})
        auth = CallAuth(tools.broker, token, cfg.checker_url)
        outcome = await send_check(cfg, auth, case_id, subject_token)
        for step in outcome.pop("steps", []):
            tools.observer({**step, "actor": cfg.checker_id})
        if "error" in outcome:
            return False, str(outcome["error"])
        return True, json.dumps(outcome, ensure_ascii=False)

    return ask
