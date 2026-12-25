"""De dossierassistent schakelt de beleidstoetser in, via A2A 1.0 (`a2a-sdk`).

Elke stap heeft een eigen token van 60 seconden met één ontvanger:

1. Aanmelden bij de dossier-API (`hand_over_case`, scope `case:handover`). De API weigert dat als de
   medewerker doorgeven niet heeft toegestaan, en onthoudt wie aan wie doorgaf.
2. De A2A-aanroep zelf: een token met alleen de beleidstoetser in `aud` en de scope `policy:check`.
3. Lezen doet de beleidstoetser met een eigen token. Daarvoor reist het subject token mee dat de
   medewerker voor hém goedkeurde; de assistent kan het niet inwisselen.

Het token van de assistent doorgeven heeft geen zin: het is gebonden aan zijn DPoP-sleutel, en
Keycloak 26.8.3 weigert een gedelegeerd token als invoer voor een nieuwe exchange.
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
    """Zet het token en een DPoP-bewijs op de ene aanroep van de tweede agent.

    De Agent Card is openbaar en krijgt geen token mee. Het token gaat alleen naar `url`, ook als
    een kaart iets anders zou zeggen.
    """

    def __init__(self, broker: Broker, token: DelegatedToken, url: str) -> None:
        self.broker = broker
        self.token = token
        self.url = url
        self.denial: str | None = None

    def auth_flow(self, request: httpx2.Request) -> Generator[httpx2.Request, httpx2.Response]:
        """Voeg token en bewijs toe als dit het A2A-endpoint is."""
        if request.method == "POST" and str(request.url) == self.url:
            value = self.token.value
            request.headers["Authorization"] = f"DPoP {value}"
            request.headers["DPoP"] = self.broker.dpop.evidence("POST", self.url, value)
        reply = yield request
        if reply.status_code in (401, 403):
            self.denial = reply.headers.get("www-authenticate", "")


def _list_of(value: Any, kind: type) -> bool:
    return isinstance(value, list) and all(isinstance(v, kind) for v in value)


def _outcome(reply: StreamResponse | None) -> dict[str, Any]:
    """De uitkomst uit het A2A-antwoord.

    De tweede agent is niet vertrouwd: een antwoord met een andere vorm is een fout.
    """
    if reply is None or not reply.HasField("message"):
        return {"error": "antwoord van de beleidstoetser zonder bericht"}
    data = next(iter(get_data_parts(reply.message.parts)), None)
    if not isinstance(data, dict) or not _list_of(data.get("steps", []), dict):
        return {"error": "antwoord van de beleidstoetser heeft een onbekende vorm"}
    if "error" not in data and not _list_of(data.get("missing"), str):
        return {"error": "antwoord van de beleidstoetser zonder lijst van ontbrekende stukken"}
    return data


async def send_check(
    cfg: Settings, auth: CallAuth, case_id: str, subject_token: str
) -> dict[str, Any]:
    """Vraag de beleidstoetser via A2A om één dossier te toetsen.

    Args:
        cfg: Instellingen; `checker_url` is het enige toegestane endpoint.
        auth: Het token voor deze ene aanroep.
        case_id: Dossiernummer.
        subject_token: Token van de medewerker met `may_act` voor de beleidstoetser.

    Returns:
        De uitkomst van de toets, of `error` met de reden.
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
                return {"error": "Agent Card noemt een ander endpoint dan afgesproken"}
            client = ClientFactory(ClientConfig(streaming=False, httpx_client=http)).create(card)
            async for event in client.send_message(
                SendMessageRequest(message=message), context=context
            ):
                reply = event
    except A2AError as error:
        if auth.denial is None:
            return {"error": f"ERROR bij de beleidstoetser (geen weigering): {error}"}
        found = re.search(r'error_description="([^"]*)"', auth.denial)
        return {"error": f"DENIED door de beleidstoetser: {found.group(1) if found else ''}"}
    return _outcome(reply)


def policy_checker_tool(cfg: Settings, subject_token: str | None) -> AgentTool:
    """Maak de tool `ask_policy_checker` voor de assistent.

    Args:
        cfg: Instellingen.
        subject_token: Token van de medewerker voor de beleidstoetser, of None als zij doorgeven
            niet heeft toegestaan. De assistent mag het dan vragen; de dossier-API weigert.

    Returns:
        De tool; het model ziet alleen het dossiernummer en de uitkomst, nooit een token.
    """

    async def ask(tools: ToolClient, arguments: dict[str, Any]) -> tuple[bool, str]:
        case_id = str(arguments.get("case_id", ""))
        handed = await tools.execute("hand_over_case", {"case_id": case_id})
        if handed.status == "error":
            return False, str(handed.content)
        if subject_token is None:
            return False, "geen toestemming van de medewerker voor de beleidstoetser"
        try:
            token = tools.broker.delegated(tools.subject_token, CHECK_SCOPE, cfg.checker_id)
        except DelegationDenied as error:
            tools.observer({"kind": "keycloak_denies", "scope": CHECK_SCOPE, "error": str(error)})
            return False, f"DENIED door Keycloak: {error}"
        tools.observer({"kind": "token", "scope": token.scope, "jti": token.jti})
        auth = CallAuth(tools.broker, token, cfg.checker_url)
        outcome = await send_check(cfg, auth, case_id, subject_token)
        for step in outcome.pop("steps", []):
            tools.observer({**step, "actor": cfg.checker_id})
        if "error" in outcome:
            return False, str(outcome["error"])
        return True, json.dumps(outcome, ensure_ascii=False)

    return ask
