"""A2A-server van de beleidstoetser, achter dezelfde tokencontrole als de dossier-API.

De Agent Card is openbaar. Elk ander verzoek vraagt een token van 60 seconden met de beleidstoetser
als enige ontvanger (`aud`), de assistent als actor (`act`), de scope `policy:check` en een
DPoP-bewijs voor precies deze URL. Token en bewijs zijn eenmalig.
"""

from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlsplit

import anyio
import uvicorn
from a2a.server.agent_execution import AgentExecutor
from a2a.server.context import ServerCallContext
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.routes.common import DefaultServerCallContextBuilder
from a2a.server.tasks import InMemoryTaskStore
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route
from starlette.types import ASGIApp, Receive, Scope, Send

from delegation.agent.broker import Broker, discover
from delegation.checker.agent import PolicyChecker
from delegation.checker.card import CHECK_SCOPE, agent_card
from delegation.config import Settings
from delegation.lab_secrets import CHECKER_KID, LabSecrets
from delegation.server.gateway import challenge, headers
from delegation.server.storage import Storage
from delegation.server.tokens import Receiver, TokenCheck, TokenError, actor

log = logging.getLogger("policy-checker")


class CheckerGateway:
    """ASGI-middleware voor het A2A-endpoint.

    Args:
        app: De A2A-app.
        check: Tokencontrole met de beleidstoetser als ontvanger.
        storage: Eenmaligheid van tokens en DPoP-bewijzen.
        url: Canonieke URL van het endpoint; het DPoP-bewijs moet daarvoor gemaakt zijn.
    """

    def __init__(self, app: ASGIApp, check: TokenCheck, storage: Storage, url: str) -> None:
        self.app = app
        self.check = check
        self.storage = storage
        self.url = url

    def _verify(self, scope: Scope) -> dict[str, Any]:
        head = headers(scope["headers"])
        checked = self.check.agent_token(
            head.get("authorization", ""), head.get("dpop"), scope["method"], self.url
        )
        evidence, claims = checked.evidence, checked.claims
        if evidence is None or not self.storage.dpop_evidence_single_use(
            evidence.jkt, evidence.jti, evidence.iat + 120
        ):
            raise TokenError("DPoP-bewijs is al eerder gebruikt", code="invalid_dpop_proof")
        if CHECK_SCOPE not in checked.scopes:
            raise TokenError(
                f"scope {CHECK_SCOPE} vereist", code="insufficient_scope", status=403, claims=claims
            )
        if not self.storage.token_single_use(claims):
            raise TokenError("token is al eerder gebruikt", claims=claims)
        return claims

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Verwerk een ASGI-verzoek; alleen kaart en health gaan zonder token door."""
        if scope["type"] != "http" or scope["path"] != urlsplit(self.url).path:
            await self.app(scope, receive, send)
            return
        try:
            claims = await anyio.to_thread.run_sync(self._verify, scope)
        except TokenError as error:
            log.warning("geweigerd: %s (agent %s)", error.reason, actor(error.claims))
            required = CHECK_SCOPE if error.code == "insufficient_scope" else None
            reply = JSONResponse(
                {"error": error.code, "error_description": error.reason},
                status_code=error.status,
                headers={"WWW-Authenticate": challenge("DPoP", error, None, required)},
            )
            await reply(scope, receive, send)
            return
        log.info("aangenomen: agent %s, token %s", actor(claims), claims["jti"])
        scope.setdefault("state", {})["agent_claims"] = claims
        await self.app(scope, receive, send)


class ClaimsContext(DefaultServerCallContextBuilder):
    """Geeft de gecontroleerde claims door aan de agent, en de tokens uit de headers niet."""

    def build(self, request: Request) -> ServerCallContext:
        """Bouw de A2A-context uit een verzoek dat de poort al heeft gecontroleerd."""
        context = super().build(request)
        for name in ("authorization", "dpop"):
            context.state["headers"].pop(name, None)
        context.state["claims"] = request.scope["state"]["agent_claims"]
        return context


async def _health(_: Request) -> Response:
    return JSONResponse({"status": "ok"})


def create_app(
    cfg: Settings, executor: AgentExecutor, check: TokenCheck, storage: Storage
) -> CheckerGateway:
    """De volledige ASGI-app: Agent Card en A2A-endpoint achter de poort."""
    card = agent_card(cfg)
    handler = DefaultRequestHandler(
        executor, InMemoryTaskStore(), card, validate_required_extensions=True
    )
    path = urlsplit(cfg.checker_url).path
    routes = [
        *create_agent_card_routes(card),
        *create_jsonrpc_routes(handler, path, context_builder=ClaimsContext()),
        Route("/health", _health, methods=["GET"]),
    ]
    return CheckerGateway(Starlette(routes=routes), check, storage, cfg.checker_url)


def main() -> None:
    """Start de beleidstoetser (in de container op poort 8001)."""
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    # De SDK logt de hele kaart en httpx2 elk verzoek; dat is hier alleen ruis.
    logging.getLogger("httpx2").setLevel(logging.WARNING)
    cfg = Settings.from_environment()
    lab_secrets = LabSecrets(cfg.lab_secrets_dir)
    broker = Broker(
        cfg.checker_id,
        lab_secrets.checker_client_key(),
        lab_secrets.checker_dpop(),
        discover(cfg.resource_url),
        CHECKER_KID,
    )
    receiver = Receiver(cfg.checker_id, frozenset({cfg.agent_id}), broker.credentials)
    app = create_app(
        cfg,
        PolicyChecker(broker),
        TokenCheck(cfg, "", receiver),
        Storage(cfg.db_path, cfg.max_skew),
    )
    uvicorn.run(app, host="0.0.0.0", port=8001, log_level="info")  # noqa: S104
