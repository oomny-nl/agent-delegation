"""A2A server of the policy checker, behind the same token check as the case API.

The Agent Card is public. Every other request needs a 60-second token with the policy checker as
its only receiver (`aud`), the assistant as actor (`act`), the scope `policy:check` and a DPoP proof
for exactly this URL. Token and proof are single use.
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
    """ASGI middleware for the A2A endpoint.

    Args:
        app: The A2A app.
        check: Token check with the policy checker as receiver.
        storage: Single use of tokens and DPoP proofs.
        url: Canonical URL of the endpoint; the DPoP proof must be made for it.
    """

    def __init__(self, app: ASGIApp, check: TokenCheck, storage: Storage, url: str) -> None:
        self.app = app
        self.check = check
        self.storage = storage
        self.url = url

    def _verify(self, scope: Scope) -> dict[str, Any]:
        header = headers(scope["headers"])
        checked = self.check.agent_token(
            header.get("authorization", ""), header.get("dpop"), scope["method"], self.url
        )
        proof, claims = checked.proof, checked.claims
        if proof is None or not self.storage.reserve_dpop_proof(
            proof.jkt, proof.jti, proof.iat + 120
        ):
            raise TokenError("DPoP proof was already used", code="invalid_dpop_proof")
        if CHECK_SCOPE not in checked.scopes:
            raise TokenError(
                f"scope {CHECK_SCOPE} required",
                code="insufficient_scope",
                status=403,
                claims=claims,
            )
        if not self.storage.reserve_token(claims):
            raise TokenError("token was already used", claims=claims)
        return claims

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle an ASGI request; only the card and the health check pass without a token."""
        if scope["type"] != "http" or scope["path"] != urlsplit(self.url).path:
            await self.app(scope, receive, send)
            return
        try:
            claims = await anyio.to_thread.run_sync(self._verify, scope)
        except TokenError as error:
            log.warning("denied: %s (agent %s)", error.reason, actor(error.claims))
            required = CHECK_SCOPE if error.code == "insufficient_scope" else None
            reply = JSONResponse(
                {"error": error.code, "error_description": error.reason},
                status_code=error.status,
                headers={"WWW-Authenticate": challenge("DPoP", error, None, required)},
            )
            await reply(scope, receive, send)
            return
        log.info("accepted: agent %s, token %s", actor(claims), claims["jti"])
        scope.setdefault("state", {})["agent_claims"] = claims
        await self.app(scope, receive, send)


class ClaimsContext(DefaultServerCallContextBuilder):
    """Passes the checked claims to the agent, but not the tokens from the headers."""

    def build(self, request: Request) -> ServerCallContext:
        """Build the A2A context from a request the gateway has already checked."""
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
    """The full ASGI app: Agent Card and A2A endpoint behind the gateway."""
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
    """Start the policy checker (in the container on port 8001)."""
    logging.basicConfig(level=logging.INFO, format="%(name)s %(message)s")
    # The SDK logs the whole card and httpx2 every request; that is only noise here.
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
