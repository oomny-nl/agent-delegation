"""ASGI-poort voor het MCP-endpoint: tokencontrole per HTTP-verzoek.

Elk verzoek naar `/mcp` (ook `initialize` en `tools/list`) vraagt een geldig, actief,
DPoP-bound token van een toegelaten agent. Bij `tools/call` controleert de poort ook of het token
de scope van die tool heeft (`403 insufficient_scope`). Daarna kent de tool zelf twee atomaire
stappen: mandaatcontrole plus reservering van het token in één transactie, en vervolgens de
wijziging plus haar auditrecord in één transactie.

Het DPoP-bewijs wordt vergeleken met de URI van het ontvangen verzoek (schema, `Host` en pad), niet
met een vaste URL. Een verzoek mag maar één `Authorization`- en één `DPoP`-header hebben.
"""

from __future__ import annotations

import json
import unicodedata
from collections.abc import Callable
from typing import Any

import anyio
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from delegation.server.storage import Storage
from delegation.server.tokens import TokenCheck, TokenError, actor

DPOP_ALGS = "ES256"


def _header_text(text: str) -> str:
    """Tekst binnen de tekenset van `error_description` (RFC 6750 §3): ASCII zonder `"` en `\\`.

    Accenten vallen weg ("één" wordt "een"); de JSON-body houdt de volledige tekst.
    """
    ascii_text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    return "".join(t for t in ascii_text.replace('"', "'") if " " <= t <= "~" and t != "\\")


def challenge(
    schema: str, error: TokenError, metadata_url: str | None, scope: str | None = None
) -> str:
    """Bouw een WWW-Authenticate-waarde (RFC 6750 §3, RFC 9449 §7.1, RFC 9728 §5.1)."""
    description = _header_text(error.reason)
    parts = [f'error="{error.code}"', f'error_description="{description}"']
    if schema == "DPoP":
        parts.insert(0, f'algs="{DPOP_ALGS}"')
    if scope:
        parts.append(f'scope="{scope}"')
    if metadata_url:
        parts.append(f'resource_metadata="{metadata_url}"')
    return f"{schema} " + ", ".join(parts)


MAX_BODY = 64 * 1024


class TooLarge(Exception):
    """Verzoek groter dan MAX_BODY."""


async def read_body(receive: Receive) -> bytes:
    """Lees de volledige body; `TeGroot` boven MAX_BODY."""
    parts: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        part = message.get("body", b"")
        size += len(part)
        if size > MAX_BODY:
            raise TooLarge
        parts.append(part)
        if not message.get("more_body"):
            return b"".join(parts)


SINGLE = {
    "authorization": ("invalid_request", 400),
    "dpop": ("invalid_dpop_proof", 401),  # RFC 9449 §4.3 punt 1
}


def headers(raw: list[tuple[bytes, bytes]]) -> dict[str, str]:
    """ASGI-headers als dict, met een harde eis op enkelvoudige authenticatieheaders.

    Header-bytes worden als latin-1 gelezen (zoals HTTP ze definieert), zodat willekeurige bytes
    nooit tot een serverfout leiden; een ongeldig token of bewijs faalt daarna in de controle.

    Raises:
        TokenFout: Als `Authorization` of `DPoP` meer dan één keer voorkomt.
    """
    outcome: dict[str, str] = {}
    for name_raw, value_raw in raw:
        name = name_raw.decode("latin-1").lower()
        if name in outcome and name in SINGLE:
            code, status = SINGLE[name]
            raise TokenError(f"header {name} komt meer dan één keer voor", code, status)
        outcome[name] = value_raw.decode("latin-1")
    return outcome


def received_uri(scope: Scope, head: dict[str, str]) -> str:
    """URI van het ontvangen verzoek zonder query: schema, `Host` en pad."""
    return f"{scope['scheme']}://{head.get('host', '')}{scope['path']}"


def _tool_call(body: bytes) -> tuple[str | None, str | None]:
    """Toolnaam en dossier uit een JSON-RPC `tools/call`, anders (None, None)."""
    try:
        request = json.loads(body)
    except ValueError:
        return None, None
    if not isinstance(request, dict) or request.get("method") != "tools/call":
        return None, None
    params = request.get("params")
    if not isinstance(params, dict):
        return "(invalid)", None
    arguments = params.get("arguments")
    case_id = arguments.get("case_id") if isinstance(arguments, dict) else None
    return str(params.get("name")), str(case_id) if case_id else None


class AgentGateway:
    """ASGI-middleware die `/mcp` afschermt.

    Args:
        app: De MCP-app.
        controle: Tokencontrole.
        opslag: Opslag voor eenmalige DPoP-bewijzen en audit.
        toolscopes: Toolnaam naar vereiste scope.
        metadata_url: URL van de Protected Resource Metadata.
    """

    def __init__(
        self,
        app: ASGIApp,
        check: Callable[[], TokenCheck],
        storage: Callable[[], Storage],
        tool_scopes: dict[str, str],
        metadata_url: str,
    ) -> None:
        self.app = app
        self.check = check
        self.storage = storage
        self.tool_scopes = tool_scopes
        self.metadata_url = metadata_url

    async def _deny(self, send: Send, error: TokenError, scope: str | None = None) -> None:
        head = challenge("DPoP", error, self.metadata_url, scope)
        body = json.dumps({"error": error.code, "error_description": error.reason}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": error.status,
                "headers": [
                    (b"www-authenticate", head.encode()),
                    (b"content-type", b"application/json"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    def _verify(self, scope: Scope, tool: str | None) -> dict[str, Any]:
        head = headers(scope["headers"])
        checked = self.check().agent_token(
            head.get("authorization", ""),
            head.get("dpop"),
            scope["method"],
            received_uri(scope, head),
        )
        evidence = checked.evidence
        claims = checked.claims
        if evidence is None or not self.storage().dpop_evidence_single_use(
            evidence.jkt, evidence.jti, evidence.iat + 120
        ):
            raise TokenError(
                "DPoP-bewijs is al eerder gebruikt", code="invalid_dpop_proof", claims=claims
            )
        if tool is not None:
            required = self.tool_scopes.get(tool)
            if required is None or required not in checked.scopes:
                raise TokenError(
                    f"tool {tool} vereist scope {required}",
                    code="insufficient_scope",
                    status=403,
                    claims=claims,
                )
        return claims

    def _audit_denial(self, error: TokenError, tool: str | None, case_id: str | None) -> None:
        sub = error.claims.get("sub")
        self.storage().audit(
            {
                "decision": "denied",
                "layer": "api-gateway",
                "tool": tool,
                "case_id": case_id,
                "reason": error.reason,
                "error": error.code,
                "caseworker": sub,
                "user": self.storage().user_before_sub(sub) if sub else None,
                "agent": actor(error.claims),
                "token_jti": error.claims.get("jti"),
            }
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Verwerk een ASGI-verzoek."""
        if scope["type"] != "http" or not scope["path"].startswith("/mcp"):
            await self.app(scope, receive, send)
            return
        try:
            body = await read_body(receive)
        except TooLarge:
            record = {
                "decision": "denied",
                "layer": "api-gateway",
                "reason": f"verzoek groter dan {MAX_BODY} bytes",
                "error": "too_large",
            }
            await anyio.to_thread.run_sync(self.storage().audit, record)
            await send({"type": "http.response.start", "status": 413, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        tool, case_id = _tool_call(body)
        try:
            claims = await anyio.to_thread.run_sync(self._verify, scope, tool)
        except TokenError as error:
            await anyio.to_thread.run_sync(self._audit_denial, error, tool, case_id)
            required = (
                self.tool_scopes.get(tool or "") if error.code == "insufficient_scope" else None
            )
            await self._deny(send, error, required)
            return
        scope.setdefault("state", {})["agent_claims"] = claims
        sent = False

        async def repeat() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, repeat, send)
