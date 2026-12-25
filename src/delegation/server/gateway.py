"""ASGI gateway for the MCP endpoint: token check per HTTP request.

Every request to `/mcp` (also `initialize` and `tools/list`) needs a valid, active, DPoP-bound token
of an admitted agent. For `tools/call` the gateway also checks that the token has the scope of that
tool (`403 insufficient_scope`). After that the tool itself takes two atomic steps: delegation check
plus reservation of the token in one transaction, then the change plus its audit record in one
transaction.

The DPoP proof is compared with the URI of the received request (scheme, `Host` and path), not with
a fixed URL. A request may have only one `Authorization` and one `DPoP` header.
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
    """Text within the charset of `error_description` (RFC 6750 §3): ASCII without `"` and `\\`.

    Accents are dropped ("é" becomes "e"); the JSON body keeps the full text.
    """
    ascii_text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    return "".join(t for t in ascii_text.replace('"', "'") if " " <= t <= "~" and t != "\\")


def challenge(
    scheme: str, error: TokenError, metadata_url: str | None, scope: str | None = None
) -> str:
    """Build a WWW-Authenticate value (RFC 6750 §3, RFC 9449 §7.1, RFC 9728 §5.1)."""
    description = _header_text(error.reason)
    parts = [f'error="{error.code}"', f'error_description="{description}"']
    if scheme == "DPoP":
        parts.insert(0, f'algs="{DPOP_ALGS}"')
    if scope:
        parts.append(f'scope="{scope}"')
    if metadata_url:
        parts.append(f'resource_metadata="{metadata_url}"')
    return f"{scheme} " + ", ".join(parts)


MAX_BODY = 64 * 1024


class TooLarge(Exception):
    """Request larger than MAX_BODY."""


async def read_body(receive: Receive) -> bytes:
    """Read the full body; `TooLarge` above MAX_BODY."""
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


SINGLE_HEADERS = {
    "authorization": ("invalid_request", 400),
    "dpop": ("invalid_dpop_proof", 401),  # RFC 9449 §4.3 item 1
}


def headers(raw: list[tuple[bytes, bytes]]) -> dict[str, str]:
    """ASGI headers as a dict, with a hard rule that authentication headers occur once.

    Header bytes are read as latin-1 (as HTTP defines them), so arbitrary bytes never cause a server
    error; an invalid token or proof fails in the check that follows.

    Raises:
        TokenError: If `Authorization` or `DPoP` occurs more than once.
    """
    outcome: dict[str, str] = {}
    for raw_name, raw_value in raw:
        name = raw_name.decode("latin-1").lower()
        if name in outcome and name in SINGLE_HEADERS:
            code, status = SINGLE_HEADERS[name]
            raise TokenError(f"header {name} occurs more than once", code, status)
        outcome[name] = raw_value.decode("latin-1")
    return outcome


def received_uri(scope: Scope, received: dict[str, str]) -> str:
    """URI of the received request without query: scheme, `Host` and path."""
    return f"{scope['scheme']}://{received.get('host', '')}{scope['path']}"


def _tool_call(body: bytes) -> tuple[str | None, str | None]:
    """Tool name and case from a JSON-RPC `tools/call`, otherwise (None, None)."""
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
    """ASGI middleware that protects `/mcp`.

    Args:
        app: The MCP app.
        check: Token check.
        storage: Storage for single-use DPoP proofs and audit.
        tool_scopes: Tool name to required scope.
        metadata_url: URL of the Protected Resource Metadata.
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
        header = challenge("DPoP", error, self.metadata_url, scope)
        body = json.dumps({"error": error.code, "error_description": error.reason}).encode()
        await send(
            {
                "type": "http.response.start",
                "status": error.status,
                "headers": [
                    (b"www-authenticate", header.encode()),
                    (b"content-type", b"application/json"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    def _verify(self, scope: Scope, tool: str | None) -> dict[str, Any]:
        received = headers(scope["headers"])
        checked = self.check().agent_token(
            received.get("authorization", ""),
            received.get("dpop"),
            scope["method"],
            received_uri(scope, received),
        )
        proof = checked.proof
        claims = checked.claims
        if proof is None or not self.storage().reserve_dpop_proof(
            proof.jkt, proof.jti, proof.iat + 120
        ):
            raise TokenError(
                "DPoP proof was already used", code="invalid_dpop_proof", claims=claims
            )
        if tool is not None:
            required = self.tool_scopes.get(tool)
            if required is None or required not in checked.scopes:
                raise TokenError(
                    f"tool {tool} requires scope {required}",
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
                "user": self.storage().user_for_sub(sub) if sub else None,
                "agent": actor(error.claims),
                "token_jti": error.claims.get("jti"),
            }
        )

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        """Handle an ASGI request."""
        if scope["type"] != "http" or not scope["path"].startswith("/mcp"):
            await self.app(scope, receive, send)
            return
        try:
            body = await read_body(receive)
        except TooLarge:
            record = {
                "decision": "denied",
                "layer": "api-gateway",
                "reason": f"request larger than {MAX_BODY} bytes",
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

        async def replay() -> Message:
            nonlocal sent
            if sent:
                return await receive()
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)
