"""Agent side without the stack: discovery, workstation sign-in and denial versus error."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any, cast
from urllib.parse import urlencode

import httpx2
import pytest
from mcp.client.client import Client
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from delegation.agent.broker import DelegatedToken, discover, well_known
from delegation.agent.connection import AgentAuth
from delegation.agent.graph import _kind
from delegation.config import Settings
from delegation.dpop import DPoPKey
from delegation.workstation.session import Workstation, WorkstationError

CONFIG = Settings(
    keycloak_url="http://keycloak:8080",
    realm="lindevoort",
    resource_url="http://case-mcp:8000/mcp",
    lab_secrets_dir=Path("/nonexistent"),
    db_path=Path("/nonexistent/db"),
    max_skew=2,
)


@pytest.mark.parametrize(
    ("url", "name", "expected"),
    [
        (
            "http://keycloak:8080/realms/lindevoort",
            "oauth-authorization-server",
            "http://keycloak:8080/.well-known/oauth-authorization-server/realms/lindevoort",
        ),
        (
            "http://case-mcp:8000/mcp",
            "oauth-protected-resource",
            "http://case-mcp:8000/.well-known/oauth-protected-resource/mcp",
        ),
        (
            "https://as.example.com/",
            "oauth-authorization-server",
            "https://as.example.com/.well-known/oauth-authorization-server",
        ),
    ],
)
def test_well_known_according_to_rfc8414(url: str, name: str, expected: str) -> None:
    assert well_known(url, name) == expected


class _Reply:
    def __init__(self, content: dict[str, Any]) -> None:
        self.content = content

    def raise_for_status(self) -> _Reply:
        return self

    def json(self) -> dict[str, Any]:
        return self.content


def _metadata(resource: str, issuer: str) -> dict[str, dict[str, Any]]:
    return {
        "http://case-mcp:8000/.well-known/oauth-protected-resource/mcp": {
            "resource": resource,
            "authorization_servers": [CONFIG.issuer],
            "scopes_supported": ["case:read"],
        },
        "http://keycloak:8080/.well-known/oauth-authorization-server/realms/lindevoort": {
            "issuer": issuer,
            "token_endpoint": f"{CONFIG.oidc}/token",
        },
    }


def test_discover(monkeypatch: pytest.MonkeyPatch) -> None:
    documents = _metadata(CONFIG.resource_url, CONFIG.issuer)
    monkeypatch.setattr(httpx2, "get", lambda url, **_k: _Reply(documents[url]))
    meta = discover(CONFIG.resource_url)
    assert (meta.issuer, meta.token_endpoint) == (CONFIG.issuer, f"{CONFIG.oidc}/token")


@pytest.mark.parametrize(
    ("resource", "issuer", "message"),
    [
        ("http://elsewhere:8000/mcp", CONFIG.issuer, "metadata belongs to"),
        (CONFIG.resource_url, "http://fake/realms/lindevoort", "differs"),
    ],
)
def test_discover_rejects_mismatched_metadata(
    monkeypatch: pytest.MonkeyPatch, resource: str, issuer: str, message: str
) -> None:
    documents = _metadata(resource, issuer)
    monkeypatch.setattr(httpx2, "get", lambda url, **_k: _Reply(documents[url]))
    with pytest.raises(ValueError, match=message):
        discover(CONFIG.resource_url)


def _callback(status: int = 302, **params: str) -> httpx2.Response:
    location = f"{CONFIG.redirect_uri}?{urlencode(params)}"
    return httpx2.Response(status, headers={"location": location})


WORKSTATION = Workstation(CONFIG, "sanne", "secret")


def test_authorization_code_with_correct_state_and_iss() -> None:
    reply = _callback(code="abc", state="s1", iss=CONFIG.issuer)
    assert WORKSTATION.authorization_code(reply, "s1") == "abc"


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        (_callback(code="abc", state="other", iss=CONFIG.issuer), "state"),
        (_callback(code="abc", iss=CONFIG.issuer), "state"),
        (_callback(code="abc", state="s1", iss="http://fake/realms/lindevoort"), "iss"),
        (_callback(code="abc", state="s1"), "iss"),
        (_callback(error="access_denied", state="s1", iss=CONFIG.issuer), "access_denied"),
        (_callback(state="s1", iss=CONFIG.issuer), "without an authorization code"),
        (_callback(200, code="abc", state="s1", iss=CONFIG.issuer), "HTTP 200"),
        (
            httpx2.Response(302, headers={"location": "http://localhost:8765/elsewhere?code=a"}),
            "no authorization code",
        ),
    ],
)
def test_authorization_code_denied(reply: httpx2.Response, message: str) -> None:
    with pytest.raises(WorkstationError, match=message):
        WORKSTATION.authorization_code(reply, "s1")


def test_redirect_loop_stops() -> None:
    class _Loop:
        def get(self, url: str) -> httpx2.Response:
            request = httpx2.Request("GET", url)
            return httpx2.Response(302, headers={"location": url}, request=request)

    start = httpx2.Response(
        302,
        headers={"location": "http://keycloak:8080/x"},
        request=httpx2.Request("POST", "http://keycloak:8080/login"),
    )
    with pytest.raises(WorkstationError, match="redirects"):
        WORKSTATION._follow_to_callback(cast(Any, _Loop()), start)


@pytest.mark.parametrize(
    ("error", "text", "kind"),
    [
        (False, "Note 1 added", "result"),
        (True, "DENIED by the case API: delegation_revoked", "api_denies"),
        (True, "ERROR at the case API (not a denial): timeout", "api_error"),
        (True, "Error executing tool read_case: '2026-9999'", "api_error"),
        (
            True,
            "Error executing tool read_case: DENIED by the case API: x",
            "api_denies",
        ),
    ],
)
def test_denial_differs_from_error(error: bool, text: str, kind: str) -> None:
    assert _kind(error, text) == kind


def test_denial_by_the_tool_itself_through_the_real_sdk() -> None:
    """The denial as the MCP SDK hands it to the client, with the SDK's own prefix."""
    server = MCPServer("test")

    @server.tool()
    def read_case(case_id: str) -> str:
        raise ToolError(f"DENIED by the case API: case_outside_delegation ({case_id})")

    async def call() -> tuple[bool, str]:
        async with Client(server) as client:
            result = await client.call_tool("read_case", {"case_id": "2026-0157"})
        text = "\n".join(getattr(d, "text", "") for d in result.content)
        return bool(result.is_error), text

    error, text = asyncio.run(call())
    assert text.startswith("Error executing tool read_case: ")
    assert _kind(error, text) == "api_denies"


def test_earlier_denial_does_not_linger() -> None:
    key = DPoPKey.new()

    class _Broker:
        dpop = key

        def delegated(self, _subject: str, scope: str) -> DelegatedToken:
            return DelegatedToken("token", scope, "jti", 2**31)

    auth = AgentAuth(cast(Any, _Broker()), "subject")
    for status, expected in ((401, 'DPoP error="invalid_token"'), (200, None)):
        flow = auth.auth_flow(httpx2.Request("POST", CONFIG.resource_url, json={"method": "ping"}))
        request = next(flow)
        headers = {"www-authenticate": 'DPoP error="invalid_token"'} if status == 401 else {}
        with pytest.raises(StopIteration):
            flow.send(httpx2.Response(status, headers=headers, request=request))
        assert auth.last_denial == expected
