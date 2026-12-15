"""Agentkant zonder keten: discovery, werkplek-login en het onderscheid weigering of fout."""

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

CONFIG_VALUE = Settings(
    keycloak_url="http://keycloak:8080",
    realm="lindevoort",
    resource_url="http://case-mcp:8000/mcp",
    lab_secrets_dir=Path("/onbestaand"),
    db_path=Path("/onbestaand/db"),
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
            "authorization_servers": [CONFIG_VALUE.issuer],
            "scopes_supported": ["case:read"],
        },
        "http://keycloak:8080/.well-known/oauth-authorization-server/realms/lindevoort": {
            "issuer": issuer,
            "token_endpoint": f"{CONFIG_VALUE.oidc}/token",
        },
    }


def test_discover(monkeypatch: pytest.MonkeyPatch) -> None:
    documents = _metadata(CONFIG_VALUE.resource_url, CONFIG_VALUE.issuer)
    monkeypatch.setattr(httpx2, "get", lambda url, **_k: _Reply(documents[url]))
    meta = discover(CONFIG_VALUE.resource_url)
    assert (meta.issuer, meta.token_endpoint) == (CONFIG_VALUE.issuer, f"{CONFIG_VALUE.oidc}/token")


@pytest.mark.parametrize(
    ("resource", "issuer", "message"),
    [
        ("http://elders:8000/mcp", CONFIG_VALUE.issuer, "metadata hoort bij"),
        (CONFIG_VALUE.resource_url, "http://fake/realms/lindevoort", "wijkt af"),
    ],
)
def test_discover_denies_different_metadata(
    monkeypatch: pytest.MonkeyPatch, resource: str, issuer: str, message: str
) -> None:
    documents = _metadata(resource, issuer)
    monkeypatch.setattr(httpx2, "get", lambda url, **_k: _Reply(documents[url]))
    with pytest.raises(ValueError, match=message):
        discover(CONFIG_VALUE.resource_url)


def _callback(status: int = 302, **params: str) -> httpx2.Response:
    location = f"{CONFIG_VALUE.redirect_uri}?{urlencode(params)}"
    return httpx2.Response(status, headers={"location": location})


WORKSTATION = Workstation(CONFIG_VALUE, "sanne", "secret")


def test_authorization_code_with_correct_state_and_iss() -> None:
    reply = _callback(code="abc", state="s1", iss=CONFIG_VALUE.issuer)
    assert WORKSTATION.authorization_code(reply, "s1") == "abc"


@pytest.mark.parametrize(
    ("reply", "message"),
    [
        (_callback(code="abc", state="other", iss=CONFIG_VALUE.issuer), "state"),
        (_callback(code="abc", iss=CONFIG_VALUE.issuer), "state"),
        (_callback(code="abc", state="s1", iss="http://fake/realms/lindevoort"), "iss"),
        (_callback(code="abc", state="s1"), "iss"),
        (_callback(error="access_denied", state="s1", iss=CONFIG_VALUE.issuer), "access_denied"),
        (_callback(state="s1", iss=CONFIG_VALUE.issuer), "zonder autorisatiecode"),
        (_callback(200, code="abc", state="s1", iss=CONFIG_VALUE.issuer), "HTTP 200"),
        (
            httpx2.Response(302, headers={"location": "http://localhost:8765/elders?code=a"}),
            "geen autorisatiecode",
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
    with pytest.raises(WorkstationError, match="doorverwijzingen"):
        WORKSTATION._to_callback(cast(Any, _Loop()), start)


@pytest.mark.parametrize(
    ("error", "text", "kind"),
    [
        (False, "Notitie 1 toegevoegd", "result"),
        (True, "DENIED door de dossier-API: delegation_revoked", "api_denies"),
        (True, "ERROR bij de dossier-API (geen weigering): timeout", "api_error"),
        (True, "Error executing tool read_case: '2026-9999'", "api_error"),
        (
            True,
            "Error executing tool read_case: DENIED door de dossier-API: x",
            "api_denies",
        ),
    ],
)
def test_denial_and_error_are_different(error: bool, text: str, kind: str) -> None:
    assert _kind(error, text) == kind


def test_denial_of_the_tool_itself_via_the_real_sdk() -> None:
    """De weigering zoals de MCP SDK haar aan de client geeft, met het eigen voorvoegsel."""
    server = MCPServer("trial")

    @server.tool()
    def read_case(case_id: str) -> str:
        raise ToolError(f"DENIED door de dossier-API: case_outside_delegation ({case_id})")

    async def call() -> tuple[bool, str]:
        async with Client(server) as client:
            result = await client.call_tool("read_case", {"case_id": "2026-0157"})
        text = "\n".join(getattr(d, "text", "") for d in result.content)
        return bool(result.is_error), text

    error, text = asyncio.run(call())
    assert text.startswith("Error executing tool read_case: ")
    assert _kind(error, text) == "api_denies"


def test_denial_of_one_earlier_request_remains_not_hang() -> None:
    key = DPoPKey.new()

    class _Broker:
        dpop = key

        def delegated(self, _subject: str, scope: str) -> DelegatedToken:
            return DelegatedToken("token", scope, "jti", 2**31)

    auth = AgentAuth(cast(Any, _Broker()), "subject")
    for status, expected in ((401, 'DPoP error="invalid_token"'), (200, None)):
        flow = auth.auth_flow(
            httpx2.Request("POST", CONFIG_VALUE.resource_url, json={"method": "ping"})
        )
        request = next(flow)
        head = {"www-authenticate": 'DPoP error="invalid_token"'} if status == 401 else {}
        with pytest.raises(StopIteration):
            flow.send(httpx2.Response(status, headers=head, request=request))
        assert auth.last_denial == expected
