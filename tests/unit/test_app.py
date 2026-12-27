"""The ASGI app without Keycloak: transport security, own decision and shared parts."""

from __future__ import annotations

import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, cast

import pytest
from starlette.testclient import TestClient

from delegation.config import Settings
from delegation.dpop import ValidatedProof
from delegation.server.app import MAX_OUTCOME, Service, create_app
from delegation.server.storage import Storage
from delegation.server.tokens import CheckedToken

BASE = "http://case-mcp:8000"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
MCP_HEADERS = {"accept": "application/json, text/event-stream"}


class _Check:
    """Passes every token; the token check itself is in test_tokens.py."""

    def agent_token(self, *_a: Any) -> CheckedToken:
        claims = {"sub": "s", "scope": "case:read", "act": {"client_id": "case_assistant"}}
        proof = ValidatedProof("jkt", str(uuid.uuid4()), int(time.time()))
        return CheckedToken(claims, proof)

    def caseworker_token(self, *_a: Any) -> CheckedToken:
        return CheckedToken({"sub": "sub-sanne", "preferred_username": "sanne"})


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        keycloak_url="http://keycloak:8080",
        realm="lindevoort",
        resource_url=f"{BASE}/mcp",
        lab_secrets_dir=tmp_path / "lab_secrets",
        db_path=tmp_path / "db" / "delegation.db",
        max_skew=2,
        anchor_path=tmp_path / "anchor" / "anchor.log",
    )


@pytest.fixture
def service(tmp_path: Path) -> Service:
    d = Service(_settings(tmp_path))
    d._check = cast(Any, _Check())
    return d


@pytest.fixture
def client(service: Service) -> Any:
    with TestClient(create_app(service), base_url=BASE) as c:
        yield c


def test_mcp_via_the_canonical_host(client: TestClient) -> None:
    reply = client.post("/mcp", json=INITIALIZE, headers=MCP_HEADERS)
    assert reply.status_code == 200
    assert reply.json()["result"]["serverInfo"]["name"] == "case-api-lindevoort"


def test_other_host_denied(client: TestClient) -> None:
    headers = {**MCP_HEADERS, "host": "attacker.example:8000"}
    assert client.post("/mcp", json=INITIALIZE, headers=headers).status_code == 421


def test_browser_origin_denied(client: TestClient) -> None:
    headers = {**MCP_HEADERS, "origin": "http://attacker.example"}
    assert client.post("/mcp", json=INITIALIZE, headers=headers).status_code == 403


@pytest.mark.parametrize(
    ("body", "message"),
    [
        (b"{", "not valid JSON"),
        (b"[]", "outcome"),
        (b"{}", "outcome"),
        (b'{"outcome": {"nested": "value"}}', "outcome"),
        (b'{"outcome": 1}', "outcome"),
        (b'{"outcome": "   "}', "outcome"),
        (('{"outcome": "' + "x" * (MAX_OUTCOME + 1) + '"}').encode(), "longer than"),
        (b'{"outcome": "' + b"x" * 70000 + b'"}', "larger than"),
    ],
)
def test_invalid_decision_request_returns_400_with_audit(
    client: TestClient, service: Service, body: bytes, message: str
) -> None:
    reply = client.post("/cases/2026-0142/decision", content=body)
    assert reply.status_code == 400
    assert message in reply.json()["error_description"]
    record = service.storage.audit_log()[-1]
    assert (record["decision"], record["layer"]) == ("denied", "api-caseworker")
    assert record["reason"].startswith("invalid request")


def test_valid_own_decision(client: TestClient, service: Service) -> None:
    reply = client.post("/cases/2026-0142/decision", json={"outcome": " granted "})
    assert reply.status_code == 200
    assert reply.json()["outcome"] == "granted"
    assert service.storage.audit_log()[-1]["decision"] == "allowed"


def test_one_storage_under_concurrent_first_requests(tmp_path: Path) -> None:
    d = Service(_settings(tmp_path))
    start = threading.Barrier(16)

    def take(_: int) -> Storage:
        start.wait()
        return d.storage

    with ThreadPoolExecutor(16) as pool:
        instances = {id(o) for o in pool.map(take, range(16))}
    assert len(instances) == 1


class _Registration(_Check):
    """Caseworker token from session `own` with task 2026-0142; the test chooses the sessions."""

    def __init__(self, sessions: dict[str, frozenset[str]]) -> None:
        self.sessions = sessions

    def caseworker_token(self, *_a: Any) -> CheckedToken:
        claims = {"sub": "sub-sanne", "preferred_username": "sanne", "task": "2026-0142"}
        return CheckedToken({**claims, "sid": "own"})

    def active_sessions(self, _sub: str) -> dict[str, frozenset[str]]:
        return self.sessions


@pytest.mark.parametrize(
    ("sessions", "status", "message"),
    [
        ({"own": frozenset({"workstation"})}, 201, ""),
        ({"own": frozenset({"workstation"}), "elsewhere": frozenset({"account-console"})}, 201, ""),
        ({"own": frozenset({"workstation"}), "parallel": frozenset({"workstation"})}, 409, "other"),
        ({}, 409, "own workstation session"),
        ({"elsewhere": frozenset({"account-console"})}, 409, "own workstation session"),
        ({"own": frozenset({"account-console"})}, 409, "own workstation session"),
    ],
)
def test_registration_only_from_the_sole_own_workstation_session(
    service: Service, sessions: dict[str, frozenset[str]], status: int, message: str
) -> None:
    service._check = cast(Any, _Registration(sessions))
    with TestClient(create_app(service), base_url=BASE) as c:
        reply = c.post("/delegations")
    assert reply.status_code == status, reply.text
    if status == 409:
        assert message in reply.json()["error"]
        record = service.storage.audit_log()[-1]
        assert record["decision"] == "denied"
        assert message in record["reason"]


@pytest.mark.parametrize(
    "overrides", [{"task": ["2026-0142"]}, {"sid": 1}, {"preferred_username": ""}]
)
def test_registration_with_claim_of_wrong_type_returns_400_with_audit(
    service: Service, overrides: dict[str, Any]
) -> None:
    class _Overridden(_Registration):
        def caseworker_token(self, *_a: Any) -> CheckedToken:
            return CheckedToken({**super().caseworker_token().claims, **overrides})

    service._check = cast(Any, _Overridden({"own": frozenset({"workstation"})}))
    with TestClient(create_app(service), base_url=BASE) as c:
        reply = c.post("/delegations")
    assert reply.status_code == 400, reply.text
    assert service.storage.delegations() == []
    assert service.storage.audit_log()[-1]["decision"] == "denied"
