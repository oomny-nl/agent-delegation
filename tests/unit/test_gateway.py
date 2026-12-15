"""De Agentpoort: challenges (RFC 9449 §7.1, RFC 9728 §5.1) en scope per tool."""

from __future__ import annotations

import json
import time
import uuid
from pathlib import Path
from typing import Any, cast

import pytest
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from delegation.dpop import ValidatedEvidence
from delegation.server.gateway import AgentGateway, challenge, headers
from delegation.server.storage import Storage
from delegation.server.tokens import Checked, TokenError

META = "http://case-mcp:8000/.well-known/oauth-protected-resource/mcp"
SCOPES = {"read_case": "case:read", "record_decision": "decision:make"}


class _Check:
    def __init__(self, error: TokenError | None = None) -> None:
        self.error = error
        self.calls: list[tuple[Any, ...]] = []

    def agent_token(self, *args: Any) -> Checked:
        self.calls.append(args)
        if self.error:
            raise self.error
        claims = {"sub": "s", "scope": "case:read", "act": {"client_id": "case_assistant"}}
        return Checked(claims, ValidatedEvidence("jkt", str(uuid.uuid4()), int(time.time())))


def _app(tmp_path: Path, check: _Check) -> TestClient:
    async def mcp(request: Any) -> JSONResponse:
        return JSONResponse({"claims": request.scope["state"]["agent_claims"]})

    within = Starlette(routes=[Route("/mcp", mcp, methods=["POST"])])
    storage = Storage(tmp_path / "db", 2)
    gateway = AgentGateway(within, lambda: cast(Any, check), lambda: storage, SCOPES, META)
    return TestClient(gateway)


def _call(tool: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": {"case_id": "2026-0142"}},
    }


def test_dpop_challenge_at_invalid_token(tmp_path: Path) -> None:
    client = _app(tmp_path, _Check(TokenError("token is ingetrokken")))
    reply = client.post("/mcp", json=_call("read_case"))
    assert reply.status_code == 401
    head = reply.headers["www-authenticate"]
    assert head.startswith('DPoP algs="ES256"')
    assert 'error="invalid_token"' in head
    assert f'resource_metadata="{META}"' in head


def test_missing_evidence_returns_invalid_dpop_proof(tmp_path: Path) -> None:
    client = _app(tmp_path, _Check(TokenError("bewijs ontbreekt", code="invalid_dpop_proof")))
    head = client.post("/mcp", json=_call("read_case")).headers["www-authenticate"]
    assert 'error="invalid_dpop_proof"' in head


def test_scope_per_tool_returns_403_with_scope(tmp_path: Path) -> None:
    reply = _app(tmp_path, _Check()).post("/mcp", json=_call("record_decision"))
    assert reply.status_code == 403
    head = reply.headers["www-authenticate"]
    assert 'error="insufficient_scope"' in head
    assert 'scope="decision:make"' in head


def test_admitted_request_gets_claims_and_body(tmp_path: Path) -> None:
    reply = _app(tmp_path, _Check()).post("/mcp", json=_call("read_case"))
    assert reply.status_code == 200
    assert reply.json()["claims"]["act"]["client_id"] == "case_assistant"


def test_reused_dpop_evidence_denied(tmp_path: Path) -> None:
    fixed = ValidatedEvidence("jkt", "same-jti", int(time.time()))

    class _FixedEvidence(_Check):
        def agent_token(self, *_a: Any) -> Checked:
            claims = {
                "sub": "s",
                "scope": "case:read",
                "act": {"client_id": "case_assistant"},
            }
            return Checked(claims, fixed)

    client = _app(tmp_path, _FixedEvidence())
    assert client.post("/mcp", json=_call("read_case")).status_code == 200
    second = client.post("/mcp", json=_call("read_case"))
    assert second.status_code == 401
    assert 'error="invalid_dpop_proof"' in second.headers["www-authenticate"]


def test_denial_state_in_audit(tmp_path: Path) -> None:
    client = _app(tmp_path, _Check(TokenError("forged", claims={"sub": "s", "jti": "j"})))
    client.post("/mcp", content=json.dumps(_call("read_case")))
    records = Storage(tmp_path / "db", 2).auditlog()
    assert records[-1]["decision"] == "denied"
    assert records[-1]["case_id"] == "2026-0142"
    assert records[-1]["layer"] == "api-gateway"


@pytest.mark.parametrize("path", ["/health", "/delegations"])
def test_other_paths_not_protected(tmp_path: Path, path: str) -> None:
    client = _app(tmp_path, _Check(TokenError("never")))
    assert client.post(path).status_code == 404  # bestaat niet in deze test-app, wel doorgelaten


@pytest.mark.parametrize(
    "body",
    [
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["x"]},
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "x", "arguments": ["y"]},
        },
        ["no", "object"],
    ],
)
def test_malformed_jsonrpc_without_token_returns_no_crash(tmp_path: Path, body: Any) -> None:
    client = _app(tmp_path, _Check(TokenError("geen token")))
    reply = client.post("/mcp", content=json.dumps(body))
    assert reply.status_code == 401


def test_too_large_request_denied_with_audit(tmp_path: Path) -> None:
    client = _app(tmp_path, _Check())
    assert client.post("/mcp", content=b"x" * (64 * 1024 + 1)).status_code == 413
    record = Storage(tmp_path / "db", 2).auditlog()[-1]
    assert (record["decision"], record["layer"], record["error"]) == (
        "denied",
        "api-gateway",
        "too_large",
    )


def test_scope_denial_keeps_claims_in_audit(tmp_path: Path) -> None:
    _app(tmp_path, _Check()).post("/mcp", json=_call("record_decision"))
    record = Storage(tmp_path / "db", 2).auditlog()[-1]
    assert record["error"] == "insufficient_scope"
    assert record["agent"] == "case_assistant"
    assert record["caseworker"] == "s"


def test_evidence_becomes_compared_with_the_received_uri(tmp_path: Path) -> None:
    check = _Check()
    client = _app(tmp_path, check)
    client.post("/mcp?x=1", json=_call("read_case"), headers={"host": "case-mcp:8000"})
    assert check.calls[-1][2:] == ("POST", "http://case-mcp:8000/mcp")


@pytest.mark.parametrize(
    ("head", "status", "code"),
    [("authorization", 400, "invalid_request"), ("dpop", 401, "invalid_dpop_proof")],
)
def test_duplicate_authentication_header_denied(
    tmp_path: Path, head: str, status: int, code: str
) -> None:
    check = _Check()
    client = _app(tmp_path, check)
    duplicate = [(head, "a"), (head, "b")]
    reply = client.post("/mcp", json=_call("read_case"), headers=duplicate)
    assert reply.status_code == status
    assert f'error="{code}"' in reply.headers["www-authenticate"]
    assert check.calls == []
    assert Storage(tmp_path / "db", 2).auditlog()[-1]["error"] == code


def test_header_bytes_outside_utf8_give_no_server_error() -> None:
    head = headers([(b"Authorization", b"DPoP \xff\xfe"), (b"DPoP", b"x")])
    assert head["authorization"] == "DPoP \xff\xfe"


def test_challenge_remains_within_the_charset_of_rfc6750() -> None:
    error = TokenError('header komt meer dan één keer voor: "x" \\ privésleutel\n')
    head = challenge("DPoP", error, META)
    assert head.isascii()
    assert "error_description=\"header komt meer dan een keer voor: 'x'  privesleutel\"" in head
