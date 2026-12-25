"""Tokencontrole van de API, met zelf ondertekende tokens en een nagebootste introspectie."""

from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Any

import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from delegation.config import Settings
from delegation.dpop import DPoPKey, token_hash
from delegation.server.gateway import AgentGateway
from delegation.server.storage import Storage
from delegation.server.tokens import Receiver, TokenCheck, TokenError

CONFIG_VALUE = Settings(
    keycloak_url="http://keycloak:8080",
    realm="lindevoort",
    resource_url="http://case-mcp:8000/mcp",
    lab_secrets_dir=Path("/onbestaand"),
    db_path=Path("/onbestaand/db"),
    max_skew=2,
)
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
DPOP = DPoPKey.new()


class _Key:
    key = KEY.public_key()


class _Reply:
    def __init__(self, status: int, content: Any) -> None:
        self.status_code = status
        self._content = content

    def json(self) -> Any:
        return self._content

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx2.HTTPError(f"status {self.status_code}")


@pytest.fixture
def check(monkeypatch: pytest.MonkeyPatch) -> TokenCheck:
    c = TokenCheck(CONFIG_VALUE, "secret")
    monkeypatch.setattr(c._jwks, "get_signing_key_from_jwt", lambda _t: _Key())
    monkeypatch.setattr(httpx2, "post", lambda *a, **k: _Reply(200, {"active": True}))
    return c


def token(**otherwise: Any) -> str:
    now = int(time.time())
    claims = {
        "iss": CONFIG_VALUE.issuer,
        "aud": CONFIG_VALUE.resource_url,
        "sub": "sub-sanne",
        "iat": now,
        "exp": now + 60,
        "jti": f"trrtte:{uuid.uuid4()}",
        "typ": "DPoP",
        "azp": "case_assistant",
        "scope": "case:read",
        "act": {"sub": "sub-agent", "client_id": "case_assistant"},
        "cnf": {"jkt": DPOP.jkt},
    }
    claims.update(otherwise)
    return jwt.encode({k: v for k, v in claims.items() if v is not None}, KEY, "RS256")


def agent(
    check: TokenCheck,
    t: str,
    key: DPoPKey = DPOP,
    received: str = CONFIG_VALUE.resource_url,
) -> dict[str, Any]:
    evidence = key.evidence("POST", CONFIG_VALUE.resource_url, access_token=t)
    return check.agent_token(f"DPoP {t}", evidence, "POST", received).claims


def test_valid_agent_token(check: TokenCheck) -> None:
    assert agent(check, token())["act"]["client_id"] == "case_assistant"


@pytest.mark.parametrize(
    ("otherwise", "message"),
    [
        ({"aud": "http://elders/mcp"}, "(?i)audience"),
        ({"iss": "http://fake/realms/lindevoort"}, "issuer"),
        ({"exp": int(time.time()) - 120}, "expired"),
        ({"act": None}, "act"),
        ({"act": {"client_id": "unknown-agent"}}, "act"),
        ({"cnf": None}, "DPoP-bound"),
        ({"cnf": "no-object"}, "DPoP-bound"),
        ({"cnf": {"jkt": 42}}, "DPoP-bound"),
        ({"jti": None}, "jti"),
        ({"typ": "Bearer"}, "tokentype"),
        ({"typ": "ID"}, "tokentype"),
        ({"typ": None}, "tokentype"),
        ({"act": "case_assistant"}, "act"),
        ({"act": {"client_id": ["case_assistant"]}}, "act"),
    ],
)
def test_invalid_agent_token(check: TokenCheck, otherwise: dict[str, Any], message: str) -> None:
    with pytest.raises(TokenError, match=message):
        agent(check, token(**otherwise))


def test_bearer_schema_before_tools_denied(check: TokenCheck) -> None:
    with pytest.raises(TokenError, match="DPoP"):
        check.agent_token(f"Bearer {token()}", None, "POST", CONFIG_VALUE.resource_url)


def test_evidence_before_other_uri_then_the_received_request(check: TokenCheck) -> None:
    with pytest.raises(TokenError, match="htu") as error:
        agent(check, token(), received="http://elders:8000/mcp")
    assert error.value.code == "invalid_dpop_proof"


def test_stolen_token_with_other_key(check: TokenCheck) -> None:
    with pytest.raises(TokenError, match=r"cnf\.jkt"):
        agent(check, token(), DPoPKey.new())


def test_revoked_token(check: TokenCheck, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(httpx2, "post", lambda *a, **k: _Reply(200, {"active": False}))
    with pytest.raises(TokenError, match="niet meer actief") as error:
        agent(check, token())
    assert error.value.claims["sub"] == "sub-sanne"


def test_introspection_unreachable_fails_closed(
    check: TokenCheck, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*_a: Any, **_k: Any) -> None:
        raise httpx2.ConnectError("Keycloak onbereikbaar")

    monkeypatch.setattr(httpx2, "post", broken)
    with pytest.raises(TokenError, match="introspectie niet mogelijk"):
        agent(check, token())


@pytest.mark.parametrize(
    "reply",
    [_Reply(500, {"active": True}), _Reply(200, {"active": "true"}), _Reply(200, [])],
)
def test_different_introspection_fails_closed(
    check: TokenCheck, monkeypatch: pytest.MonkeyPatch, reply: _Reply
) -> None:
    monkeypatch.setattr(httpx2, "post", lambda *a, **k: reply)
    with pytest.raises(TokenError, match="niet meer actief"):
        agent(check, token())


@pytest.mark.parametrize(
    ("reply", "active"),
    [
        (_Reply(200, {"active": True}), True),
        (_Reply(200, {"active": False}), False),
        (_Reply(500, {"active": True}), False),
    ],
)
def test_still_active_only_with_a_clear_yes(
    check: TokenCheck, monkeypatch: pytest.MonkeyPatch, reply: _Reply, active: bool
) -> None:
    monkeypatch.setattr(httpx2, "post", lambda *a, **k: reply)
    assert check.still_active("token") is active


def test_receiver_accepts_only_its_own_audience_and_agents(monkeypatch: pytest.MonkeyPatch) -> None:
    """De tweede agent controleert als eigen ontvanger, met zijn eigen clientgegevens."""
    sent: list[dict[str, str]] = []

    def introspection(*_a: Any, data: dict[str, str], **_k: Any) -> _Reply:
        sent.append(data)
        return _Reply(200, {"active": True})

    receiver = Receiver(
        "policy_checker", frozenset({"case_assistant"}), lambda: {"client_assertion": "own"}
    )
    c = TokenCheck(CONFIG_VALUE, "", receiver)
    monkeypatch.setattr(c._jwks, "get_signing_key_from_jwt", lambda _t: _Key())
    monkeypatch.setattr(httpx2, "post", introspection)
    own = token(aud="policy_checker")
    assert agent(c, own)["aud"] == "policy_checker"
    assert sent == [{"token": own, "client_assertion": "own"}]
    with pytest.raises(TokenError, match=r"(?i)audience"):
        agent(c, token())
    itself = {"sub": "sub-checker", "client_id": "policy_checker"}
    with pytest.raises(TokenError, match="act"):
        agent(c, token(aud="policy_checker", act=itself))


def _caseworker(**otherwise: Any) -> str:
    default = {
        "act": None,
        "cnf": None,
        "typ": "Bearer",
        "azp": "workstation",
        "scope": "delegation:manage",
    }
    return token(**{**default, **otherwise})


def test_caseworker_token(check: TokenCheck) -> None:
    claims = check.caseworker_token(f"Bearer {_caseworker()}", "delegation:manage").claims
    assert claims["azp"] == "workstation"


@pytest.mark.parametrize(
    ("otherwise", "message", "status"),
    [
        ({"act": {"client_id": "case_assistant"}}, "niet voor een agent", 401),
        ({"may_act": {"client_id": "case_assistant"}}, "niet voor een agent", 401),
        ({"azp": "case_assistant"}, "workstation", 401),
        ({"scope": "case:read"}, "delegation:manage", 403),
        ({"typ": "ID"}, "tokentype", 401),
        ({"typ": "DPoP"}, "tokentype", 401),
    ],
)
def test_invalid_caseworker_token(
    check: TokenCheck, otherwise: dict[str, Any], message: str, status: int
) -> None:
    with pytest.raises(TokenError, match=message) as error:
        check.caseworker_token(f"Bearer {_caseworker(**otherwise)}", "delegation:manage")
    assert error.value.status == status


def _with_sessions(monkeypatch: pytest.MonkeyPatch, content: Any, status: int = 200) -> None:
    monkeypatch.setattr(httpx2, "post", lambda *a, **k: _Reply(200, {"access_token": "t"}))
    monkeypatch.setattr(httpx2, "get", lambda *a, **k: _Reply(status, content))


def test_active_sessions(check: TokenCheck, monkeypatch: pytest.MonkeyPatch) -> None:
    content = [
        {"id": "s1", "clients": {"uuid-1": "workstation", "uuid-2": "account-console"}},
        {"id": "s2", "clients": {}},
    ]
    _with_sessions(monkeypatch, content)
    assert check.active_sessions("sub-sanne") == {
        "s1": frozenset({"workstation", "account-console"}),
        "s2": frozenset(),
    }


def test_session_check_asks_admin_api_scope(
    check: TokenCheck, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keycloak 26.8.2 weigert de Admin API zonder scope `kc-admin-api` (CVE-2026-19688)."""
    requested: list[dict[str, str]] = []

    def post(*_a: Any, **k: Any) -> _Reply:
        requested.append(k["data"])
        return _Reply(200, {"access_token": "t"})

    monkeypatch.setattr(httpx2, "post", post)
    monkeypatch.setattr(httpx2, "get", lambda *a, **k: _Reply(200, []))
    assert check.active_sessions("sub-sanne") == {}
    assert requested[0]["scope"] == "kc-admin-api"


@pytest.mark.parametrize(
    ("content", "status"),
    [
        ({"id": "s1"}, 200),
        ([["s1"]], 200),
        ([{"clients": {}}], 200),
        ([{"id": "", "clients": {}}], 200),
        ([{"id": 1, "clients": {}}], 200),
        ([{"id": "s1"}], 200),
        ([{"id": "s1", "clients": ["workstation"]}], 200),
        ([{"id": "s1", "clients": {"uuid": 1}}], 200),
        ([], 403),
    ],
)
def test_different_session_list_fails_closed(
    check: TokenCheck, monkeypatch: pytest.MonkeyPatch, content: Any, status: int
) -> None:
    _with_sessions(monkeypatch, content, status)
    with pytest.raises(TokenError, match="sessies niet op te vragen") as error:
        check.active_sessions("sub-sanne")
    assert error.value.status == 503


def _gateway(tmp_path: Path, check: TokenCheck) -> tuple[TestClient, Storage]:
    """De echte Agentpoort met de echte tokencontrole voor één MCP-route."""

    async def mcp(_request: Request) -> JSONResponse:
        return JSONResponse({"admitted": True})

    within = Starlette(routes=[Route("/mcp", mcp, methods=["POST"])])
    storage = Storage(tmp_path / "db", 2)
    meta = "http://case-mcp:8000/.well-known/oauth-protected-resource/mcp"
    gateway = AgentGateway(within, lambda: check, lambda: storage, {}, meta)
    return TestClient(gateway, base_url="http://case-mcp:8000"), storage


def _evidence_with_jwk(t: str, iat: Any = None, **jwk: Any) -> str:
    claims = {
        "htm": "POST",
        "htu": CONFIG_VALUE.resource_url,
        "iat": int(time.time()) if iat is None else iat,
        "jti": str(uuid.uuid4()),
        "ath": token_hash(t),
    }
    head = {"typ": "dpop+jwt", "jwk": {**DPOP.public_jwk, **jwk}}
    return jwt.encode(claims, DPOP.key_priv, algorithm="ES256", headers=head)


def _mcp(client: TestClient, t: str, evidence: str) -> httpx2.Response:
    headers = {"authorization": f"DPoP {t}", "dpop": evidence}
    return client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=headers)


def test_valid_call_by_the_real_gateway(check: TokenCheck, tmp_path: Path) -> None:
    client, _ = _gateway(tmp_path, check)
    t = token()
    assert _mcp(client, t, _evidence_with_jwk(t)).status_code == 200


CORRECT_X = DPOP.public_jwk["x"]


@pytest.mark.parametrize("x", [None, [], {}, 123, "", "a" * 43, CORRECT_X[:-1], CORRECT_X + "A"])
def test_malformed_dpop_key_returns_denied_call_with_audit(
    check: TokenCheck, tmp_path: Path, x: Any
) -> None:
    client, storage = _gateway(tmp_path, check)
    t = token()
    reply = _mcp(client, t, _evidence_with_jwk(t, x=x))
    assert reply.status_code == 401, reply.text
    assert 'error="invalid_dpop_proof"' in reply.headers["www-authenticate"]
    record = storage.auditlog()[-1]
    assert (record["decision"], record["layer"]) == ("denied", "api-gateway")
    assert record["caseworker"] == "sub-sanne"


@pytest.mark.parametrize("iat", [10**400, -(10**400), True, 1.5e9, float("inf"), "now"])
def test_dpop_iat_outside_span_returns_denied_call_with_audit(
    check: TokenCheck, tmp_path: Path, iat: Any
) -> None:
    client, storage = _gateway(tmp_path, check)
    t = token()
    reply = _mcp(client, t, _evidence_with_jwk(t, iat=iat))
    assert reply.status_code == 401, reply.text
    assert 'error="invalid_dpop_proof"' in reply.headers["www-authenticate"]
    record = storage.auditlog()[-1]
    assert (record["decision"], record["caseworker"]) == ("denied", "sub-sanne")


@pytest.mark.parametrize(
    ("otherwise", "caseworker"),
    [
        ({"exp": 10**400}, "sub-sanne"),
        ({"iat": -(10**400)}, "sub-sanne"),
        ({"nbf": -1}, "sub-sanne"),
        ({"iat": str(int(time.time()))}, "sub-sanne"),
        ({"exp": str(int(time.time()) + 60)}, "sub-sanne"),
        ({"iat": True}, "sub-sanne"),
        ({"sub": ["sub-sanne"]}, None),
        ({"jti": 7}, None),
    ],
)
def test_claim_of_wrong_type_returns_denied_call_with_audit(
    check: TokenCheck, tmp_path: Path, otherwise: dict[str, Any], caseworker: str | None
) -> None:
    client, storage = _gateway(tmp_path, check)
    t = token(**otherwise)
    reply = _mcp(client, t, _evidence_with_jwk(t))
    assert reply.status_code == 401, reply.text
    assert reply.json()["error_description"].startswith("token ongeldig")
    record = storage.auditlog()[-1]
    assert (record["decision"], record["caseworker"]) == ("denied", caseworker)
