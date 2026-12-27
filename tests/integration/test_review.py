"""Additional checks: replacement, RFC 7009, FGAP, introspection audience, DPoP negatives."""

from __future__ import annotations

import asyncio
import json
import math
import sqlite3
import time
import uuid
from collections.abc import Iterator
from typing import Any

import httpx2
import jwt
import pytest

from delegation.agent.broker import (
    ACCESS_TOKEN_TYPE,
    ASSERTION_TYPE,
    TOKEN_EXCHANGE,
    Broker,
    DelegationDenied,
)
from delegation.config import Settings
from delegation.dpop import token_hash
from delegation.lab_secrets import LabSecrets
from delegation.workstation.session import Workstation
from tests.integration.conftest import MCP_HEADERS, call, tool_error

pytestmark = pytest.mark.integration


def read(token: str) -> dict[str, Any]:
    """Read claims for inspection; the API verifies the signature."""
    return jwt.decode(token, options={"verify_signature": False})


def test_replacement_requires_previous_session_to_end(
    cfg: Settings, lab_secrets: LabSecrets, broker: Broker
) -> None:
    """A revoked, session A still alive: delegation B is refused until A has signed out."""
    api = cfg.resource_url.rsplit("/", 1)[0]
    a = Workstation(cfg, "sanne", lab_secrets.password("sanne"))
    a.login("2026-0142")
    delegation_a = a.register_delegation()
    subject_a = a.subject_token()
    revoked = httpx2.delete(
        f"{api}/delegations/{delegation_a['id']}",
        headers={"Authorization": f"Bearer {a.management_token()}"},
        timeout=10,
    )
    assert revoked.status_code == 200  # revoked, but not signed out (yet)
    b = Workstation(cfg, "sanne", lab_secrets.password("sanne"))
    b.login("2026-0143")
    delegation_b: dict[str, Any] | None = None
    try:
        attempt = httpx2.post(
            f"{api}/delegations",
            headers={"Authorization": f"Bearer {b.management_token()}"},
            timeout=10,
        )
        assert attempt.status_code == 409, attempt.text
        assert "session of an earlier delegation" in attempt.json()["error"]
        assert "session of an earlier delegation" in str(_audit(cfg)[-1].get("reason"))
        a.log_out()
        delegation_b = b.register_delegation()
        assert delegation_b["case_id"] == "2026-0143"
        with pytest.raises(DelegationDenied):
            broker.delegated(subject_a, "case:read")
    finally:
        a.log_out()
        if delegation_b is not None:
            b.revoke(delegation_b["id"])
        b.log_out()


def test_parallel_workstation_session_blocks_registration(
    cfg: Settings, lab_secrets: LabSecrets, broker: Broker
) -> None:
    """A second workstation session without a delegation blocks registration until it signs out.

    The delegated token carries no `sid`. Without this check the subject token of the parallel
    session (task 2026-0142) would yield tokens that fall under delegation B (2026-0143).
    """
    api = cfg.resource_url.rsplit("/", 1)[0]
    parallel = Workstation(cfg, "sanne", lab_secrets.password("sanne"))
    parallel.login("2026-0142")
    subject_parallel = parallel.subject_token()
    b = Workstation(cfg, "sanne", lab_secrets.password("sanne"))
    b.login("2026-0143")
    delegation_b: dict[str, Any] | None = None
    try:
        attempt = httpx2.post(
            f"{api}/delegations",
            headers={"Authorization": f"Bearer {b.management_token()}"},
            timeout=10,
        )
        assert attempt.status_code == 409, attempt.text
        assert attempt.json()["error"] == "another workstation session is still active"
        parallel.log_out()
        delegation_b = b.register_delegation()
        with pytest.raises(DelegationDenied):
            broker.delegated(subject_parallel, "case:read")
    finally:
        parallel.log_out()
        if delegation_b is not None:
            b.revoke(delegation_b["id"])
        b.log_out()


def test_rfc7009_revocation_of_one_token(grant: Any, broker: Broker, cfg: Settings) -> None:
    session = grant()
    token = broker.delegated(session.subject_token, "case:read")
    reply = httpx2.post(
        f"{cfg.oidc}/revoke",
        data={
            "token": token.value,
            "token_type_hint": "access_token",
            "client_id": cfg.agent_id,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": broker._assertion(),
        },
        headers={"DPoP": broker.dpop.proof("POST", f"{cfg.oidc}/revoke")},
        timeout=10,
    )
    assert reply.status_code == 200, reply.text
    denied = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert denied.status_code == 401
    new = broker.delegated(session.subject_token, "case:read")
    assert tool_error(call(cfg, new, "read_case", {"case_id": "2026-0142"}, broker.dpop)) is None


@pytest.fixture
def without_delegation_permission(admin: httpx2.Client, cfg: Settings) -> Iterator[None]:
    r = cfg.realm
    ap = admin.get(f"/{r}/clients", params={"clientId": "admin-permissions"}).json()[0]["id"]
    base = f"/{r}/clients/{ap}/authz/resource-server"
    permission = next(
        p for p in admin.get(f"{base}/permission").json() if "may-act-for" in p["name"]
    )
    complete = admin.get(f"{base}/permission/scope/{permission['id']}").json()
    policy = [
        p["id"]
        for p in admin.get(f"{base}/permission/{permission['id']}/associatedPolicies").json()
    ]
    assert admin.delete(f"{base}/permission/{permission['id']}").status_code == 204
    yield
    recovery = {
        "name": complete["name"],
        "resourceType": "Users",
        "scopes": ["delegate"],
        "policies": policy,
        "decisionStrategy": "UNANIMOUS",
    }
    assert admin.post(f"{base}/permission/scope", json=recovery).status_code == 201


def test_fgap_change_applies_only_after_a_new_login(
    grant: Any,
    broker: Broker,
    cfg: Settings,
    lab_secrets: LabSecrets,
    without_delegation_permission: None,
) -> None:
    """Measured limitation (DESIGN proof 12): an existing subject token can still be exchanged."""
    del without_delegation_permission
    new = Workstation(cfg, "bram", lab_secrets.password("bram"))
    new.login("2026-0142")
    try:
        assert "may_act" not in read(new.subject_token())
    finally:
        new.log_out()


def test_existing_subject_token_after_fgap_change(
    grant: Any, broker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    session = grant()
    r = cfg.realm
    ap = admin.get(f"/{r}/clients", params={"clientId": "admin-permissions"}).json()[0]["id"]
    base = f"/{r}/clients/{ap}/authz/resource-server"
    permission = next(
        p for p in admin.get(f"{base}/permission").json() if "may-act-for" in p["name"]
    )
    policy = [
        p["id"]
        for p in admin.get(f"{base}/permission/{permission['id']}/associatedPolicies").json()
    ]
    admin.delete(f"{base}/permission/{permission['id']}")
    try:
        token = broker.delegated(session.subject_token, "case:read")
        assert read(token.value)["act"]["client_id"] == cfg.agent_id
    finally:
        admin.post(
            f"{base}/permission/scope",
            json={
                "name": permission["name"],
                "resourceType": "Users",
                "scopes": ["delegate"],
                "policies": policy,
                "decisionStrategy": "UNANIMOUS",
            },
        )


def test_exchange_without_actor_token(grant: Any, broker: Broker) -> None:
    with pytest.raises(DelegationDenied, match="delegation claim"):
        broker._post(
            {
                "grant_type": TOKEN_EXCHANGE,
                "subject_token": grant().subject_token,
                "subject_token_type": ACCESS_TOKEN_TYPE,
                "scope": "case:read",
            }
        )


def test_introspection_by_client_outside_audience(
    grant: Any, broker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    secret = str(uuid.uuid4())
    name = f"outsider-{uuid.uuid4().hex[:6]}"
    admin.post(
        f"/{cfg.realm}/clients",
        json={
            "clientId": name,
            "secret": secret,
            "publicClient": False,
            "standardFlowEnabled": False,
        },
    )
    try:
        reply = httpx2.post(
            f"{cfg.oidc}/token/introspect",
            data={"token": token.value, "client_id": name, "client_secret": secret},
            timeout=10,
        ).json()
        assert reply["active"] is False
    finally:
        internal = admin.get(f"/{cfg.realm}/clients", params={"clientId": name}).json()[0]["id"]
        admin.delete(f"/{cfg.realm}/clients/{internal}")


def _proof(broker: Broker, cfg: Settings, value: str, **overrides: Any) -> str:
    claims = {
        "jti": str(uuid.uuid4()),
        "htm": "POST",
        "htu": cfg.resource_url,
        "iat": int(time.time()),
        "ath": token_hash(value),
    }
    header = {"typ": "dpop+jwt", "jwk": broker.dpop.public_jwk, **overrides.pop("header", {})}
    claims.update(overrides)
    return jwt.encode(claims, broker.dpop.private_key, algorithm="ES256", headers=header)


@pytest.mark.parametrize(
    "overrides",
    [
        {"iat": int(time.time()) - 600},
        {"ath": token_hash("other-token")},
        {"header": {"typ": "jwt"}},
    ],
    ids=["expired", "other-token", "wrong-typ"],
)
def test_dpop_negatives_against_the_stack(
    grant: Any, broker: Broker, cfg: Settings, overrides: dict[str, Any]
) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    proof = _proof(broker, cfg, token.value, **overrides)
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop, proof=proof)
    assert reply.status_code == 401
    assert 'error="invalid_dpop_proof"' in reply.headers["www-authenticate"]


def test_symmetric_dpop_proof(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    claims = {
        "jti": "x",
        "htm": "POST",
        "htu": cfg.resource_url,
        "iat": int(time.time()),
        "ath": token_hash(token.value),
    }
    proof = jwt.encode(
        claims, "x" * 40, "HS256", headers={"typ": "dpop+jwt", "jwk": broker.dpop.public_jwk}
    )
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop, proof=proof)
    assert reply.status_code == 401


def test_concurrent_same_proof(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    proof = broker.dpop.proof("POST", cfg.resource_url, access_token=token.value)

    async def run_all() -> list[int]:
        attempts = [
            asyncio.to_thread(
                lambda: (
                    call(
                        cfg,
                        token,
                        "read_case",
                        {"case_id": "2026-0142"},
                        broker.dpop,
                        proof=proof,
                    ).status_code
                )
            )
            for _ in range(6)
        ]
        return list(await asyncio.gather(*attempts))

    statuses = asyncio.run(run_all())
    assert statuses.count(200) == 1
    assert statuses.count(401) == 5


def test_forged_token_signature(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    header, content, signature = token.value.split(".")
    forged = f"{header}.{content}.{signature[:-6]}AAAAAA"
    reply = call(cfg, forged, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert reply.status_code == 401
    assert "invalid token" in reply.headers["www-authenticate"]


def test_token_issued_in_the_second_of_registration_denied(
    grant: Any, broker: Broker, cfg: Settings
) -> None:
    """Registration and issuance demonstrably fall in the same second; the token is refused."""
    for _ in range(6):
        session = grant(wait=False)
        token = broker.delegated(session.subject_token, "case:read")
        if read(token.value)["iat"] == math.floor(session.delegation["granted_at"]):
            reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
            assert tool_error(reply) == "delegation_not_yet_valid"
            return
        session.workstation.revoke(session.delegation["id"])
    pytest.fail("no token issued in the same second as the registration in six attempts")


def test_malformed_request_without_token(cfg: Settings) -> None:
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": ["x"]}
    reply = httpx2.post(cfg.resource_url, json=body, headers=MCP_HEADERS, timeout=10)
    assert reply.status_code == 401
    large = httpx2.post(cfg.resource_url, content=b"x" * 70000, headers=MCP_HEADERS, timeout=10)
    assert large.status_code == 413


def _audit(cfg: Settings) -> list[dict[str, Any]]:
    db = sqlite3.connect(f"file:{cfg.db_path}?mode=ro", uri=True)
    return [json.loads(r[0]) for r in db.execute("SELECT record FROM audit ORDER BY number")]


def test_admin_denials_remain_in_the_audit(
    grant: Any, cfg: Settings, lab_secrets: LabSecrets
) -> None:
    """Bram tries to revoke Sanne's delegation: 404, and the audit has the denial with his name."""
    sanne = grant()
    bram = Workstation(cfg, "bram", lab_secrets.password("bram"))
    bram.login("2026-0142")
    try:
        api = cfg.resource_url.rsplit("/", 1)[0]
        reply = httpx2.delete(
            f"{api}/delegations/{sanne.delegation['id']}",
            headers={"Authorization": f"Bearer {bram.management_token()}"},
            timeout=10,
        )
        assert reply.status_code == 404
    finally:
        bram.log_out()
    records = _audit(cfg)
    assert any(
        r.get("layer") == "api-admin"
        and r.get("user") == "bram"
        and r["decision"] == "denied"
        and sanne.delegation["id"] in str(r.get("tool"))
        for r in records
    )
