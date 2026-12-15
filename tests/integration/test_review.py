"""Aanvullende proeven: vervanging, RFC 7009, FGAP, introspectie-audience, DPoP-negatieven."""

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
    """Claims lezen voor inspectie; de API controleert de handtekening."""
    return jwt.decode(token, options={"verify_signature": False})


def test_replacement_requires_previous_session_to_end(
    cfg: Settings, lab_secrets: LabSecrets, broker: Broker
) -> None:
    """A ingetrokken, sessie A leeft nog: mandaat B wordt geweigerd tot A is uitgelogd."""
    api = cfg.resource_url.rsplit("/", 1)[0]
    a = Workstation(cfg, "sanne", lab_secrets.password("sanne"))
    a.login("2026-0142")
    delegation_a = a.register_item_delegation()
    subject_a = a.subject_token()
    revoked = httpx2.delete(
        f"{api}/delegations/{delegation_a['id']}",
        headers={"Authorization": f"Bearer {a.management_token()}"},
        timeout=10,
    )
    assert revoked.status_code == 200  # intrekken, maar (nog) niet uitloggen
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
        assert "sessie van een eerder mandaat" in attempt.json()["error"]
        assert "sessie van een eerder mandaat" in str(_audit(cfg)[-1].get("reason"))
        a.log_out()
        delegation_b = b.register_item_delegation()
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
    """Een tweede werkpleksessie zonder mandaat blokkeert registratie tot zij is uitgelogd.

    Het gedelegeerde token draagt geen `sid`. Zonder deze controle zou het subject token van de
    parallelle sessie (taak 2026-0142) tokens opleveren die onder mandaat B (2026-0143) vallen.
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
        assert attempt.json()["error"] == "Another workstation session is still active"
        parallel.log_out()
        delegation_b = b.register_item_delegation()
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
        headers={"DPoP": broker.dpop.evidence("POST", f"{cfg.oidc}/revoke")},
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
        p for p in admin.get(f"{base}/permission").json() if "on_behalf_of" in p["name"]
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


def test_fgap_change_applies_pas_after_new_login(
    grant: Any,
    broker: Broker,
    cfg: Settings,
    lab_secrets: LabSecrets,
    without_delegation_permission: None,
) -> None:
    """Gemeten beperking (ONTWERP proef 12): een bestaand subject token kan nog inwisselen."""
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
        p for p in admin.get(f"{base}/permission").json() if "on_behalf_of" in p["name"]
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
    name = f"buitenstaander-{uuid.uuid4().hex[:6]}"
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


def _evidence(broker: Broker, cfg: Settings, value: str, **otherwise: Any) -> str:
    claims = {
        "jti": str(uuid.uuid4()),
        "htm": "POST",
        "htu": cfg.resource_url,
        "iat": int(time.time()),
        "ath": token_hash(value),
    }
    head = {"typ": "dpop+jwt", "jwk": broker.dpop.public_jwk, **otherwise.pop("head", {})}
    claims.update(otherwise)
    return jwt.encode(claims, broker.dpop.key_priv, algorithm="ES256", headers=head)


@pytest.mark.parametrize(
    "otherwise",
    [{"iat": int(time.time()) - 600}, {"ath": token_hash("other-token")}, {"head": {"typ": "jwt"}}],
    ids=["expired", "other-token", "wrong-typ"],
)
def test_dpop_negatives_in_the_chain(
    grant: Any, broker: Broker, cfg: Settings, otherwise: dict[str, Any]
) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    evidence = _evidence(broker, cfg, token.value, **otherwise)
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop, evidence=evidence)
    assert reply.status_code == 401
    assert 'error="invalid_dpop_proof"' in reply.headers["www-authenticate"]


def test_symmetric_dpop_evidence(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    claims = {
        "jti": "x",
        "htm": "POST",
        "htu": cfg.resource_url,
        "iat": int(time.time()),
        "ath": token_hash(token.value),
    }
    evidence = jwt.encode(
        claims, "x" * 40, "HS256", headers={"typ": "dpop+jwt", "jwk": broker.dpop.public_jwk}
    )
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop, evidence=evidence)
    assert reply.status_code == 401


def test_concurrent_same_evidence(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    evidence = broker.dpop.evidence("POST", cfg.resource_url, access_token=token.value)

    async def all() -> list[int]:
        attempts = [
            asyncio.to_thread(
                lambda: (
                    call(
                        cfg,
                        token,
                        "read_case",
                        {"case_id": "2026-0142"},
                        broker.dpop,
                        evidence=evidence,
                    ).status_code
                )
            )
            for _ in range(6)
        ]
        return list(await asyncio.gather(*attempts))

    statuses = asyncio.run(all())
    assert statuses.count(200) == 1
    assert statuses.count(401) == 5


def test_forged_token_signature(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    head, content, signature = token.value.split(".")
    forged = f"{head}.{content}.{signature[:-6]}AAAAAA"
    reply = call(cfg, forged, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert reply.status_code == 401
    assert "token ongeldig" in reply.headers["www-authenticate"]


def test_real_same_second(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Registratie en uitgifte vallen aantoonbaar in dezelfde seconde; het token wordt geweigerd."""
    for _ in range(6):
        session = grant(wait=False)
        token = broker.delegated(session.subject_token, "case:read")
        if read(token.value)["iat"] == math.floor(session.delegation["granted_at"]):
            reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
            assert tool_error(reply) == "delegation_still_not_valid"
            return
        session.workstation.revoke(session.delegation["id"])
    pytest.fail("in zes pogingen geen uitgifte in dezelfde seconde als de registratie")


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
    """Bram trekt het mandaat van Sanne in: 404, en de weigering staat met zijn naam in de audit."""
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
