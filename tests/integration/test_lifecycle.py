"""Life cycle of the delegation: revoke, replace, binding to iat, kill switch, offboarding."""

from __future__ import annotations

import json
import sqlite3
import time
from collections.abc import Iterator
from typing import Any

import httpx2
import jwt
import pytest

from delegation.agent.broker import Broker, DelegationDenied
from delegation.config import Settings
from delegation.server.storage import read_anchor, verify_against_anchor
from delegation.workstation.session import WorkstationError
from tests.integration.conftest import call, tool_error

pytestmark = pytest.mark.integration


def test_revocation_invalidates_previously_issued_tokens(
    grant: Any, broker: Broker, cfg: Settings
) -> None:
    session = grant()
    before = [broker.delegated(session.subject_token, "case:read") for _ in range(2)]
    session.workstation.revoke(session.delegation["id"])
    for token in before:
        reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
        assert tool_error(reply) == "delegation_revoked"


def test_old_subject_token_after_revocation_denied_by_keycloak(grant: Any, broker: Broker) -> None:
    session = grant()
    session.workstation.revoke(session.delegation["id"])
    with pytest.raises(DelegationDenied) as error:
        broker.delegated(session.subject_token, "case:read")
    assert error.value.status == 400


def test_token_of_replaced_delegation_denied(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Token from delegation A (0142); A revoked, B (0143) active: token A is still refused."""
    a = grant("sanne", "2026-0142")
    token_a = broker.delegated(a.subject_token, "case:read")
    a.workstation.revoke(a.delegation["id"])
    time.sleep(1.1)  # so that B falls in a later second than token A; same second: unit test
    grant("sanne", "2026-0143")
    reply = call(cfg, token_a, "read_case", {"case_id": "2026-0143"}, broker.dpop)
    assert tool_error(reply) == "token_from_earlier_delegation"


def test_token_from_the_same_second_as_registration(
    grant: Any, broker: Broker, cfg: Settings
) -> None:
    session = grant(wait=False)
    token = broker.delegated(session.subject_token, "case:read")
    assert time.time() < session.delegation["valid_from"], "test too slow for this check"
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert tool_error(reply) == "delegation_not_yet_valid"


def test_second_delegation_from_the_same_session(grant: Any) -> None:
    session = grant()
    with pytest.raises(WorkstationError, match="session"):
        session.workstation.register_delegation()


@pytest.fixture
def agent_client(admin: httpx2.Client, cfg: Settings) -> Iterator[dict[str, Any]]:
    """The agent client; always enabled again after the test."""
    path = f"/{cfg.realm}/clients"
    client = admin.get(path, params={"clientId": cfg.agent_id}).json()[0]
    yield client
    admin.put(f"{path}/{client['id']}", json={**client, "enabled": True})


def test_emergency_stop(
    grant: Any, broker: Broker, cfg: Settings, admin: httpx2.Client, agent_client: Any
) -> None:
    session = grant()
    ongoing = broker.delegated(session.subject_token, "case:read")
    path = f"/{cfg.realm}/clients/{agent_client['id']}"
    assert admin.put(path, json={**agent_client, "enabled": False}).status_code == 204
    reply = call(cfg, ongoing, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert reply.status_code == 401
    broker._actor = None
    with pytest.raises(DelegationDenied) as error:
        broker.delegated(session.subject_token, "case:read")
    assert error.value.error == "invalid_client"


def test_offboarding_caseworker(
    grant: Any, broker: Broker, cfg: Settings, admin: httpx2.Client
) -> None:
    session = grant("bram", "2026-0142")
    ongoing = broker.delegated(session.subject_token, "case:read")
    user = admin.get(f"/{cfg.realm}/users", params={"username": "bram", "exact": "true"}).json()[0]
    path = f"/{cfg.realm}/users/{user['id']}"
    admin.put(path, json={**user, "enabled": False})
    try:
        reply = call(cfg, ongoing, "read_case", {"case_id": "2026-0142"}, broker.dpop)
        assert reply.status_code == 401
    finally:
        admin.put(path, json={**user, "enabled": True})


def _audit_log(cfg: Settings) -> list[dict[str, Any]]:
    db = sqlite3.connect(f"file:{cfg.db_path}?mode=ro", uri=True)
    db.row_factory = sqlite3.Row
    return [
        {
            "number": r["number"],
            **json.loads(r["record"]),
            "previous": r["previous"],
            "hash": r["hash"],
        }
        for r in db.execute("SELECT * FROM audit ORDER BY number")
    ]


def test_audit_chain_intact_with_own_actions(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Registration, tool action and a denied management request are in the intact chain."""
    session = grant()
    token = broker.delegated(session.subject_token, "case:read")
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert tool_error(reply) is None
    second = httpx2.post(
        f"{cfg.resource_url.rsplit('/', 1)[0]}/delegations",
        headers={"Authorization": f"Bearer {session.workstation.management_token()}"},
        timeout=10,
    )
    assert second.status_code == 409, second.text
    records = _audit_log(cfg)
    assert verify_against_anchor(records, read_anchor(cfg.anchor_path)) == (True, "intact")
    delegation = session.delegation["id"]
    start = next(
        i
        for i, r in enumerate(records)
        if r["decision"] == "delegation_granted" and r.get("delegation") == delegation
    )
    after = records[start + 1 :]
    action = [r for r in after if r.get("token_jti") == token.jti]
    assert [(r["decision"], r["reason"], r["delegation"]) for r in action] == [
        ("allowed", "within_delegation", delegation)
    ]
    for field_name in ("caseworker", "agent", "tool", "scope", "case_id", "dpop_jkt", "user"):
        assert action[0].get(field_name) is not None, (field_name, action[0])
    assert any(
        r.get("layer") == "api-admin"
        and r["decision"] == "denied"
        and r.get("tool") == "grant delegation"
        and r.get("caseworker") == action[0]["caseworker"]
        for r in after
    )


def test_keycloak_logs_denied_exchanges(
    admin: httpx2.Client, cfg: Settings, grant: Any, broker: Broker
) -> None:
    """The denied decision exchange is in the Keycloak events: agent, caseworker, session."""
    session = grant()
    with pytest.raises(DelegationDenied):
        broker.delegated(session.subject_token, "decision:make")
    claims = jwt.decode(session.subject_token, options={"verify_signature": False})
    events = admin.get(
        f"/{cfg.realm}/events",
        params={"type": "TOKEN_EXCHANGE_ERROR", "user": claims["sub"], "max": 100},
    ).json()
    own = [e for e in events if e.get("sessionId") == claims["sid"]]
    assert own, "denied decision exchange is missing from the Keycloak events"
    details = own[0]["details"]
    assert "decision:make" in details["reason"]
    assert details["actor"] == cfg.agent_id
    assert details["username"] == "sanne"
    assert details["subject_token_client_id"] == cfg.workstation_id
