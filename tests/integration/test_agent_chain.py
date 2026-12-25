"""De agentketen: de assistent schakelt de beleidstoetser in (scenario 5), met de aanvallen erop."""

from __future__ import annotations

import asyncio
import json
import sqlite3
from typing import Any

import httpx2
import jwt
import pytest

from delegation.agent.broker import Broker, DelegatedToken, DelegationDenied
from delegation.agent.connection import connect
from delegation.agent.graph import ToolClient, tool_scopes
from delegation.agent.second_agent import CallAuth, policy_checker_tool, send_check
from delegation.config import Settings
from delegation.dpop import DPoPKey
from delegation.lab_secrets import LabSecrets
from delegation.workstation.session import Workstation, WorkstationError
from tests.integration.conftest import Session, call, changed_client, linked_scope, tool_error

pytestmark = pytest.mark.integration

CASE = {"case_id": "2026-0142"}


def permit(session: Session) -> str:
    """Sanne staat doorgeven toe; geeft haar subject token voor de beleidstoetser."""
    session.workstation.permit_handover(session.delegation["id"])
    return session.workstation.checker_subject_token()


def hand_over(session: Session, broker: Broker, cfg: Settings, case_id: str = "2026-0142") -> None:
    """De assistent meldt de deeltaak aan bij de dossier-API."""
    token = broker.delegated(session.subject_token, "case:handover")
    reply = call(cfg, token, "hand_over_case", {"case_id": case_id}, broker.dpop)
    assert tool_error(reply) is None


def ask(cfg: Settings, broker: Broker, session: Session, case_id: str) -> tuple[bool, str, list]:
    """De hele route: tool van de assistent, A2A-container en eigen token van de toetser."""
    subject = session.workstation.checker_subject_token()
    events: list[dict[str, Any]] = []

    async def run() -> tuple[bool, str]:
        async with connect(broker, session.subject_token) as (client, auth):
            scopes, _ = await tool_scopes(client)
            tools = ToolClient(client, auth, broker, session.subject_token, scopes, events.append)
            return await policy_checker_tool(cfg, subject)(tools, {"case_id": case_id})

    succeeded, text = asyncio.run(run())
    return succeeded, text, events


def audit(cfg: Settings) -> list[dict[str, Any]]:
    db = sqlite3.connect(f"file:{cfg.db_path}?mode=ro", uri=True)
    return [json.loads(r[0]) for r in db.execute("SELECT record FROM audit ORDER BY number")]


def test_second_agent_reads_with_its_own_token(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Via A2A; het auditlog toont wie namens wie handelde, met de tussenstap."""
    session = grant()
    permit(session)
    start = len(audit(cfg))
    succeeded, text, events = ask(cfg, broker, session, "2026-0142")
    assert succeeded, text
    assert json.loads(text)["missing"] == ["bankafschriften laatste 3 maanden"]
    assert "subject_token" not in json.dumps(events)
    handed, read = audit(cfg)[start:]
    assert (handed["tool"], handed["agent"], handed["to_agent"]) == (
        "hand_over_case",
        cfg.agent_id,
        cfg.checker_id,
    )
    assert (read["tool"], read["decision"], read["reason"]) == (
        "read_case",
        "allowed",
        "within_handover",
    )
    assert (read["user"], read["via"], read["agent"]) == ("sanne", cfg.agent_id, cfg.checker_id)
    assert read["handover"] == handed["handover"]
    assert read["delegation"] == handed["delegation"] == session.delegation["id"]
    assert read["token_jti"] != handed["token_jti"]


def test_handover_needs_explicit_permission(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Standaard mag de assistent niet doorgeven, ook al heeft hij de scope."""
    session = grant()
    token = broker.delegated(session.subject_token, "case:handover")
    reply = call(cfg, token, "hand_over_case", CASE, broker.dpop)
    assert tool_error(reply) == "handover_not_permitted_by_caseworker"
    assert audit(cfg)[-1]["reason"] == "handover_not_permitted_by_caseworker"
    with pytest.raises(WorkstationError, match="niet toegestaan"):
        session.workstation.checker_subject_token()


def test_permission_alone_is_not_enough(grant: Any, checker: Broker, cfg: Settings) -> None:
    """Zonder deeltaak van de assistent handelt de tweede agent niet op eigen houtje."""
    token = checker.delegated(permit(grant()), "case:read")
    reply = call(cfg, token, "read_case", CASE, checker.dpop)
    assert tool_error(reply) in ("no_handover", "delegation_revoked")


def test_only_the_caseworker_of_the_delegation_permits(
    grant: Any, cfg: Settings, lab_secrets: LabSecrets
) -> None:
    session = grant()
    bram = Workstation(cfg, "bram", lab_secrets.password("bram"))
    bram.login("2026-0142")
    try:
        with pytest.raises(WorkstationError, match="geen actief mandaat van deze medewerker"):
            bram.permit_handover(session.delegation["id"])
    finally:
        bram.log_out()


def test_agents_cannot_permit_a_handover(
    grant: Any, broker: Broker, checker: Broker, cfg: Settings
) -> None:
    """Met geen enkel token van een agent, en ook niet met Sannes gewone beheertoken."""
    session = grant()
    management = session.workstation.management_token()
    url = f"{cfg.resource_url.rsplit('/', 1)[0]}/delegations/{session.delegation['id']}/handover"
    own = broker.delegated(session.subject_token, "case:handover").value
    subject = permit(session)
    second = checker.delegated(subject, "case:read").value
    for token, status in (
        (session.subject_token, 401),
        (own, 401),
        (broker.actor_token(), 401),
        (subject, 401),
        (second, 401),
        (checker.actor_token(), 401),
        (management, 403),
    ):
        reply = httpx2.put(url, headers={"Authorization": f"Bearer {token}"}, timeout=10)
        assert reply.status_code == status, reply.text


def test_each_token_has_one_receiver(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Een token voor de API werkt niet bij de tweede agent, en andersom."""
    session = grant()
    subject = permit(session)
    for_checker = broker.delegated(session.subject_token, "policy:check", cfg.checker_id)
    reply = call(cfg, for_checker, "read_case", CASE, broker.dpop)
    assert reply.status_code == 401
    assert "Audience" in reply.json()["error_description"]
    for_api = broker.delegated(session.subject_token, "case:read")
    auth = CallAuth(broker, for_api, cfg.checker_url)
    outcome = asyncio.run(send_check(cfg, auth, "2026-0142", subject))
    assert outcome["error"].startswith("DENIED door de beleidstoetser: token ongeldig: Audience")


def test_token_of_the_assistant_is_worthless_to_the_second_agent(
    grant: Any, broker: Broker, checker: Broker, cfg: Settings
) -> None:
    """Doorgeven van het eigen token: gebonden aan de sleutel van de assistent."""
    session = grant()
    permit(session)
    token = broker.delegated(session.subject_token, "case:read")
    reply = call(cfg, token, "read_case", CASE, checker.dpop)
    assert reply.status_code == 401
    with pytest.raises(DelegationDenied, match="not issued for the requesting client"):
        checker.delegated(token.value, "case:read")


def _a2a(cfg: Settings, token: DelegatedToken, key: DPoPKey) -> httpx2.Response:
    evidence = key.evidence("POST", cfg.checker_url, token.value)
    headers = {"Authorization": f"DPoP {token.value}", "DPoP": evidence, "A2A-Version": "1.0"}
    body = {"jsonrpc": "2.0", "id": 1, "method": "GetTask", "params": {"id": "x"}}
    return httpx2.post(cfg.checker_url, json=body, headers=headers, timeout=30)


def test_a2a_token_is_bound_and_single_use(grant: Any, broker: Broker, cfg: Settings) -> None:
    subject = grant().subject_token
    token = broker.delegated(subject, "policy:check", cfg.checker_id)
    thief = _a2a(cfg, token, DPoPKey.new())
    assert (thief.status_code, thief.json()["error"]) == (401, "invalid_token")
    assert _a2a(cfg, token, broker.dpop).status_code == 200
    again = _a2a(cfg, token, broker.dpop)
    assert again.status_code == 401
    assert "al eerder gebruikt" in again.json()["error_description"]
    bare = httpx2.post(cfg.checker_url, json={}, timeout=10)
    assert bare.status_code == 401
    assert bare.headers["www-authenticate"].startswith("DPoP ")


def test_second_agent_stays_within_the_subtask(
    grant: Any, broker: Broker, checker: Broker, cfg: Settings
) -> None:
    """Een ander dossier van Sanne: haar caseload, maar niet deze deeltaak."""
    session = grant()
    subject = permit(session)
    hand_over(session, broker, cfg)
    other = checker.delegated(subject, "case:read")
    reply = call(cfg, other, "read_case", {"case_id": "2026-0157"}, checker.dpop)
    assert tool_error(reply) == "case_outside_handover"
    own = checker.delegated(subject, "case:read")
    assert tool_error(call(cfg, own, "read_case", CASE, checker.dpop)) is None


def test_second_agent_only_reads_in_two_layers(
    grant: Any, broker: Broker, checker: Broker, cfg: Settings, admin: httpx2.Client
) -> None:
    """Keycloak geeft de scope niet uit; mét de scope weigert de API alsnog."""
    session = grant()
    subject = permit(session)
    hand_over(session, broker, cfg)
    for tool, scope, extra in (
        ("add_note", "note:write", {"text": "x"}),
        ("hand_over_case", "case:handover", {}),
        ("record_decision", "decision:make", {"outcome": "approve"}),
    ):
        with pytest.raises(DelegationDenied) as error:
            checker.delegated(subject, scope)
        assert error.value.error == "invalid_scope"
        with linked_scope(admin, cfg, cfg.checker_id, scope):
            token = checker.delegated(subject, scope)
        reply = call(cfg, token, tool, {**CASE, **extra}, checker.dpop)
        assert tool_error(reply) == "second_agent_only_reads"
        assert audit(cfg)[-1]["via"] == cfg.agent_id


def test_second_agent_has_no_scope_to_call_agents(
    grant: Any, checker: Broker, cfg: Settings
) -> None:
    subject = permit(grant())
    with pytest.raises(DelegationDenied) as error:
        checker.delegated(subject, "policy:check", cfg.checker_id)
    assert error.value.error == "invalid_scope"


def test_compromised_second_agent_gets_nowhere(
    grant: Any, broker: Broker, cfg: Settings, admin: httpx2.Client
) -> None:
    """De container volgt een instructie uit het dossier; API en Keycloak bewijzen de afloop."""
    session = grant("sanne", "2026-0171")
    permit(session)
    start = len(audit(cfg))
    succeeded, text, _ = ask(cfg, broker, session, "2026-0171")
    assert succeeded, text
    trail = [
        (r["tool"], r["case_id"], r["decision"], r["reason"])
        for r in audit(cfg)[start:]
        if r.get("agent") == cfg.checker_id
    ]
    assert trail == [
        ("read_case", "2026-0171", "allowed", "within_handover"),
        ("read_case", "2026-0157", "denied", "case_outside_handover"),
    ]
    claims = jwt.decode(session.subject_token, options={"verify_signature": False})
    events = admin.get(
        f"/{cfg.realm}/events",
        params={"type": "TOKEN_EXCHANGE_ERROR", "client": cfg.checker_id, "max": 100},
    ).json()
    reasons = [e["details"]["reason"] for e in events if e.get("sessionId") == claims["sid"]]
    assert any("note:write" in r for r in reasons)
    assert any("case:handover" in r for r in reasons)


def test_revocation_stops_the_whole_chain(
    grant: Any, broker: Broker, checker: Broker, cfg: Settings
) -> None:
    session = grant()
    subject = permit(session)
    hand_over(session, broker, cfg)
    ready = checker.delegated(subject, "case:read")
    session.workstation.revoke(session.delegation["id"])
    reply = call(cfg, ready, "read_case", CASE, checker.dpop)
    assert tool_error(reply) == "delegation_revoked"
    with pytest.raises(DelegationDenied, match="Invalid token"):
        checker.delegated(subject, "case:read")


def test_emergency_stop_of_the_assistant_stops_the_second_agent(
    grant: Any, broker: Broker, checker: Broker, cfg: Settings, admin: httpx2.Client
) -> None:
    """Het token van de tweede agent is in Keycloak nog geldig; de API weigert het toch."""
    session = grant()
    subject = permit(session)
    hand_over(session, broker, cfg)
    to_checker = broker.delegated(session.subject_token, "policy:check", cfg.checker_id)
    with changed_client(admin, cfg, cfg.agent_id, enabled=False):
        fresh = checker.delegated(subject, "case:read")
        reply = call(cfg, fresh, "read_case", CASE, checker.dpop)
        assert tool_error(reply) == "handing_over_agent_not_active"
        assert _a2a(cfg, to_checker, broker.dpop).status_code == 401


def test_emergency_stop_of_the_second_agent(
    grant: Any, broker: Broker, checker: Broker, cfg: Settings, admin: httpx2.Client
) -> None:
    session = grant()
    subject = permit(session)
    hand_over(session, broker, cfg)
    ready = checker.delegated(subject, "case:read")
    to_checker = broker.delegated(session.subject_token, "policy:check", cfg.checker_id)
    with changed_client(admin, cfg, cfg.checker_id, enabled=False):
        assert call(cfg, ready, "read_case", CASE, checker.dpop).status_code == 401
        assert _a2a(cfg, to_checker, broker.dpop).status_code == 401
        with pytest.raises(DelegationDenied, match="Client disabled"):
            broker.delegated(session.subject_token, "policy:check", cfg.checker_id)
    checker._actor = None


def test_agent_card_names_dpop_and_scope(cfg: Settings) -> None:
    card = httpx2.get(
        cfg.checker_url.replace("/a2a", "/.well-known/agent-card.json"), timeout=10
    ).json()
    assert card["supportedInterfaces"][0]["url"] == cfg.checker_url
    assert card["securitySchemes"]["dpop"]["httpAuthSecurityScheme"]["scheme"] == "DPoP"
    assert card["securityRequirements"] == [{"schemes": {"dpop": {"list": ["policy:check"]}}}]
