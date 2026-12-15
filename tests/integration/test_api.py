"""Afdwinging in de dossier-API: mens, agent, taak, scope, DPoP en de bypassgevallen."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx2
import pytest

from delegation.agent.broker import Broker
from delegation.config import Settings
from delegation.dpop import DPoPKey
from delegation.workstation.session import Workstation, WorkstationError
from tests.integration.conftest import MCP_HEADERS, call, tool_error

pytestmark = pytest.mark.integration


def test_protected_resource_metadata(cfg: Settings) -> None:
    base, path = cfg.resource_url.rsplit("/", 1)
    meta = httpx2.get(f"{base}/.well-known/oauth-protected-resource/{path}", timeout=10).json()
    assert meta["resource"] == cfg.resource_url
    assert meta["authorization_servers"] == [cfg.issuer]
    assert meta["dpop_bound_access_tokens_required"] is True


def test_without_token_dpop_challenge(cfg: Settings) -> None:
    reply = httpx2.post(cfg.resource_url, json={}, headers=MCP_HEADERS, timeout=10)
    assert reply.status_code == 401
    head = reply.headers["www-authenticate"]
    assert head.startswith("DPoP ")
    assert "resource_metadata=" in head


def test_allowed_within_delegation(grant: Any, broker: Broker, cfg: Settings) -> None:
    session = grant()
    token = broker.delegated(session.subject_token, "case:read")
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert tool_error(reply) is None


def test_case_id_outside_delegation(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    reply = call(cfg, token, "read_case", {"case_id": "2026-0157"}, broker.dpop)
    assert tool_error(reply) == "case_outside_delegation"


def test_agent_cannot_exceed_user_permissions(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Bram (intake) mag zelf geen notities schrijven; zijn agent dus ook niet."""
    session = grant("bram", "2026-0142")
    read = broker.delegated(session.subject_token, "case:read")
    assert tool_error(call(cfg, read, "read_case", {"case_id": "2026-0142"}, broker.dpop)) is None
    write = broker.delegated(session.subject_token, "note:write")
    reply = call(cfg, write, "add_note", {"case_id": "2026-0142", "text": "x"}, broker.dpop)
    assert tool_error(reply) == "caseworker_may_dit_itself_not"


def test_delegation_only_before_own_caseload(cfg: Settings, lab_secrets: Any) -> None:
    workstation = Workstation(cfg, "bram", lab_secrets.password("bram"))
    workstation.login("2026-0157")
    try:
        with pytest.raises(WorkstationError, match="caseload"):
            workstation.register_item_delegation()
    finally:
        workstation.log_out()


def test_scope_per_tool(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    reply = call(cfg, token, "add_note", {"case_id": "2026-0142", "text": "x"}, broker.dpop)
    assert reply.status_code == 403
    assert 'scope="note:write"' in reply.headers["www-authenticate"]


def test_api_prevents_agent_from_recording_decisions(
    grant: Any, broker: Broker, cfg: Settings, admin: httpx2.Client
) -> None:
    """Zelfs met een geldig ondertekend token mét decision:make weigert de API de agent."""
    path = f"/{cfg.realm}/clients"
    agent = admin.get(path, params={"clientId": cfg.agent_id}).json()[0]
    scopes = {s["name"]: s["id"] for s in admin.get(f"/{cfg.realm}/client-scopes").json()}
    link = f"{path}/{agent['id']}/optional-client-scopes/{scopes['decision:make']}"
    assert admin.put(link).status_code == 204
    try:
        token = broker.delegated(grant().subject_token, "decision:make")
        reply = call(
            cfg,
            token,
            "record_decision",
            {"case_id": "2026-0142", "outcome": "approve"},
            broker.dpop,
        )
        assert tool_error(reply) == "delegated_partij_records_no_decision_fixed"
    finally:
        admin.delete(link)


def test_token_single_use(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    assert tool_error(call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)) is None
    second = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert tool_error(second) == "token_already_used"


def test_concurrent_same_token(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")

    async def attempt() -> str | None:
        return await asyncio.to_thread(
            lambda: tool_error(call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop))
        )

    async def all() -> list[str | None]:
        return list(await asyncio.gather(*(attempt() for _ in range(6))))

    outcomes = asyncio.run(all())
    assert outcomes.count(None) == 1
    assert outcomes.count("token_already_used") == 5


def test_stolen_token_without_dpop_key(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    thief = DPoPKey.new()
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, thief)
    assert reply.status_code == 401
    assert 'error="invalid_token"' in reply.headers["www-authenticate"]


def test_stolen_token_as_bearer(grant: Any, broker: Broker, cfg: Settings) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop, schema="Bearer")
    assert reply.status_code == 401


@pytest.mark.parametrize(
    "options",
    [{"htu": "http://elders:8000/mcp"}, {"htm": "GET"}],
)
def test_dpop_evidence_before_other_request(
    grant: Any, broker: Broker, cfg: Settings, options: dict[str, str]
) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    reply = call(cfg, token, "read_case", {"case_id": "2026-0142"}, broker.dpop, **options)
    assert reply.status_code == 401
    assert 'error="invalid_dpop_proof"' in reply.headers["www-authenticate"]


def test_reused_dpop_evidence(grant: Any, broker: Broker, cfg: Settings) -> None:
    session = grant()
    first = broker.delegated(session.subject_token, "case:read")
    evidence = broker.dpop.evidence("POST", cfg.resource_url, access_token=first.value)
    assert (
        call(
            cfg, first, "read_case", {"case_id": "2026-0142"}, broker.dpop, evidence=evidence
        ).status_code
        == 200
    )
    second = call(cfg, first, "read_case", {"case_id": "2026-0142"}, broker.dpop, evidence=evidence)
    assert second.status_code == 401


def test_subject_token_direct_op_tools(grant: Any, broker: Broker, cfg: Settings) -> None:
    session = grant()
    reply = call(cfg, session.subject_token, "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert reply.status_code == 401


def test_actor_token_direct_op_tools(broker: Broker, cfg: Settings) -> None:
    reply = call(cfg, broker.actor_token(), "read_case", {"case_id": "2026-0142"}, broker.dpop)
    assert reply.status_code == 401


def test_agent_can_no_delegation_manage(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Met geen enkel token dat de agent heeft, kan hij een mandaat aanmaken of intrekken."""
    session = grant()
    api = cfg.resource_url.rsplit("/", 1)[0]
    delegated = broker.delegated(session.subject_token, "case:read").value
    for token in (session.subject_token, broker.actor_token(), delegated):
        create = httpx2.post(
            f"{api}/delegations", headers={"Authorization": f"Bearer {token}"}, timeout=10
        )
        revoke = httpx2.delete(
            f"{api}/delegations/{session.delegation['id']}",
            headers={"Authorization": f"Bearer {token}"},
            timeout=10,
        )
        assert create.status_code == 401, create.text
        assert revoke.status_code == 401, revoke.text
        assert create.headers["www-authenticate"].startswith("Bearer ")
