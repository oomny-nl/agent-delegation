"""Doorgeven aan een tweede agent: toestemming, deeltaak en toelating in de dossier-API."""

from __future__ import annotations

import asyncio
import dataclasses
import time
import uuid
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

import pytest
from starlette.testclient import TestClient

from delegation.agent.graph import tool_scopes
from delegation.config import Settings
from delegation.dpop import ValidatedEvidence
from delegation.server.app import Service, create_app
from delegation.server.storage import Handover, Storage
from delegation.server.tokens import Checked

BASE = "http://case-mcp:8000"
AGENT, CHECKER = "case_assistant", "policy_checker"
PERMIT = {"sub": "sub-sanne", "sid": "session-1", "task": "2026-0142"}


@pytest.fixture
def storage(tmp_path: Path) -> Storage:
    return Storage(tmp_path / "delegation.db", max_skew=2)


def delegation(storage: Storage) -> dict[str, Any]:
    case_data = {
        "caseworker": "sub-sanne",
        "user": "sanne",
        "name": "Sanne de Vries",
        "agent": AGENT,
        "case_id": "2026-0142",
        "sid": "session-1",
    }
    return storage.register_item_delegation(case_data, set())


def claims(agent: str = CHECKER, iat: float | None = None, **otherwise: Any) -> dict[str, Any]:
    issued = int(time.time()) + 10 if iat is None else int(iat)
    return {
        "iss": "http://keycloak:8080/realms/lindevoort",
        "sub": "sub-sanne",
        "act": {"client_id": agent},
        "iat": issued,
        "exp": issued + 60,
        "jti": str(uuid.uuid4()),
        "scope": "case:read note:write case:handover decision:make",
        **otherwise,
    }


def permitted(storage: Storage) -> tuple[dict[str, Any], Handover]:
    m = delegation(storage)
    assert storage.permit_handover(m["id"], PERMIT, CHECKER, {"decision": "x"}) is None
    handover = storage.register_handover(m["id"], claims(AGENT), "2026-0142", {"decision": "x"})
    assert handover is not None
    return m, handover


def test_no_handover_without_permission(storage: Storage) -> None:
    m = delegation(storage)
    assert storage.register_handover(m["id"], claims(AGENT), "2026-0142", {}) is None
    assert storage.latest_handover("sub-sanne", CHECKER) is None
    assert storage.auditlog() == []


@pytest.mark.parametrize(
    "otherwise", [{"sub": "sub-bram"}, {"sid": "session-2"}, {"task": "2026-0143"}, {"sid": None}]
)
def test_permission_belongs_to_caseworker_session_and_task(
    storage: Storage, otherwise: dict[str, Any]
) -> None:
    m = delegation(storage)
    reason = storage.permit_handover(m["id"], {**PERMIT, **otherwise}, CHECKER, {})
    assert reason is not None
    assert storage.register_handover(m["id"], claims(AGENT), "2026-0142", {}) is None


def test_no_permission_on_a_revoked_delegation(storage: Storage) -> None:
    m = delegation(storage)
    storage.revoke(m["id"], "sub-sanne")
    assert storage.permit_handover(m["id"], PERMIT, CHECKER, {}) is not None


def test_handover_ends_with_the_token_and_names_the_permitted_agent(storage: Storage) -> None:
    m = delegation(storage)
    storage.permit_handover(m["id"], PERMIT, CHECKER, {"decision": "handover_permitted"})
    token = claims(AGENT)
    handover = storage.register_handover(m["id"], token, "2026-0142", {"decision": "allowed"})
    assert handover is not None
    assert (handover.from_agent, handover.to_agent) == (AGENT, CHECKER)
    assert handover.expires_at == token["exp"]
    assert storage.latest_handover("sub-sanne", CHECKER) == handover
    assert storage.latest_handover("sub-bram", CHECKER) is None
    record = storage.auditlog()[-1]
    assert (record["handover"], record["to_agent"]) == (handover.id, CHECKER)


def test_second_agent_admitted_once_per_token(storage: Storage) -> None:
    _, handover = permitted(storage)
    c = claims()
    first = storage.admit_handover(c, "2026-0142", handover, True)
    assert (first.allowed, first.reason) == (True, "within_handover")
    assert storage.admit_handover(c, "2026-0142", handover, True).reason == "token_already_used"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"case_id": "2026-0157"}, "case_outside_handover"),
        ({"chain_active": False}, "handing_over_agent_not_active"),
        ({"expired": True}, "handover_expired"),
        ({"iat": 1}, "token_out_earlier_delegation"),
        ({"revoked": True}, "delegation_revoked"),
        ({"sub": "sub-bram"}, "no_delegation"),
    ],
)
def test_second_agent_denied(storage: Storage, change: dict[str, Any], reason: str) -> None:
    m, handover = permitted(storage)
    if change.get("revoked"):
        storage.revoke(m["id"], "sub-sanne")
    if change.get("expired"):
        handover = dataclasses.replace(handover, expires_at=int(time.time()) - 1)
    c = claims(iat=change.get("iat"), sub=change.get("sub", "sub-sanne"))
    decision = storage.admit_handover(
        c, change.get("case_id", "2026-0142"), handover, change.get("chain_active", True)
    )
    assert (decision.allowed, decision.reason) == (False, reason)


def test_token_single_use_without_register(storage: Storage) -> None:
    c = claims()
    assert storage.token_single_use(c)
    assert not storage.token_single_use(c)


class _Check:
    """Laat elk token door als de agent uit `Authorization`; de tokencontrole test elders."""

    def __init__(self) -> None:
        self.active = True
        self.asked: list[str] = []

    def agent_token(self, authorization: str, *_a: Any) -> Checked:
        evidence = ValidatedEvidence("jkt", str(uuid.uuid4()), int(time.time()))
        return Checked(claims(authorization.split()[1]), evidence)

    def caseworker_token(self, *_a: Any) -> Checked:
        return Checked({**PERMIT, "preferred_username": "sanne"})

    def active_sessions(self, _sub: str) -> dict[str, frozenset[str]]:
        return {"session-1": frozenset({"workstation"})}

    def still_active(self, token: str) -> bool:
        self.asked.append(token)
        return self.active


@pytest.fixture
def service(tmp_path: Path) -> Service:
    d = Service(
        Settings(
            keycloak_url="http://keycloak:8080",
            realm="lindevoort",
            resource_url=f"{BASE}/mcp",
            lab_secrets_dir=tmp_path / "lab_secrets",
            db_path=tmp_path / "db" / "delegation.db",
            max_skew=2,
            anchor_path=tmp_path / "anchor" / "anchor.log",
        )
    )
    d._check = cast(Any, _Check())
    return d


@pytest.fixture
def client(service: Service) -> Any:
    with TestClient(create_app(service), base_url=BASE) as c:
        delegation_id = c.post("/delegations").json()["id"]
        c.headers["x-delegation"] = delegation_id
        yield c


def permit(client: TestClient) -> None:
    reply = client.put(f"/delegations/{client.headers['x-delegation']}/handover")
    assert reply.status_code == 200, reply.text


def tool(client: TestClient, agent: str, name: str, **arguments: str) -> str | None:
    """Roep een tool aan als deze agent; geeft de reden van weigering, of None."""
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": name, "arguments": {"case_id": "2026-0142", **arguments}},
    }
    headers = {"accept": "application/json, text/event-stream", "authorization": f"DPoP {agent}"}
    result = client.post("/mcp", json=body, headers=headers).json()["result"]
    return result["content"][0]["text"].rsplit(": ", 1)[-1] if result.get("isError") else None


def test_model_does_not_see_the_handover_tool(client: TestClient) -> None:
    """Doorgeven is een stap van de agentcode; de toolschema's voor het model wijzigen niet."""
    headers = {"accept": "application/json, text/event-stream", "authorization": f"DPoP {AGENT}"}
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
    listed = client.post("/mcp", json=body, headers=headers).json()["result"]["tools"]
    entries = [
        SimpleNamespace(
            name=t["name"],
            description=t.get("description"),
            input_schema=t["inputSchema"],
            meta=t.get("_meta"),
        )
        for t in listed
    ]

    class _Client:
        async def list_tools(self) -> Any:
            return SimpleNamespace(tools=entries)

    scopes, functions = asyncio.run(tool_scopes(cast(Any, _Client())))
    assert scopes["hand_over_case"] == "case:handover"
    names = {f["function"]["name"] for f in functions}
    assert names == {"read_case", "add_note", "record_decision"}


def test_chain_in_the_audit(client: TestClient, service: Service) -> None:
    permit(client)
    assert tool(client, AGENT, "hand_over_case") is None
    assert tool(client, CHECKER, "read_case") is None
    permission, handed, read = service.storage.auditlog()[-3:]
    assert (permission["decision"], permission["to_agent"]) == ("handover_permitted", CHECKER)
    assert (handed["agent"], handed["to_agent"], handed["user"]) == (AGENT, CHECKER, "sanne")
    assert (read["agent"], read["via"], read["user"]) == (CHECKER, AGENT, "sanne")
    assert read["handover"] == handed["handover"]


def test_handover_denied_by_default_with_audit(client: TestClient, service: Service) -> None:
    assert tool(client, AGENT, "hand_over_case") == "handover_not_permitted_by_caseworker"
    record = service.storage.auditlog()[-1]
    assert (record["decision"], record["agent"]) == ("denied", AGENT)
    assert tool(client, CHECKER, "read_case") == "no_handover"


@pytest.mark.parametrize(
    ("name", "arguments"),
    [
        ("add_note", {"text": "x"}),
        ("hand_over_case", {}),
        ("record_decision", {"outcome": "approve"}),
    ],
)
def test_second_agent_only_reads_even_with_the_scope(
    client: TestClient, service: Service, name: str, arguments: dict[str, str]
) -> None:
    permit(client)
    assert tool(client, AGENT, "hand_over_case") is None
    assert tool(client, CHECKER, name, **arguments) == "second_agent_only_reads"
    assert service.storage.auditlog()[-1]["via"] == AGENT
    assert service.storage.notes("2026-0142") == []


def test_inactive_assistant_stops_the_chain(client: TestClient, service: Service) -> None:
    """De API vraagt bij elke actie naar het token waarmee de assistent de deeltaak aanmeldde."""
    permit(client)
    assert tool(client, AGENT, "hand_over_case") is None
    check = cast(Any, service._check)
    check.active = False
    assert tool(client, CHECKER, "read_case") == "handing_over_agent_not_active"
    assert check.asked == [AGENT]


def test_restart_of_the_api_ends_the_handover(client: TestClient, service: Service) -> None:
    permit(client)
    assert tool(client, AGENT, "hand_over_case") is None
    service._handover_tokens = {}
    assert tool(client, CHECKER, "read_case") == "handing_over_agent_not_active"


def test_permission_on_an_unknown_delegation(client: TestClient, service: Service) -> None:
    assert client.put("/delegations/elders/handover").status_code == 404
    record = service.storage.auditlog()[-1]
    assert (record["decision"], record["layer"]) == ("denied", "api-admin")
