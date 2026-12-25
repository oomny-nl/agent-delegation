"""Fixtures voor integratietests tegen de echte compose-keten (Keycloak, API en agents)."""

from __future__ import annotations

import os
import time
from collections.abc import Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import httpx2
import pytest

from delegation.agent.broker import Broker, DelegatedToken, discover
from delegation.bootstrap.keycloak import admin_client
from delegation.config import Settings
from delegation.dpop import DPoPKey
from delegation.lab_secrets import CHECKER_KID, LabSecrets
from delegation.workstation.session import Workstation, WorkstationError

MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "MCP-Protocol-Version": "2025-11-25",
}


@pytest.fixture(scope="session")
def cfg() -> Settings:
    return Settings.from_environment()


@pytest.fixture(scope="session")
def lab_secrets(cfg: Settings) -> LabSecrets:
    return LabSecrets(cfg.lab_secrets_dir)


@pytest.fixture(scope="session")
def admin(cfg: Settings) -> httpx2.Client:
    return admin_client(cfg, "admin", os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"])


@pytest.fixture(scope="session")
def broker(cfg: Settings, lab_secrets: LabSecrets) -> Broker:
    return Broker(
        cfg.agent_id,
        lab_secrets.agent_client_key(),
        lab_secrets.agent_dpop(),
        discover(cfg.resource_url),
    )


@pytest.fixture(scope="session")
def checker(cfg: Settings, lab_secrets: LabSecrets) -> Broker:
    """De tokenmakelaar van de tweede agent, met diens eigen sleutels."""
    return Broker(
        cfg.checker_id,
        lab_secrets.checker_client_key(),
        lab_secrets.checker_dpop(),
        discover(cfg.resource_url),
        CHECKER_KID,
    )


@contextmanager
def changed_client(
    admin: httpx2.Client, cfg: Settings, client_id: str, **changes: Any
) -> Generator[None]:
    """Wijzig een client tijdelijk in Keycloak en zet hem daarna terug."""
    path = f"/{cfg.realm}/clients"
    client = admin.get(path, params={"clientId": client_id}).json()[0]
    attributes = {**client["attributes"], **changes.pop("attributes", {})}
    changed = {**client, **changes, "attributes": attributes}
    admin.put(f"{path}/{client['id']}", json=changed).raise_for_status()
    try:
        yield
    finally:
        admin.put(f"{path}/{client['id']}", json=client).raise_for_status()


@contextmanager
def linked_scope(
    admin: httpx2.Client, cfg: Settings, client_id: str, scope: str
) -> Generator[None]:
    """Koppel een scope tijdelijk aan een client, als proef op de laag erachter."""
    path = f"/{cfg.realm}/clients"
    client = admin.get(path, params={"clientId": client_id}).json()[0]
    scopes = {s["name"]: s["id"] for s in admin.get(f"/{cfg.realm}/client-scopes").json()}
    link = f"{path}/{client['id']}/optional-client-scopes/{scopes[scope]}"
    admin.put(link).raise_for_status()
    try:
        yield
    finally:
        admin.delete(link).raise_for_status()


@dataclass
class Session:
    """Een ingelogde medewerker met een actief mandaat."""

    workstation: Workstation
    delegation: dict[str, Any]
    subject_token: str


@pytest.fixture
def grant(cfg: Settings, lab_secrets: LabSecrets) -> Iterator[Any]:
    """Fabriek: log in, registreer een mandaat en wacht tot het geldig is. Ruimt sessies op."""
    sessions: list[tuple[Workstation, str]] = []

    def create(user: str = "sanne", task: str = "2026-0142", wait: bool = True) -> Session:
        workstation = Workstation(cfg, user, lab_secrets.password(user))
        workstation.login(task)
        delegation = workstation.register_item_delegation()
        if wait:
            time.sleep(max(0.0, delegation["valid_from"] - time.time() + 0.1))
        sessions.append((workstation, delegation["id"]))
        return Session(workstation, delegation, workstation.subject_token())

    yield create
    for workstation, delegation_id in sessions:
        if workstation.session is None:
            continue  # al ingetrokken en uitgelogd in de test
        try:
            workstation.revoke(delegation_id)
        except WorkstationError:
            workstation.log_out()  # mandaat was al ingetrokken; sessie alsnog beëindigen


def call(
    cfg: Settings,
    token: DelegatedToken | str,
    tool: str,
    arguments: dict[str, Any],
    key: DPoPKey,
    **options: Any,
) -> httpx2.Response:
    """Ruwe JSON-RPC `tools/call` met zelfgekozen token, schema en DPoP-bewijs."""
    value = token.value if isinstance(token, DelegatedToken) else token
    evidence = options.get("evidence") or key.evidence(
        options.get("htm", "POST"), options.get("htu", cfg.resource_url), access_token=value
    )
    headers = {
        **MCP_HEADERS,
        "Authorization": f"{options.get('schema', 'DPoP')} {value}",
        "DPoP": evidence,
    }
    body = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    }
    return httpx2.post(cfg.resource_url, json=body, headers=headers, timeout=30)


def tool_error(reply: httpx2.Response) -> str | None:
    """Reden van een toolweigering, of None als de tool slaagde."""
    assert reply.status_code == 200, reply.text
    result = reply.json()["result"]
    if not result.get("isError"):
        return None
    return result["content"][0]["text"].rsplit(": ", 1)[-1]
