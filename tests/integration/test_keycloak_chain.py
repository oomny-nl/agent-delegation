"""What Keycloak 26.8.3 does with a chain of two agents (DESIGN.md section 3, proofs 22 to 31).

In short: Keycloak gives the first agent a token with the second agent as receiver, but that token
is no input for a next exchange. `act` is never nested. The chain therefore relies on a separate
consent for the second agent; the intermediate step is in the delegation registry.
"""

from __future__ import annotations

import time
from collections.abc import Generator
from contextlib import contextmanager
from typing import Any

import httpx2
import jwt
import pytest

from delegation.agent.broker import (
    ACCESS_TOKEN_TYPE,
    TOKEN_EXCHANGE,
    Broker,
    DelegationDenied,
)
from delegation.config import Settings
from delegation.lab_secrets import LabSecrets
from delegation.workstation.session import Workstation, WorkstationError
from tests.integration.conftest import changed_client, linked_scope

pytestmark = pytest.mark.integration


def read(token: str) -> dict[str, Any]:
    """Read claims for inspection."""
    return jwt.decode(token, options={"verify_signature": False})


def exchange(broker: Broker, subject: str, scope: str, actor: bool = True) -> str:
    """Raw exchange, optionally without `actor_token`."""
    data = {
        "grant_type": TOKEN_EXCHANGE,
        "subject_token": subject,
        "subject_token_type": ACCESS_TOKEN_TYPE,
        "scope": scope,
    }
    if actor:
        data |= {"actor_token": broker.actor_token(), "actor_token_type": ACCESS_TOKEN_TYPE}
    return broker._post(data)["access_token"]


def refused(broker: Broker, subject: str, scope: str = "case:read", actor: bool = True) -> str:
    """The error message of an exchange that Keycloak must refuse."""
    with pytest.raises(DelegationDenied) as error:
        exchange(broker, subject, scope, actor)
    return str(error.value)


def test_token_for_the_second_agent_has_one_receiver(
    grant: Any, broker: Broker, cfg: Settings
) -> None:
    """Proof 22: the assistant gets a token with the second agent as its only receiver."""
    token = broker.delegated(grant().subject_token, "policy:check", cfg.checker_id)
    claims = read(token.value)
    assert claims["aud"] == cfg.checker_id
    assert claims["scope"] == "policy:check"
    assert claims["act"]["client_id"] == cfg.agent_id
    assert claims["cnf"]["jkt"] == broker.dpop.jkt
    assert claims["exp"] - claims["iat"] == 60
    assert "may_act" not in claims


def test_bound_token_of_the_first_agent_is_no_input_for_the_second(
    grant: Any, broker: Broker, checker: Broker, cfg: Settings
) -> None:
    """Proof 23: Keycloak exchanges a DPoP-bound token for its owner only."""
    session = grant()
    for token in (
        broker.delegated(session.subject_token, "policy:check", cfg.checker_id),
        broker.delegated(session.subject_token, "case:read"),
    ):
        for actor in (True, False):
            error = refused(checker, token.value, actor=actor)
            assert "not issued for the requesting client" in error


class Unbound(Broker):
    """The assistant without a DPoP proof; only usable if the client temporarily allows that."""

    def _post(self, data: dict[str, str]) -> dict[str, Any]:
        reply = httpx2.post(
            self.meta.token_endpoint, data={**self.credentials(), **data}, timeout=30
        )
        if reply.status_code != 200:
            error = reply.json()
            raise DelegationDenied(error["error"], error["error_description"], reply.status_code)
        return reply.json()


def _without_dpop(broker: Broker) -> Unbound:
    return Unbound(broker.agent_id, broker.client_key, broker.dpop, broker.meta)


def test_unbound_token_lacks_may_act_for_the_second_agent(
    grant: Any, broker: Broker, checker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    """Proof 24: also without DPoP binding the chain stops, because the token has no `may_act`."""
    off = {"dpop.bound.access.tokens": "false"}
    with changed_client(admin, cfg, cfg.agent_id, attributes=off):
        assistant = _without_dpop(broker)
        token = assistant.delegated(grant().subject_token, "policy:check", cfg.checker_id).value
        assert "cnf" not in read(token)
        assert "Invalid may_act claim" in refused(checker, token)
        assert "delegation claim is not allowed" in refused(checker, token, actor=False)


def test_first_agent_cannot_request_may_act_for_the_second(
    grant: Any, broker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    """Proof 25: `delegation:client` only works for a client that asks for consent."""
    session = grant()
    with linked_scope(admin, cfg, cfg.agent_id, "delegation:client"):
        error = refused(
            broker, session.subject_token, f"policy:check delegation:client:{cfg.checker_id}"
        )
    assert error.startswith("invalid_scope")


def test_two_agents_in_one_login_denied(cfg: Settings, lab_secrets: LabSecrets) -> None:
    """Proof 26: one sign-in request can authorize either agent, but not both."""
    workstation = Workstation(cfg, "sanne", lab_secrets.password("sanne"))
    first, second = (f"delegation:client:{agent}" for agent in (cfg.agent_id, cfg.checker_id))
    with workstation._browser() as browser:
        for one in (first, second):
            form, _, _ = workstation._request(browser, f"openid {one} task:2026-0142")
            assert form.status_code == 200
        reply, state, _ = workstation._request(browser, f"openid {first} {second} task:2026-0142")
    with pytest.raises(WorkstationError, match="invalid_scope"):
        workstation.authorization_code(reply, state)


@contextmanager
def forged_may_act(admin: httpx2.Client, cfg: Settings) -> Generator[None]:
    """Put a `may_act` for the second agent in `policy:check` tokens with hardcoded mappers."""
    clients = f"/{cfg.realm}/clients"
    internal = admin.get(clients, params={"clientId": cfg.checker_id}).json()[0]["id"]
    account = admin.get(f"{clients}/{internal}/service-account-user").json()["id"]
    scopes = {s["name"]: s["id"] for s in admin.get(f"/{cfg.realm}/client-scopes").json()}
    base = f"/{cfg.realm}/client-scopes/{scopes['policy:check']}/protocol-mappers/models"
    created = []
    for claim, value in (("may_act.sub", account), ("may_act.client_id", cfg.checker_id)):
        mapper = {
            "name": f"forged-{claim}",
            "protocol": "openid-connect",
            "protocolMapper": "oidc-hardcoded-claim-mapper",
            "config": {
                "claim.name": claim,
                "claim.value": value,
                "jsonType.label": "String",
                "access.token.claim": "true",
            },
        }
        reply = admin.post(base, json=mapper)
        reply.raise_for_status()
        created.append(reply.headers["location"].rsplit("/", 1)[-1])
    try:
        yield
    finally:
        for mapper_id in created:
            admin.delete(f"{base}/{mapper_id}").raise_for_status()


@contextmanager
def without_client_policies(admin: httpx2.Client, cfg: Settings) -> Generator[None]:
    """Disable the `may-act` client policy temporarily."""
    path = f"/{cfg.realm}/client-policies/policies"
    policies = admin.get(path).json()
    admin.put(path, json={"policies": []}).raise_for_status()
    try:
        yield
    finally:
        admin.put(path, json=policies).raise_for_status()


def test_may_act_executor_stops_forged_chain(
    grant: Any, broker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    """Proof 27: the client policy refuses a hardcoded `may_act` for the second agent."""
    session = grant()
    with forged_may_act(admin, cfg), pytest.raises(DelegationDenied, match="may_act"):
        broker.delegated(session.subject_token, "policy:check", cfg.checker_id)


def test_without_safeguards_act_is_replaced_not_nested(
    grant: Any, broker: Broker, checker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    """Proof 28: with DPoP and client policy off the second hop works, but the first agent is lost.

    Audience, scope and `cnf` then belong to the second agent; the lifetime ends with that of the
    exchanged token. `act` holds only the second agent.
    """
    off = {"dpop.bound.access.tokens": "false"}
    with (
        changed_client(admin, cfg, cfg.agent_id, attributes=off),
        forged_may_act(admin, cfg),
        without_client_policies(admin, cfg),
    ):
        assistant = _without_dpop(broker)
        first = assistant.delegated(grant().subject_token, "policy:check", cfg.checker_id).value
        assert read(first)["act"]["client_id"] == cfg.agent_id
        assert "delegation claim is not allowed" in refused(checker, first, actor=False)
        time.sleep(2.1)
        claims = read(exchange(checker, first, "case:read"))
    assert set(claims["act"]) == {"sub", "client_id"}
    assert claims["act"]["client_id"] == cfg.checker_id
    assert claims["aud"] == cfg.resource_url
    assert claims["scope"] == "case:read"
    assert claims["cnf"]["jkt"] == checker.dpop.jkt
    assert claims["exp"] == read(first)["exp"]
    assert claims["exp"] - claims["iat"] < 60


def test_second_consent_in_the_same_session(grant: Any, checker: Broker, cfg: Settings) -> None:
    """Proof 29: a second consent authorizes the second agent, in the same session."""
    session = grant()
    screen = session.workstation.permit_handover(session.delegation["id"])
    assert f"{cfg.checker_id} namens u laten handelen" in screen
    assert "2026-0142" in screen
    subject = read(session.workstation.checker_subject_token())
    assert subject["sid"] == read(session.subject_token)["sid"]
    assert subject["aud"] == cfg.checker_id
    assert subject["may_act"]["client_id"] == cfg.checker_id
    claims = read(checker.delegated(session.workstation.checker_subject_token(), "case:read").value)
    assert claims["sub"] == subject["sub"]
    assert claims["act"]["client_id"] == cfg.checker_id
    assert claims["aud"] == cfg.resource_url


def test_last_consent_replaces_the_previous(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Proof 30: after the second consent no new subject token for the first agent.

    The token that already existed can be exchanged until it expires; management keeps working too.
    """
    session = grant()
    session.workstation.permit_handover(session.delegation["id"])
    with pytest.raises(WorkstationError, match="no longer has requested consent"):
        session.workstation._downscope(f"openid delegation:client:{cfg.agent_id} task:2026-0142")
    assert read(broker.delegated(session.subject_token, "case:read").value)["act"]
    assert "delegation:manage" in read(session.workstation.management_token())["scope"]


def test_subject_tokens_are_not_interchangeable(
    grant: Any, broker: Broker, checker: Broker
) -> None:
    """Proof 29, continued: each agent can only exchange its own subject token."""
    session = grant()
    session.workstation.permit_handover(session.delegation["id"])
    assert "not allowed by the may_act" in refused(
        broker, session.workstation.checker_subject_token()
    )
    assert "not allowed by the may_act" in refused(checker, session.subject_token)


def test_keycloak_does_not_link_the_two_agents(
    grant: Any, broker: Broker, checker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    """Proof 31: disabling the first agent affects the second in the API, but not in Keycloak.

    Disabling the second agent also makes the token addressed to it impossible.
    """
    session = grant()
    session.workstation.permit_handover(session.delegation["id"])
    subject = session.workstation.checker_subject_token()
    with changed_client(admin, cfg, cfg.agent_id, enabled=False):
        assert read(checker.delegated(subject, "case:read").value)["act"]
    with (
        changed_client(admin, cfg, cfg.checker_id, enabled=False),
        pytest.raises(DelegationDenied, match="Client disabled"),
    ):
        broker.delegated(session.subject_token, "policy:check", cfg.checker_id)
