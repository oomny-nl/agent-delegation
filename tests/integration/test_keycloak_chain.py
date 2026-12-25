"""Wat Keycloak 26.8.3 doet met een keten van twee agents (DESIGN.md sectie 3, proeven 22 tot 31).

Kern: Keycloak geeft de eerste agent wel een token voor de tweede agent als ontvanger, maar dat
token is geen invoer voor een volgende exchange. `act` wordt nooit genest. De keten rust daarom op
een aparte toestemming voor de tweede agent; de tussenstap staat in het mandaatregister.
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
    """Claims lezen voor inspectie."""
    return jwt.decode(token, options={"verify_signature": False})


def exchange(broker: Broker, subject: str, scope: str, actor: bool = True) -> str:
    """Ruwe exchange, desgewenst zonder `actor_token`."""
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
    """De foutmelding van een exchange die Keycloak hoort te weigeren."""
    with pytest.raises(DelegationDenied) as error:
        exchange(broker, subject, scope, actor)
    return str(error.value)


def test_token_for_the_second_agent_has_one_receiver(
    grant: Any, broker: Broker, cfg: Settings
) -> None:
    """Proef 22: de assistent krijgt een token met alleen de tweede agent als ontvanger."""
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
    """Proef 23: een DPoP-gebonden token wisselt Keycloak alleen in voor de eigenaar."""
    session = grant()
    for token in (
        broker.delegated(session.subject_token, "policy:check", cfg.checker_id),
        broker.delegated(session.subject_token, "case:read"),
    ):
        for actor in (True, False):
            error = refused(checker, token.value, actor=actor)
            assert "not issued for the requesting client" in error


class Unbound(Broker):
    """De assistent zonder DPoP-bewijs; alleen bruikbaar als de client dat tijdelijk toestaat."""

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
    """Proef 24: ook zonder DPoP-binding stopt de keten, want het token heeft geen `may_act`."""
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
    """Proef 25: `delegation:client` werkt alleen bij een client die toestemming vraagt."""
    session = grant()
    with linked_scope(admin, cfg, cfg.agent_id, "delegation:client"):
        error = refused(
            broker, session.subject_token, f"policy:check delegation:client:{cfg.checker_id}"
        )
    assert error.startswith("invalid_scope")


def test_two_agents_in_one_login_denied(cfg: Settings, lab_secrets: LabSecrets) -> None:
    """Proef 26: één inlogverzoek kan elk van beide agents machtigen, maar niet allebei."""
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
    """Zet met vaste mappers een `may_act` voor de tweede agent in tokens met `policy:check`."""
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
    """Zet de `may-act` client policy tijdelijk uit."""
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
    """Proef 27: een vast ingestelde `may_act` voor de tweede agent weigert de client policy."""
    session = grant()
    with forged_may_act(admin, cfg), pytest.raises(DelegationDenied, match="may_act"):
        broker.delegated(session.subject_token, "policy:check", cfg.checker_id)


def test_without_safeguards_act_is_replaced_not_nested(
    grant: Any, broker: Broker, checker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    """Proef 28: met DPoP en client policy uit lukt de tweede hop, maar raakt de eerste kwijt.

    Audience, scope en `cnf` horen dan bij de tweede agent; de looptijd eindigt met die van het
    ingewisselde token. In `act` staat alleen de tweede agent.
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
    """Proef 29: een tweede toestemming machtigt de tweede agent, in dezelfde sessie."""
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
    """Proef 30: na de tweede toestemming geen nieuw subject token meer voor de eerste agent.

    Het token dat er al was, blijft tot zijn verlooptijd inwisselbaar; beheer blijft ook werken.
    """
    session = grant()
    session.workstation.permit_handover(session.delegation["id"])
    with pytest.raises(WorkstationError, match="no longer has requested consent"):
        session.workstation._refine(f"openid delegation:client:{cfg.agent_id} task:2026-0142")
    assert read(broker.delegated(session.subject_token, "case:read").value)["act"]
    assert "delegation:manage" in read(session.workstation.management_token())["scope"]


def test_subject_tokens_are_not_interchangeable(
    grant: Any, broker: Broker, checker: Broker
) -> None:
    """Proef 29, vervolg: elke agent kan alleen zijn eigen subject token inwisselen."""
    session = grant()
    session.workstation.permit_handover(session.delegation["id"])
    assert "not allowed by the may_act" in refused(
        broker, session.workstation.checker_subject_token()
    )
    assert "not allowed by the may_act" in refused(checker, session.subject_token)


def test_keycloak_does_not_link_the_two_agents(
    grant: Any, broker: Broker, checker: Broker, admin: httpx2.Client, cfg: Settings
) -> None:
    """Proef 31: de eerste agent uitzetten raakt de tweede in Keycloak niet; de API wel.

    De tweede agent uitzetten maakt ook het token vóór hem onmogelijk.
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
