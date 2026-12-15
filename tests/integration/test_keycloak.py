"""Gedrag van Keycloak 26.8.2 waarop het ontwerp leunt (ONTWERP.md sectie 3, proeven 1 tot 21)."""

from __future__ import annotations

import time
import uuid
from typing import Any

import httpx2
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from delegation.agent.broker import ASSERTION_TYPE, Broker, DelegationDenied
from delegation.config import Settings
from delegation.lab_secrets import AGENT_KID, LabSecrets
from delegation.workstation.session import Workstation, WorkstationError

pytestmark = pytest.mark.integration


def read(token: str) -> dict[str, Any]:
    """Claims lezen voor inspectie; de handtekening controleert de API, niet deze test."""
    return jwt.decode(token, options={"verify_signature": False})


def test_subject_token_has_may_act_and_only_the_agent_as_audience(grant: Any) -> None:
    session = grant()
    claims = read(session.subject_token)
    assert claims["may_act"]["client_id"] == "case_assistant"
    assert claims["aud"] == "case_assistant"
    assert "delegation:manage" not in claims["scope"]
    assert claims["task"] == "2026-0142"


def test_management_token_without_delegation(grant: Any, cfg: Settings) -> None:
    claims = read(grant().workstation.management_token())
    assert "may_act" not in claims
    assert "act" not in claims
    assert "delegation:manage" in claims["scope"].split()
    assert cfg.resource_url in (
        [claims["aud"]] if isinstance(claims["aud"], str) else claims["aud"]
    )


def test_delegated_token_is_narrow_short_and_bound(
    grant: Any, broker: Broker, cfg: Settings
) -> None:
    token = broker.delegated(grant().subject_token, "case:read")
    claims = read(token.value)
    assert claims["act"]["client_id"] == "case_assistant"
    assert claims["aud"] == cfg.resource_url
    assert set(claims["scope"].split()) == {"case:read"}
    assert claims["exp"] - claims["iat"] == 60
    assert claims["cnf"]["jkt"] == broker.dpop.jkt
    assert "task" not in claims
    assert "sid" not in claims


def test_exchange_returns_no_refresh_token(grant: Any, broker: Broker) -> None:
    reply = broker._post(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": grant().subject_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "actor_token": broker.actor_token(),
            "actor_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "scope": "case:read",
        }
    )
    assert "refresh_token" not in reply


def test_agent_has_no_decision_scope(grant: Any, broker: Broker) -> None:
    with pytest.raises(DelegationDenied) as error:
        broker.delegated(grant().subject_token, "decision:make")
    assert error.value.error == "invalid_scope"


def test_agent_chain_denied(grant: Any, broker: Broker) -> None:
    delegated = broker.delegated(grant().subject_token, "case:read")
    with pytest.raises(DelegationDenied, match="may_act"):
        broker.delegated(delegated.value, "case:read")


def test_exchange_without_dpop_evidence_denied(grant: Any, broker: Broker, cfg: Settings) -> None:
    session = grant()
    reply = httpx2.post(
        broker.meta.token_endpoint,
        data={
            "client_id": cfg.agent_id,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": broker._assertion(),
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": session.subject_token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "actor_token": broker.actor_token(),
            "actor_token_type": "urn:ietf:params:oauth:token-type:access_token",
        },
        timeout=30,
    )
    assert reply.status_code == 400
    assert "DPoP" in reply.json()["error_description"]


def test_agent_without_key_comes_er_not_in(broker: Broker, cfg: Settings) -> None:
    foreign = ec.generate_private_key(ec.SECP256R1())
    now = int(time.time())
    assertion = jwt.encode(
        {
            "iss": cfg.agent_id,
            "sub": cfg.agent_id,
            "aud": broker.meta.issuer,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + 60,
        },
        foreign,
        algorithm="ES256",
        headers={"kid": AGENT_KID},
    )
    reply = httpx2.post(
        broker.meta.token_endpoint,
        data={
            "grant_type": "client_credentials",
            "client_id": cfg.agent_id,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion,
        },
        headers={"DPoP": broker.dpop.evidence("POST", broker.meta.token_endpoint)},
        timeout=30,
    )
    assert reply.status_code in (400, 401)
    assert reply.json()["error"] == "invalid_client"


def test_may_act_executor_denies_unconsented_may_act(
    admin: httpx2.Client, cfg: Settings, grant: Any
) -> None:
    """Een hardcoded `may_act`-mapper omzeilt consent en FGAP; de client policy vangt dat af."""
    path = f"/{cfg.realm}/clients"
    workstation = admin.get(path, params={"clientId": cfg.workstation_id}).json()[0]
    mapper = {
        "name": "false_value-may-act",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-hardcoded-claim-mapper",
        "config": {
            "claim.name": "may_act.client_id",
            "claim.value": "case_assistant",
            "jsonType.label": "String",
            "access.token.claim": "true",
        },
    }
    reply = admin.post(f"{path}/{workstation['id']}/protocol-mappers/models", json=mapper)
    assert reply.status_code == 201, reply.text
    mapper_id = reply.headers["location"].rsplit("/", 1)[-1]
    try:
        with pytest.raises(WorkstationError, match=r"tokenverzoek geweigerd"):
            grant()
    finally:
        admin.delete(f"{path}/{workstation['id']}/protocol-mappers/models/{mapper_id}")
        # De login zelf slaagde; zonder refresh token kan de werkplek die sessie niet uitloggen.
        # Een achtergebleven werkpleksessie blokkeert elke volgende mandaatregistratie van Sanne.
        sanne = admin.get(f"/{cfg.realm}/users", params={"username": "sanne", "exact": "true"})
        admin.post(f"/{cfg.realm}/users/{sanne.json()[0]['id']}/logout").raise_for_status()


def test_exchange_without_scope(grant: Any, broker: Broker, cfg: Settings) -> None:
    """Proef 2: zonder `scope` een kort gedelegeerd token, maar nooit een token voor de API.

    De audience-mapper zit alleen aan de toolscopes: zonder toolscope is de API geen audience.
    """
    request = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": grant().subject_token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "actor_token": broker.actor_token(),
        "actor_token_type": "urn:ietf:params:oauth:token-type:access_token",
    }
    reply = broker._post(request)
    claims = read(reply["access_token"])
    assert "refresh_token" not in reply
    assert claims["act"]["client_id"] == "case_assistant"
    assert claims["exp"] - claims["iat"] == 60
    assert "sid" not in claims
    assert claims["jti"].startswith("trrtte:")
    assert cfg.resource_url not in str(claims.get("aud"))
    with pytest.raises(DelegationDenied, match="audience not available"):
        broker._post({**request, "audience": broker.meta.resource})


def test_foreign_resource_parameter_becomes_ignored(
    grant: Any, broker: Broker, cfg: Settings
) -> None:
    """Proef 17: Keycloak negeert `resource`; de binding aan de API komt uit `aud`.

    Een `audience` die geen client in de realm is, weigert Keycloak wel.
    """
    request = {
        "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
        "subject_token": grant().subject_token,
        "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "actor_token": broker.actor_token(),
        "actor_token_type": "urn:ietf:params:oauth:token-type:access_token",
        "scope": "case:read",
        "audience": broker.meta.resource,
        "resource": "http://elders.example/mcp",
    }
    reply = broker._post(request)
    assert read(reply["access_token"])["aud"] == cfg.resource_url
    with pytest.raises(DelegationDenied, match="Audience not found"):
        broker._post({**request, "audience": "http://elders.example/mcp"})


def test_invalid_task_value_denied(
    admin: httpx2.Client, cfg: Settings, lab_secrets: LabSecrets
) -> None:
    """Proef 6: een taak die niet aan het patroon voldoet, levert geen login op."""
    workstation = Workstation(cfg, "sanne", lab_secrets.password("sanne"))
    try:
        with pytest.raises(WorkstationError):
            workstation.login("no-case_id")
    finally:
        sanne = admin.get(f"/{cfg.realm}/users", params={"username": "sanne", "exact": "true"})
        admin.post(f"/{cfg.realm}/users/{sanne.json()[0]['id']}/logout").raise_for_status()
