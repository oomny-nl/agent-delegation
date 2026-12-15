"""Entra Agent ID-variant: tokens voor de agent via de agent-OBO-flow, en claimnormalisatie.

Unit-tests met gemockte responses; op 19-10-2026 end-to-end gemeten in een lab-tenant (zie de
README, "Keycloak en Entra naast elkaar"). Protocol volgens
learn.microsoft.com/entra/agent-id/agent-on-behalf-of-oauth-flow (geraadpleegd 17-10-2026):

1. Managed identity-token met audience `api://AzureADTokenExchange` (geen geheim).
2. Blueprint-token T1: `client_credentials` met `fmi_path` = de agent identity en het
   managed identity-token als `client_assertion`.
3. Resource-token: de agent identity doet `jwt-bearer` met `requested_token_use=on_behalf_of`,
   het gebruikerstoken als `assertion` (audience = de blueprint) en T1 als `client_assertion`.

Verschil met Keycloak: Entra zet de delegatie niet in `act`. De agent staat in `azp` (v1: `appid`),
de medewerker in `oid`, en de facetclaims `xms_act_fct` en `xms_sub_fct` geven de rollen aan
(learn.microsoft.com/entra/agent-id/agent-token-claims, geraadpleegd 18-10-2026).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import httpx2

EXCHANGE_AUDIENCE = "api://AzureADTokenExchange"
AGENT_IDENTITY = "11"  # facetwaarde AgentIdentity
AGENT_USER = "13"  # facetwaarde AgentIDUser: het eigen gebruikersaccount van een agent
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"


class EntraError(RuntimeError):
    """Entra weigerde een tokenverzoek; de tekst bevat de AADSTS-foutcode."""


@dataclass(frozen=True)
class EntraAgent:
    """Configuratie van één agent identity.

    Attributes:
        tenant_id: Tenant van de agent.
        blueprint_id: client_id van de agent identity blueprint.
        agent_id: client_id van de agent identity.
        managed_identity_client_id: client_id van de user-assigned managed identity.
    """

    tenant_id: str
    blueprint_id: str
    agent_id: str
    managed_identity_client_id: str

    @property
    def token_endpoint(self) -> str:
        """Token-endpoint van de tenant."""
        return f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"


def _post(url: str, data: dict[str, str]) -> dict[str, Any]:
    reply = httpx2.post(url, data=data, timeout=30)
    if reply.status_code != 200:
        raise EntraError(f"tokenverzoek geweigerd ({reply.status_code}): {reply.text[:300]}")
    return reply.json()


def managed_identity_token(client_id: str) -> str:
    """Managed identity-token voor de token exchange (Container Apps, App Service of IMDS)."""
    endpoint, header = os.environ.get("IDENTITY_ENDPOINT"), os.environ.get("IDENTITY_HEADER")
    params = {"resource": EXCHANGE_AUDIENCE, "client_id": client_id}
    if endpoint and header:
        reply = httpx2.get(
            endpoint,
            params={**params, "api-version": "2019-08-01"},
            headers={"X-IDENTITY-HEADER": header},
            timeout=10,
        )
    else:
        reply = httpx2.get(
            "http://169.254.169.254/metadata/identity/oauth2/token",
            params={**params, "api-version": "2018-02-01"},
            headers={"Metadata": "true"},
            timeout=10,
        )
    if reply.status_code != 200:
        raise EntraError(f"managed identity-token niet beschikbaar: {reply.text[:200]}")
    return reply.json()["access_token"]


def blueprint_token(agent: EntraAgent, mi_token: str) -> str:
    """Stap 2: T1, het token van de blueprint dat namens deze agent identity mag uitwisselen."""
    return _post(
        agent.token_endpoint,
        {
            "client_id": agent.blueprint_id,
            "scope": f"{EXCHANGE_AUDIENCE}/.default",
            "fmi_path": agent.agent_id,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": mi_token,
            "grant_type": "client_credentials",
        },
    )["access_token"]


def on_behalf_of_caseworker(agent: EntraAgent, t1: str, user_token: str, scope: str) -> str:
    """Stap 3: resource-token van de agent identity namens de medewerker (agent-OBO).

    Args:
        agent: Configuratie van de agent.
        t1: Blueprint-token uit stap 2.
        gebruikerstoken: Token van de medewerker voor `api://<blueprint>/access_agent` (aud = de
            blueprint).
        scope: Eén gedelegeerde scope, bijvoorbeeld `api://<case_id_api_app_id>/case_id.read`.

    Returns:
        Het access token voor de dossier-API.
    """
    return _post(
        agent.token_endpoint,
        {
            "client_id": agent.agent_id,
            "scope": scope,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": t1,
            "grant_type": JWT_BEARER,
            "assertion": user_token,
            "requested_token_use": "on_behalf_of",
        },
    )["access_token"]


@dataclass(frozen=True)
class Delegation:
    """Providerneutrale weergave van een gedelegeerd token."""

    caseworker: str
    agent: str
    scopes: frozenset[str]


def normalize_keycloak(claims: dict[str, Any]) -> Delegation:
    """Keycloak: delegatie staat in `act` (RFC 8693)."""
    actor = claims.get("act")
    if not isinstance(actor, dict) or "client_id" not in actor:
        raise ValueError("geen gedelegeerd token: act ontbreekt")
    return Delegation(claims["sub"], actor["client_id"], frozenset(str(claims["scope"]).split()))


def _facets(claims: dict[str, Any], name: str) -> frozenset[str]:
    """Waarden van een facetclaim: spatiegescheiden, volgorde zonder betekenis."""
    value = claims.get(name)
    return frozenset(value.split()) if isinstance(value, str) else frozenset()


def normalize_entra(claims: dict[str, Any], admitted_agents: frozenset[str]) -> Delegation:
    """Entra Agent ID, agent-OBO namens een mens: agent in `azp`, medewerker in `oid`.

    Alleen dat scenario is een delegatie. Geweigerd worden: een actor zonder facet AgentIdentity,
    een app-only token (`idtyp=app`, `scp` leeg of `/`) en een token waarvan het onderwerp de
    agent zelf of zijn eigen gebruikersaccount is (`xms_sub_fct` met 11 of 13). De agent mag in
    deze opzet nooit zonder medewerker handelen.
    """
    if AGENT_IDENTITY not in _facets(claims, "xms_act_fct"):
        raise ValueError("geen agenttoken: xms_act_fct bevat geen AgentIdentity (11)")
    if claims.get("idtyp") == "app":
        raise ValueError("app-only token: de agent handelt zelfstandig, niet namens een medewerker")
    if _facets(claims, "xms_sub_fct") & {AGENT_IDENTITY, AGENT_USER}:
        raise ValueError("onderwerp is de agent zelf of zijn gebruikersaccount, geen medewerker")
    scopes = frozenset(str(claims.get("scp") or "").split()) - {"/"}
    if not scopes:
        raise ValueError("app-only token: geen gedelegeerde scopes, dus geen medewerker")
    agent = claims.get("azp") or claims.get("appid")
    if agent not in admitted_agents:
        raise ValueError(f"agent {agent} is niet toegelaten")
    caseworker = claims.get("oid")
    if not isinstance(caseworker, str) or not caseworker:
        raise ValueError("oid van de medewerker ontbreekt")
    return Delegation(caseworker, str(agent), scopes)
