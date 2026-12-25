"""Entra Agent ID variant: tokens for the agent through the agent OBO flow, and claim normalization.

Unit tests with mocked responses; measured end to end in a lab tenant on 19 October 2026 (see the
README, "Keycloak and Entra side by side"). Protocol according to
learn.microsoft.com/entra/agent-id/agent-on-behalf-of-oauth-flow (consulted 17 October 2026):

1. Managed identity token with audience `api://AzureADTokenExchange` (no secret).
2. Blueprint token T1: `client_credentials` with `fmi_path` = the agent identity and the managed
   identity token as `client_assertion`.
3. Resource token: the agent identity does `jwt-bearer` with `requested_token_use=on_behalf_of`, the
   user token as `assertion` (audience = the blueprint) and T1 as `client_assertion`.

Difference from Keycloak: Entra does not put the delegation in `act`. The agent is in `azp` (v1:
`appid`), the caseworker in `oid`, and the facet claims `xms_act_fct` and `xms_sub_fct` give the
roles (learn.microsoft.com/entra/agent-id/agent-token-claims, consulted 18 October 2026).
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Any

import httpx2

EXCHANGE_AUDIENCE = "api://AzureADTokenExchange"
AGENT_IDENTITY = "11"  # facet value AgentIdentity
AGENT_USER = "13"  # facet value AgentIDUser: an agent's own user account
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
JWT_BEARER = "urn:ietf:params:oauth:grant-type:jwt-bearer"


class EntraError(RuntimeError):
    """Entra refused a token request; the text contains the AADSTS error code."""


@dataclass(frozen=True)
class EntraAgent:
    """Configuration of one agent identity.

    Attributes:
        tenant_id: Tenant of the agent.
        blueprint_id: client_id of the agent identity blueprint.
        agent_id: client_id of the agent identity.
        managed_identity_client_id: client_id of the user-assigned managed identity.
    """

    tenant_id: str
    blueprint_id: str
    agent_id: str
    managed_identity_client_id: str

    @property
    def token_endpoint(self) -> str:
        """Token endpoint of the tenant."""
        return f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token"


def _post(url: str, data: dict[str, str]) -> dict[str, Any]:
    reply = httpx2.post(url, data=data, timeout=30)
    if reply.status_code != 200:
        raise EntraError(f"token request refused ({reply.status_code}): {reply.text[:300]}")
    return reply.json()


def managed_identity_token(client_id: str) -> str:
    """Managed identity token for the exchange (Container Apps, App Service or IMDS)."""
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
        raise EntraError(f"managed identity token not available: {reply.text[:200]}")
    return reply.json()["access_token"]


def blueprint_token(agent: EntraAgent, mi_token: str) -> str:
    """Step 2: T1, the blueprint token that may exchange on behalf of this agent identity."""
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
    """Step 3: resource token of the agent identity on behalf of the caseworker (agent OBO).

    Args:
        agent: Configuration of the agent.
        t1: Blueprint token from step 2.
        user_token: Token of the caseworker for `api://<blueprint>/access_agent` (aud = the
            blueprint).
        scope: One delegated scope, for example `api://<case_api_app_id>/case.read`.

    Returns:
        The access token for the case API.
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
    """Provider-neutral view of a delegated token."""

    caseworker: str
    agent: str
    scopes: frozenset[str]


def normalize_keycloak(claims: dict[str, Any]) -> Delegation:
    """Keycloak: the delegation is in `act` (RFC 8693)."""
    actor = claims.get("act")
    if not isinstance(actor, dict) or "client_id" not in actor:
        raise ValueError("not a delegated token: act missing")
    return Delegation(claims["sub"], actor["client_id"], frozenset(str(claims["scope"]).split()))


def _facets(claims: dict[str, Any], name: str) -> frozenset[str]:
    """Values of a facet claim: space-separated, order without meaning."""
    value = claims.get(name)
    return frozenset(value.split()) if isinstance(value, str) else frozenset()


def normalize_entra(claims: dict[str, Any], admitted_agents: frozenset[str]) -> Delegation:
    """Entra Agent ID, agent OBO on behalf of a human: agent in `azp`, caseworker in `oid`.

    Only that scenario is a delegation. Refused are: an actor without the AgentIdentity facet, an
    app-only token (`idtyp=app`, `scp` empty or `/`) and a token whose subject is the agent itself
    or its own user account (`xms_sub_fct` with 11 or 13). In this design the agent may never act
    without a caseworker.
    """
    if AGENT_IDENTITY not in _facets(claims, "xms_act_fct"):
        raise ValueError("not an agent token: xms_act_fct lacks AgentIdentity (11)")
    if claims.get("idtyp") == "app":
        raise ValueError("app-only token: the agent acts on its own, not for a caseworker")
    if _facets(claims, "xms_sub_fct") & {AGENT_IDENTITY, AGENT_USER}:
        raise ValueError("subject is the agent itself or its user account, not a caseworker")
    scopes = frozenset(str(claims.get("scp") or "").split()) - {"/"}
    if not scopes:
        raise ValueError("app-only token: no delegated scopes, so no caseworker")
    agent = claims.get("azp") or claims.get("appid")
    if agent not in admitted_agents:
        raise ValueError(f"agent {agent} is not admitted")
    caseworker = claims.get("oid")
    if not isinstance(caseworker, str) or not caseworker:
        raise ValueError("oid of the caseworker missing")
    return Delegation(caseworker, str(agent), scopes)
