"""Token broker of the agent: its own identity plus a delegated token per action.

1. Discovery: the agent reads the Protected Resource Metadata of the MCP server (RFC 9728) and from
   that the metadata of the authorization server (RFC 8414). No hardcoded issuer.
2. Own identity: `client_credentials` with `private_key_jwt` (no shared secret) and DPoP. That gives
   the actor token, bound to the agent's DPoP key.
3. Per tool action: token exchange (RFC 8693) with the caseworker's subject token and the agent's
   own actor token. Only the scope for that tool, 60 seconds, usable once at the API.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx2
import jwt
from cryptography.hazmat.primitives.asymmetric import ec

from delegation.dpop import DPoPKey
from delegation.lab_secrets import AGENT_KID

TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange"  # noqa: S105 - URN
ACCESS_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:access_token"  # noqa: S105 - URN
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


class DelegationDenied(Exception):
    """Keycloak refuses a token for the agent; `error` is the OAuth error code."""

    def __init__(self, error: str, description: str, status: int) -> None:
        super().__init__(f"{error}: {description}")
        self.error = error
        self.description = description
        self.status = status


@dataclass(frozen=True)
class Metadata:
    """Endpoints derived from discovery."""

    resource: str
    issuer: str
    token_endpoint: str
    scopes: tuple[str, ...]


def well_known(url: str, name: str) -> str:
    """Well-known URI for a URL with a path: between host and path (RFC 8414 §3.1, RFC 9728).

    `http://keycloak:8080/realms/lindevoort` becomes
    `http://keycloak:8080/.well-known/oauth-authorization-server/realms/lindevoort`.
    """
    part = urlsplit(url)
    return urlunsplit(
        (part.scheme, part.netloc, f"/.well-known/{name}{part.path.rstrip('/')}", "", "")
    )


def discover(resource_url: str) -> Metadata:
    """Discover the authorization server through the MCP server (RFC 9728, then RFC 8414).

    Args:
        resource_url: Canonical URI of the MCP server.

    Returns:
        Resource, issuer, token endpoint and supported scopes.

    Raises:
        ValueError: If `resource` or `issuer` in the metadata does not match (RFC 9728 §3.3,
            RFC 8414 §3.3).
    """
    prm_url = well_known(resource_url, "oauth-protected-resource")
    prm = httpx2.get(prm_url, timeout=10).raise_for_status().json()
    if prm["resource"] != resource_url:
        raise ValueError(f"metadata belongs to {prm['resource']}, not to {resource_url}")
    issuer = prm["authorization_servers"][0]
    as_url = well_known(issuer, "oauth-authorization-server")
    meta = httpx2.get(as_url, timeout=10).raise_for_status().json()
    if meta["issuer"] != issuer:
        raise ValueError(f"issuer {meta['issuer']} differs from {issuer}")
    return Metadata(
        resource=resource_url,
        issuer=issuer,
        token_endpoint=meta["token_endpoint"],
        scopes=tuple(prm.get("scopes_supported", ())),
    )


@dataclass(frozen=True)
class DelegatedToken:
    """A delegated, DPoP-bound token for one tool action."""

    value: str
    scope: str
    jti: str
    expires: int


@dataclass
class Broker:
    """Obtains tokens on behalf of the agent.

    Attributes:
        agent_id: clientId of the agent.
        client_key: Key for `private_key_jwt`.
        dpop: DPoP key of the agent.
        meta: Result of discovery.
        kid: Key id of the client key in the JWKS at Keycloak.
    """

    agent_id: str
    client_key: ec.EllipticCurvePrivateKey
    dpop: DPoPKey
    meta: Metadata
    kid: str = AGENT_KID
    _actor: tuple[str, float] | None = field(default=None, init=False)

    def _assertion(self) -> str:
        now = int(time.time())
        claims = {
            "iss": self.agent_id,
            "sub": self.agent_id,
            "aud": self.meta.issuer,
            "jti": str(uuid.uuid4()),
            "iat": now,
            "exp": now + 60,
        }
        return jwt.encode(claims, self.client_key, algorithm="ES256", headers={"kid": self.kid})

    def credentials(self) -> dict[str, str]:
        """Form fields the agent identifies itself with at Keycloak (private_key_jwt)."""
        return {
            "client_id": self.agent_id,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": self._assertion(),
        }

    def _post(self, data: dict[str, str]) -> dict[str, Any]:
        url = self.meta.token_endpoint
        reply = httpx2.post(
            url,
            data={**self.credentials(), **data},
            headers={"DPoP": self.dpop.proof("POST", url)},
            timeout=30,
        )
        if reply.status_code != 200:
            error = reply.json() if reply.content else {}
            raise DelegationDenied(
                error.get("error", "unknown"),
                error.get("error_description", reply.text[:200]),
                reply.status_code,
            )
        return reply.json()

    def actor_token(self) -> str:
        """The agent's own token (client_credentials), cached until shortly before expiry."""
        if self._actor and self._actor[1] > time.time() + 10:
            return self._actor[0]
        reply = self._post({"grant_type": "client_credentials"})
        self._actor = (reply["access_token"], time.time() + int(reply["expires_in"]))
        return self._actor[0]

    def delegated(
        self, subject_token: str, scope: str, audience: str | None = None
    ) -> DelegatedToken:
        """Exchange the caseworker's subject token for a token for one action.

        Args:
            subject_token: Token of the caseworker with `may_act` for this agent.
            scope: The one scope the action needs.
            audience: clientId of a receiver other than the case API, for example a second agent.
                Every token has exactly one receiver.

        Returns:
            The delegated token.

        Raises:
            DelegationDenied: If Keycloak refuses the exchange (for example `invalid_scope`).
        """
        request = {
            "grant_type": TOKEN_EXCHANGE,
            "subject_token": subject_token,
            "subject_token_type": ACCESS_TOKEN_TYPE,
            "actor_token": self.actor_token(),
            "actor_token_type": ACCESS_TOKEN_TYPE,
            "requested_token_type": ACCESS_TOKEN_TYPE,
            "scope": scope,
            "audience": audience or self.meta.resource,
        }
        if audience is None:
            request["resource"] = self.meta.resource
        reply = self._post(request)
        value = reply["access_token"]
        claims = jwt.decode(value, options={"verify_signature": False})
        return DelegatedToken(value, reply.get("scope", scope), claims["jti"], claims["exp"])
