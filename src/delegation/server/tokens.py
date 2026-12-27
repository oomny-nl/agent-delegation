"""Token checks in the API: signature, audience, token type, introspection and DPoP.

Everything fails closed: an unreachable Keycloak, an unreadable token or a missing claim leads to
refusal, never to admission.

Token type (RFC 8725 §3.11): Keycloak puts `typ: JWT` in the header of every token, ID tokens
included, and never an `at+jwt` header (RFC 9068). The distinction is in Keycloak's own `typ` claim:
`DPoP` for a DPoP-bound access token, `Bearer` for a plain access token, `ID` and `Refresh` for the
other kinds. The API checks that claim.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx2
import jwt

from delegation.config import Settings
from delegation.dpop import DPoPError, ValidatedProof, validate_proof

ADMITTED_AGENTS = frozenset({"case_assistant", "policy_checker"})
# Our own defensive limit for exp, iat and nbf: refuse extreme values before further processing.
# Not a prescribed NumericDate range (RFC 7519 §2) and not a SQLite maximum.
MAX_TIME_CLAIM = 2**53


def actor(claims: dict[str, Any]) -> str | None:
    """`act.client_id` if the token has a well-formed actor claim, otherwise None."""
    act = claims.get("act")
    client_id = act.get("client_id") if isinstance(act, dict) else None
    return client_id if isinstance(client_id, str) else None


class TokenError(Exception):
    """Invalid token; `code` is the OAuth error code for the challenge, `status` the HTTP status."""

    def __init__(
        self,
        reason: str,
        code: str = "invalid_token",
        status: int = 401,
        claims: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code
        self.status = status
        self.claims = claims or {}


@dataclass(frozen=True)
class CheckedToken:
    """A checked token with its claims."""

    claims: dict[str, Any]
    proof: ValidatedProof | None = None

    @property
    def scopes(self) -> frozenset[str]:
        """Scopes from the token."""
        return frozenset(str(self.claims.get("scope", "")).split())


def _parse_sessions(entries: Any) -> dict[str, frozenset[str]]:
    """Session ids with their clientIds from the response of `/users/{id}/sessions`.

    Raises:
        ValueError: On any deviation from the expected shape; then no new delegation.
    """
    if not isinstance(entries, list):
        raise ValueError("session list is not a JSON array")
    sessions: dict[str, frozenset[str]] = {}
    for session in entries:
        if not isinstance(session, dict):
            raise ValueError("session is not a JSON object")
        sid, clients = session.get("id"), session.get("clients")
        if not isinstance(sid, str) or not sid:
            raise ValueError("session without a valid id")
        if not isinstance(clients, dict) or not all(isinstance(c, str) for c in clients.values()):
            raise ValueError(f"session {sid} without valid clients")
        sessions[sid] = frozenset(clients.values())
    return sessions


def _verify_claim_types(claims: dict[str, Any]) -> None:
    """Refuse claims with the wrong JSON type; PyJWT accepts `iat` as text, for example.

    Raises:
        TokenError: If `sub`, `jti` or `iss` is not non-empty text (then without claims, because
            the audit log cannot store them), or a time claim is not a number (RFC 7519 §2,
            NumericDate) or falls outside our own limit 0..`MAX_TIME_CLAIM`.
    """
    for name in ("sub", "jti", "iss"):
        if not isinstance(claims.get(name), str) or not claims[name]:
            raise TokenError(f"invalid token: {name} is not text")
    for name in ("exp", "iat", "nbf"):
        value = claims.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise TokenError(f"invalid token: {name} is not a number", claims=claims)
        if not 0 <= value <= MAX_TIME_CLAIM:
            raise TokenError(f"invalid token: {name} is out of range", claims=claims)


@dataclass(frozen=True)
class Receiver:
    """The receiver that checks a token: the case API or the second agent.

    Attributes:
        audience: Value that must be in `aud`.
        admitted: clientIds of agents that may call here.
        credentials: Form fields the receiver identifies itself with for introspection.
    """

    audience: str
    admitted: frozenset[str]
    credentials: Callable[[], dict[str, str]]


class TokenCheck:
    """Checks tokens against the Keycloak realm.

    Args:
        cfg: Settings.
        client_secret: Secret of the resource client for introspection.
        receiver: Receiver other than the case API; then the client secret does not apply.
    """

    def __init__(self, cfg: Settings, client_secret: str, receiver: Receiver | None = None) -> None:
        self.cfg = cfg
        self.receiver = receiver or Receiver(
            cfg.resource_url,
            ADMITTED_AGENTS,
            lambda: {"client_id": cfg.resource_url, "client_secret": client_secret},
        )
        self._jwks = jwt.PyJWKClient(f"{cfg.oidc}/certs", cache_jwk_set=True, lifespan=300)

    def _decode(self, token: str) -> dict[str, Any]:
        try:
            key = self._jwks.get_signing_key_from_jwt(token)
            claims = jwt.decode(
                token,
                key.key,
                algorithms=["RS256", "ES256"],
                audience=self.receiver.audience,
                issuer=self.cfg.issuer,
                leeway=30,
                options={"require": ["exp", "iat", "sub", "jti", "iss", "aud"]},
            )
        except jwt.PyJWKClientError as error:
            raise TokenError(f"cannot fetch the keys of Keycloak: {error}") from error
        except jwt.PyJWTError as error:
            raise TokenError(f"invalid token: {error}") from error
        _verify_claim_types(claims)
        return claims

    def _active(self, token: str) -> None:
        try:
            reply = httpx2.post(
                f"{self.cfg.oidc}/token/introspect",
                data={"token": token, **self.receiver.credentials()},
                timeout=10,
            )
            content = reply.json() if reply.status_code == 200 else None
            active = isinstance(content, dict) and content.get("active") is True
        except (httpx2.HTTPError, ValueError) as error:
            raise TokenError(f"introspection failed, so refused: {error}") from error
        if not active:
            raise TokenError("token revoked or no longer active (introspection)")

    def still_active(self, token: str) -> bool:
        """Is a token that was checked earlier still active? If in doubt: no."""
        try:
            self._active(token)
        except TokenError:
            return False
        return True

    def active_sessions(self, sub: str) -> dict[str, frozenset[str]]:
        """Active Keycloak sessions of a caseworker, through the Admin API.

        For this the resource client has only the role `view-users`; it cannot write. The token
        requests the scope `kc-admin-api`, which Keycloak requires for the Admin API since 26.8.2.

        Returns:
            Per session (`sid`) the clientIds that received tokens in that session.

        Raises:
            TokenError: If Keycloak does not answer (fail closed: then no new delegation).
        """
        try:
            reply = httpx2.post(
                f"{self.cfg.oidc}/token",
                data={
                    "grant_type": "client_credentials",
                    **self.receiver.credentials(),
                    "scope": "kc-admin-api",
                },
                timeout=10,
            )
            token = reply.json()["access_token"]
            sessions = httpx2.get(
                f"{self.cfg.keycloak_url}/admin/realms/{self.cfg.realm}/users/{sub}/sessions",
                headers={"Authorization": f"Bearer {token}"},
                timeout=10,
            )
            sessions.raise_for_status()
            return _parse_sessions(sessions.json())
        except (httpx2.HTTPError, KeyError, TypeError, ValueError) as error:
            raise TokenError(f"cannot query sessions, so refused: {error}", status=503) from error

    def agent_token(self, authorization: str, dpop: str | None, htm: str, htu: str) -> CheckedToken:
        """Check a delegated agent token with its DPoP proof.

        Args:
            authorization: Value of the Authorization header.
            dpop: Value of the DPoP header.
            htm: HTTP method of the request.
            htu: URI of the received request (RFC 9449 §4.3 item 9).

        Returns:
            The checked token.

        Raises:
            TokenError: On any deviation.
        """
        scheme, _, token = authorization.partition(" ")
        if scheme != "DPoP" or not token:
            raise TokenError("tools require Authorization: DPoP with a DPoP-bound token")
        if not dpop:
            raise TokenError("DPoP proof missing", code="invalid_dpop_proof")
        claims = self._decode(token)
        if claims.get("typ") != "DPoP":
            raise TokenError(
                f"wrong token type {claims.get('typ')!r}; tools require a DPoP-bound access token",
                claims=claims,
            )
        if actor(claims) not in self.receiver.admitted:
            raise TokenError(
                "token without act of an admitted agent; tools are for agents only",
                claims=claims,
            )
        cnf = claims.get("cnf")
        jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
        if not isinstance(jkt, str) or not jkt:
            raise TokenError("token is not DPoP-bound (cnf.jkt missing)", claims=claims)
        try:
            proof = validate_proof(dpop, htm, htu, token, jkt)
            self._active(token)
        except DPoPError as error:
            raise TokenError(error.reason, code=error.code, claims=claims) from error
        except TokenError as error:
            raise TokenError(error.reason, error.code, error.status, claims) from error
        return CheckedToken(claims, proof)

    def caseworker_token(self, authorization: str, scope: str) -> CheckedToken:
        """Check a caseworker's own token (management and own decisions).

        Args:
            authorization: Value of the Authorization header.
            scope: Required scope.

        Returns:
            The checked token.

        Raises:
            TokenError: On any deviation; a missing scope gives 403.
        """
        scheme, _, token = authorization.partition(" ")
        if scheme != "Bearer" or not token:
            raise TokenError("Authorization: Bearer required")
        claims = self._decode(token)
        if claims.get("typ") != "Bearer":
            raise TokenError(
                f"wrong token type {claims.get('typ')!r}; Bearer access token required",
                claims=claims,
            )
        if "act" in claims or "may_act" in claims:
            raise TokenError(
                "this endpoint is for the caseworker herself, not for an agent", claims=claims
            )
        if claims.get("azp") != self.cfg.workstation_id:
            raise TokenError("token not issued to the workstation", claims=claims)
        checked = CheckedToken(claims)
        if scope not in checked.scopes:
            raise TokenError(
                f"scope {scope} required", code="insufficient_scope", status=403, claims=claims
            )
        try:
            self._active(token)
        except TokenError as error:
            raise TokenError(error.reason, error.code, error.status, claims) from error
        return checked
