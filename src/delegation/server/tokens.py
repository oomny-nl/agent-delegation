"""Tokencontrole in de API: handtekening, audience, tokentype, introspectie en DPoP.

Alles faalt dicht: een onbereikbare Keycloak, een onleesbaar token of een ontbrekende claim leidt
tot weigering, nooit tot toelating.

Tokentype (RFC 8725 §3.11): Keycloak zet in de kop van elk token `typ: JWT`, ook bij ID-tokens; een
`at+jwt`-kop (RFC 9068) geeft het niet. Het onderscheid staat in Keycloaks eigen `typ`-claim:
`DPoP` voor een DPoP-bound access token, `Bearer` voor een gewoon access token, `ID` en
`Refresh` voor de andere soorten. De API controleert die claim.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx2
import jwt

from delegation.config import Settings
from delegation.dpop import DPoPError, ValidatedEvidence, validate_evidence

ADMITTED_AGENTS = frozenset({"case_assistant", "policy_checker"})
# Eigen defensieve grens voor exp, iat en nbf: extreme waarden weigeren vóór verdere verwerking.
# Geen voorgeschreven NumericDate-bereik (RFC 7519 §2) en geen maximale SQLite-waarde.
MAX_TIME_CLAIM = 2**53


def actor(claims: dict[str, Any]) -> str | None:
    """`act.client_id` als het token een geldig gevormde actorclaim heeft, anders None."""
    act = claims.get("act")
    client_id = act.get("client_id") if isinstance(act, dict) else None
    return client_id if isinstance(client_id, str) else None


class TokenError(Exception):
    """Token ongeldig; `code` is de OAuth-foutcode voor de challenge, `status` de HTTP-status."""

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
class Checked:
    """Een gecontroleerd token met zijn claims."""

    claims: dict[str, Any]
    evidence: ValidatedEvidence | None = None

    @property
    def scopes(self) -> frozenset[str]:
        """Scopes uit het token."""
        return frozenset(str(self.claims.get("scope", "")).split())


def _sessions_out(entries: Any) -> dict[str, frozenset[str]]:
    """Sessie-id's met hun clientId's uit het antwoord van `/users/{id}/sessions`.

    Raises:
        ValueError: Bij elke afwijking van de verwachte vorm; dan geen nieuw mandaat.
    """
    if not isinstance(entries, list):
        raise ValueError("sessielijst is geen JSON-array")
    sessions: dict[str, frozenset[str]] = {}
    for session in entries:
        if not isinstance(session, dict):
            raise ValueError("sessie is geen JSON-object")
        sid, clients = session.get("id"), session.get("clients")
        if not isinstance(sid, str) or not sid:
            raise ValueError("sessie zonder geldig id")
        if not isinstance(clients, dict) or not all(isinstance(c, str) for c in clients.values()):
            raise ValueError(f"sessie {sid} zonder geldige clients")
        sessions[sid] = frozenset(clients.values())
    return sessions


def _verify_claim_types(claims: dict[str, Any]) -> None:
    """Weiger claims met een verkeerd JSON-type; PyJWT accepteert bijvoorbeeld `iat` als tekst.

    Raises:
        TokenFout: Als `sub`, `jti` of `iss` geen niet-lege tekst is (dan zonder claims, want de
            audit kan ze niet vastleggen) of een tijdclaim geen getal is (RFC 7519 §2,
            NumericDate) of buiten de eigen grens 0..`MAX_TIME_CLAIM` valt.
    """
    for name in ("sub", "jti", "iss"):
        if not isinstance(claims.get(name), str) or not claims[name]:
            raise TokenError(f"token ongeldig: {name} is geen tekst")
    for name in ("exp", "iat", "nbf"):
        value = claims.get(name, 0)
        if isinstance(value, bool) or not isinstance(value, int | float):
            raise TokenError(f"token ongeldig: {name} is geen getal", claims=claims)
        if not 0 <= value <= MAX_TIME_CLAIM:
            raise TokenError(f"token ongeldig: {name} valt buiten het bereik", claims=claims)


@dataclass(frozen=True)
class Receiver:
    """De ontvanger die een token controleert: de dossier-API of de tweede agent.

    Attributes:
        audience: Waarde die in `aud` moet staan.
        admitted: clientId's van agents die hier mogen aankloppen.
        credentials: Formuliervelden waarmee de ontvanger zich voor introspectie bekendmaakt.
    """

    audience: str
    admitted: frozenset[str]
    credentials: Callable[[], dict[str, str]]


class TokenCheck:
    """Controleert tokens tegen de Keycloak-realm.

    Args:
        inst: Instellingen.
        clientgeheim: Geheim van de resource-client voor introspectie.
        receiver: Andere ontvanger dan de dossier-API; dan telt het clientgeheim niet.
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
            raise TokenError(f"sleutels van Keycloak niet op te halen: {error}") from error
        except jwt.PyJWTError as error:
            raise TokenError(f"token ongeldig: {error}") from error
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
            raise TokenError(f"introspectie niet mogelijk, daarom geweigerd: {error}") from error
        if not active:
            raise TokenError("token is ingetrokken of niet meer actief (introspectie)")

    def still_active(self, token: str) -> bool:
        """Is een eerder gecontroleerd token nu nog actief? Bij twijfel: nee."""
        try:
            self._active(token)
        except TokenError:
            return False
        return True

    def active_sessions(self, sub: str) -> dict[str, frozenset[str]]:
        """Actieve Keycloak-sessies van een medewerker, via de Admin API.

        De resource-client heeft daarvoor alleen de rol `view-users`; schrijven kan hij niet.
        Het token vraagt de scope `kc-admin-api`, die Keycloak sinds 26.8.2 voor de Admin API eist.

        Returns:
            Per sessie (`sid`) de clientId's die in die sessie tokens kregen.

        Raises:
            TokenFout: Als Keycloak niet antwoordt (fail closed: dan geen nieuw mandaat).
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
            return _sessions_out(sessions.json())
        except (httpx2.HTTPError, KeyError, TypeError, ValueError) as error:
            raise TokenError(
                f"sessies niet op te vragen, daarom geweigerd: {error}", status=503
            ) from error

    def agent_token(self, authorization: str, dpop: str | None, htm: str, htu: str) -> Checked:
        """Controleer een gedelegeerd agenttoken met DPoP-bewijs.

        Args:
            autorisatie: Waarde van de Authorization-header.
            dpop: Waarde van de DPoP-header.
            htm: HTTP-methode van het verzoek.
            htu: URI van het ontvangen verzoek (RFC 9449 §4.3 punt 9).

        Returns:
            Het gecontroleerde token.

        Raises:
            TokenFout: Bij elke afwijking.
        """
        schema, _, token = authorization.partition(" ")
        if schema != "DPoP" or not token:
            raise TokenError("tools vereisen Authorization: DPoP met een DPoP-bound token")
        if not dpop:
            raise TokenError("DPoP-bewijs ontbreekt", code="invalid_dpop_proof")
        claims = self._decode(token)
        if claims.get("typ") != "DPoP":
            raise TokenError(
                f"verkeerd tokentype {claims.get('typ')!r}; tools vereisen een DPoP-bound "
                "access token",
                claims=claims,
            )
        if actor(claims) not in self.receiver.admitted:
            raise TokenError(
                "token zonder act van een toegelaten agent; tools zijn alleen voor agents",
                claims=claims,
            )
        cnf = claims.get("cnf")
        jkt = cnf.get("jkt") if isinstance(cnf, dict) else None
        if not isinstance(jkt, str) or not jkt:
            raise TokenError("token is niet DPoP-bound (cnf.jkt ontbreekt)", claims=claims)
        try:
            evidence = validate_evidence(dpop, htm, htu, token, jkt)
            self._active(token)
        except DPoPError as error:
            raise TokenError(error.reason, code=error.code, claims=claims) from error
        except TokenError as error:
            raise TokenError(error.reason, error.code, error.status, claims) from error
        return Checked(claims, evidence)

    def caseworker_token(self, authorization: str, scope: str) -> Checked:
        """Controleer een eigen token van de medewerker (beheer en eigen besluiten).

        Args:
            autorisatie: Waarde van de Authorization-header.
            scope: Vereiste scope.

        Returns:
            Het gecontroleerde token.

        Raises:
            TokenFout: Bij elke afwijking; ontbrekende scope geeft 403.
        """
        schema, _, token = authorization.partition(" ")
        if schema != "Bearer" or not token:
            raise TokenError("Authorization: Bearer vereist")
        claims = self._decode(token)
        if claims.get("typ") != "Bearer":
            raise TokenError(
                f"verkeerd tokentype {claims.get('typ')!r}; Bearer-access token vereist",
                claims=claims,
            )
        if "act" in claims or "may_act" in claims:
            raise TokenError(
                "dit endpoint is alleen voor de medewerker zelf, niet voor een agent", claims=claims
            )
        if claims.get("azp") != self.cfg.workstation_id:
            raise TokenError("token not issued to the workstation", claims=claims)
        checked = Checked(claims)
        if scope not in checked.scopes:
            raise TokenError(
                f"scope {scope} vereist", code="insufficient_scope", status=403, claims=claims
            )
        try:
            self._active(token)
        except TokenError as error:
            raise TokenError(error.reason, error.code, error.status, claims) from error
        return checked
