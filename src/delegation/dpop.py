"""DPoP (RFC 9449): bewijzen maken (agent) en valideren (API).

Een DPoP-bewijs is een kortlevende JWT, ondertekend met de privésleutel van de client, die het
HTTP-verzoek beschrijft (`htm`, `htu`) en bij een resource-aanroep de hash van het access token
bevat (`ath`). Het access token draagt de thumbprint van de bijbehorende publieke sleutel in
`cnf.jkt`. Zonder de privésleutel is een onderschept token dus onbruikbaar.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
import time
import uuid
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import jwt
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

PERMITTED_ALGORITHMS = ("ES256",)
EVIDENCE_VALIDITY_S = 60
# Een P-256-coördinaat is precies 32 bytes: 43 tekens base64url zonder padding (RFC 7518 §6.2.1.2).
P256_COORDINATE = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")


class DPoPError(Exception):
    """Ongeldig DPoP-bewijs; `code` is de OAuth-foutcode voor de challenge."""

    def __init__(self, reason: str, code: str = "invalid_dpop_proof") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code


def b64url(data: bytes) -> str:
    """Base64url zonder padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token_hash(access_token: str) -> str:
    """`ath`: base64url(SHA-256(access token))."""
    return b64url(hashlib.sha256(access_token.encode()).digest())


def thumbprint(jwk: dict[str, Any]) -> str:
    """JWK-thumbprint volgens RFC 7638 voor een EC-sleutel."""
    members = {k: jwk[k] for k in ("crv", "kty", "x", "y")}
    canon = json.dumps(members, separators=(",", ":"), sort_keys=True).encode()
    return b64url(hashlib.sha256(canon).digest())


def normalize_htu(url: str) -> str:
    """Normaliseer een URL voor de `htu`-vergelijking: zonder query en fragment."""
    part = urlsplit(url)
    return urlunsplit((part.scheme.lower(), part.netloc.lower(), part.path, "", ""))


@dataclass(frozen=True)
class DPoPKey:
    """Sleutelpaar waarmee de agent DPoP-bewijzen ondertekent."""

    key_priv: ec.EllipticCurvePrivateKey

    @classmethod
    def new(cls) -> DPoPKey:
        """Genereer een nieuw P-256-sleutelpaar."""
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @property
    def public_jwk(self) -> dict[str, Any]:
        """Publieke sleutel als JWK."""
        return json.loads(ECAlgorithm.to_jwk(self.key_priv.public_key()))

    @property
    def jkt(self) -> str:
        """Thumbprint van de publieke sleutel."""
        return thumbprint(self.public_jwk)

    def evidence(self, htm: str, htu: str, access_token: str | None = None) -> str:
        """Maak een DPoP-bewijs voor één HTTP-verzoek.

        Args:
            htm: HTTP-methode.
            htu: Doel-URL van het verzoek.
            access_token: Mee te binden access token (bij aanroepen van de resource).

        Returns:
            Het ondertekende bewijs voor de `DPoP`-header.
        """
        claims: dict[str, Any] = {
            "jti": str(uuid.uuid4()),
            "htm": htm.upper(),
            "htu": normalize_htu(htu),
            "iat": int(time.time()),
        }
        if access_token is not None:
            claims["ath"] = token_hash(access_token)
        head = {"typ": "dpop+jwt", "jwk": self.public_jwk}
        return jwt.encode(claims, self.key_priv, algorithm="ES256", headers=head)


@dataclass(frozen=True)
class ValidatedEvidence:
    """Resultaat van een geldige DPoP-controle."""

    jkt: str
    jti: str
    iat: int


def _head(evidence: str) -> dict[str, Any]:
    try:
        head = jwt.get_unverified_header(evidence)
    except jwt.PyJWTError as error:
        raise DPoPError(f"DPoP-bewijs is geen JWT: {error}") from error
    if head.get("typ") != "dpop+jwt":
        raise DPoPError("DPoP-bewijs heeft niet typ=dpop+jwt")
    if head.get("alg") not in PERMITTED_ALGORITHMS:
        raise DPoPError(f"DPoP-algoritme {head.get('alg')!r} niet toegestaan")
    jwk = head.get("jwk")
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise DPoPError("DPoP-bewijs mist een publieke P-256-sleutel in de kop")
    if "d" in jwk:
        raise DPoPError("DPoP-kop bevat een privésleutel")
    for field_name in ("x", "y"):
        value = jwk.get(field_name)
        if not isinstance(value, str) or not P256_COORDINATE.fullmatch(value):
            raise DPoPError(f"DPoP-sleutel heeft geen geldige {field_name}-coördinaat voor P-256")
    return head


def _verify_claims(claims: dict[str, Any], htm: str, htu: str, access_token: str) -> None:
    if claims.get("htm") != htm.upper():
        raise DPoPError("htm komt niet overeen met de HTTP-methode")
    try:
        equal = normalize_htu(str(claims.get("htu", ""))) == normalize_htu(htu)
    except ValueError as error:
        raise DPoPError(f"htu is geen geldige URL: {error}") from error
    if not equal:
        raise DPoPError("htu komt niet overeen met de URL van het verzoek")
    if claims.get("ath") != token_hash(access_token):
        raise DPoPError("ath komt niet overeen met het access token")
    iat = claims.get("iat")
    now = time.time()
    # Vergelijken in plaats van aftrekken: `nu - iat` loopt over bij een iat als 10**400.
    if type(iat) is not int or not now - EVIDENCE_VALIDITY_S <= iat <= now + EVIDENCE_VALIDITY_S:
        raise DPoPError("DPoP proof expired or issued in the future")
    if not isinstance(claims.get("jti"), str) or not claims["jti"]:
        raise DPoPError("DPoP-bewijs mist jti")


def validate_evidence(
    evidence: str, htm: str, htu: str, access_token: str, jkt: str
) -> ValidatedEvidence:
    """Valideer een DPoP-bewijs voor een resource-aanroep (RFC 9449 §4.3 en §7.1).

    Eenmaligheid van de bewijs-`jti` controleert de aanroeper atomair in de opslag.

    Args:
        bewijs: Waarde van de `DPoP`-header.
        htm: HTTP-methode van het verzoek.
        htu: URL van het verzoek.
        access_token: Het meegestuurde access token.
        jkt: Verwachte thumbprint uit `cnf.jkt` van het token.

    Returns:
        Thumbprint, jti en iat van het bewijs.

    Raises:
        DPoPFout: Als een controle faalt.
    """
    head = _head(evidence)
    jwk = head["jwk"]
    try:
        key = ECAlgorithm.from_jwk(json.dumps(jwk))
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise DPoPError("DPoP-kop bevat geen publieke sleutel")
        # iat controleren we zelf (met een eigen venster en een duidelijke foutmelding).
        claims = jwt.decode(
            evidence, key, algorithms=list(PERMITTED_ALGORITHMS), options={"verify_iat": False}
        )
    except (jwt.PyJWTError, ValueError, TypeError) as error:
        raise DPoPError(f"handtekening DPoP-bewijs ongeldig: {error}") from error
    _verify_claims(claims, htm, htu, access_token)
    actual = thumbprint(jwk)
    if actual != jkt:
        raise DPoPError("DPoP-sleutel hoort niet bij het token (cnf.jkt)", code="invalid_token")
    return ValidatedEvidence(jkt=actual, jti=claims["jti"], iat=claims["iat"])
