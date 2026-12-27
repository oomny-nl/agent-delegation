"""DPoP (RFC 9449): create proofs (agent) and validate them (API).

A DPoP proof is a short-lived JWT, signed with the client's private key, that describes the HTTP
request (`htm`, `htu`) and, for a resource call, holds the hash of the access token (`ath`). The
access token carries the thumbprint of the matching public key in `cnf.jkt`. Without the private
key an intercepted token is therefore useless.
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
PROOF_LIFETIME_S = 60
# A P-256 coordinate is exactly 32 bytes: 43 base64url characters unpadded (RFC 7518 §6.2.1.2).
P256_COORDINATE = re.compile(r"[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]")


class DPoPError(Exception):
    """Invalid DPoP proof; `code` is the OAuth error code for the challenge."""

    def __init__(self, reason: str, code: str = "invalid_dpop_proof") -> None:
        super().__init__(reason)
        self.reason = reason
        self.code = code


def b64url(data: bytes) -> str:
    """Base64url without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def token_hash(access_token: str) -> str:
    """`ath`: base64url(SHA-256(access token))."""
    return b64url(hashlib.sha256(access_token.encode()).digest())


def thumbprint(jwk: dict[str, Any]) -> str:
    """JWK thumbprint of an EC key (RFC 7638)."""
    members = {k: jwk[k] for k in ("crv", "kty", "x", "y")}
    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True).encode()
    return b64url(hashlib.sha256(canonical).digest())


def normalize_htu(url: str) -> str:
    """Normalize a URL for the `htu` comparison: without query and fragment."""
    part = urlsplit(url)
    return urlunsplit((part.scheme.lower(), part.netloc.lower(), part.path, "", ""))


@dataclass(frozen=True)
class DPoPKey:
    """Key pair the agent signs DPoP proofs with."""

    private_key: ec.EllipticCurvePrivateKey

    @classmethod
    def new(cls) -> DPoPKey:
        """Generate a new P-256 key pair."""
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @property
    def public_jwk(self) -> dict[str, Any]:
        """Public key as a JWK."""
        return json.loads(ECAlgorithm.to_jwk(self.private_key.public_key()))

    @property
    def jkt(self) -> str:
        """Thumbprint of the public key."""
        return thumbprint(self.public_jwk)

    def proof(self, htm: str, htu: str, access_token: str | None = None) -> str:
        """Create a DPoP proof for one HTTP request.

        Args:
            htm: HTTP method.
            htu: Target URL of the request.
            access_token: Access token to bind (for calls to the resource).

        Returns:
            The signed proof for the `DPoP` header.
        """
        claims: dict[str, Any] = {
            "jti": str(uuid.uuid4()),
            "htm": htm.upper(),
            "htu": normalize_htu(htu),
            "iat": int(time.time()),
        }
        if access_token is not None:
            claims["ath"] = token_hash(access_token)
        header = {"typ": "dpop+jwt", "jwk": self.public_jwk}
        return jwt.encode(claims, self.private_key, algorithm="ES256", headers=header)


@dataclass(frozen=True)
class ValidatedProof:
    """Result of a valid DPoP check."""

    jkt: str
    jti: str
    iat: int


def _head(proof: str) -> dict[str, Any]:
    try:
        header = jwt.get_unverified_header(proof)
    except jwt.PyJWTError as error:
        raise DPoPError(f"DPoP proof is not a JWT: {error}") from error
    if header.get("typ") != "dpop+jwt":
        raise DPoPError("DPoP proof does not have typ=dpop+jwt")
    if header.get("alg") not in PERMITTED_ALGORITHMS:
        raise DPoPError(f"DPoP algorithm {header.get('alg')!r} not allowed")
    jwk = header.get("jwk")
    if not isinstance(jwk, dict) or jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise DPoPError("DPoP proof lacks a public P-256 key in the header")
    if "d" in jwk:
        raise DPoPError("DPoP header contains a private key")
    for field_name in ("x", "y"):
        value = jwk.get(field_name)
        if not isinstance(value, str) or not P256_COORDINATE.fullmatch(value):
            raise DPoPError(f"DPoP key has no valid {field_name} coordinate for P-256")
    return header


def _verify_claims(claims: dict[str, Any], htm: str, htu: str, access_token: str) -> None:
    if claims.get("htm") != htm.upper():
        raise DPoPError("htm does not match the HTTP method")
    try:
        equal = normalize_htu(str(claims.get("htu", ""))) == normalize_htu(htu)
    except ValueError as error:
        raise DPoPError(f"htu is not a valid URL: {error}") from error
    if not equal:
        raise DPoPError("htu does not match the URL of the request")
    if claims.get("ath") != token_hash(access_token):
        raise DPoPError("ath does not match the access token")
    iat = claims.get("iat")
    now = time.time()
    # Compare instead of subtract: `now - iat` overflows for an iat such as 10**400.
    if type(iat) is not int or not now - PROOF_LIFETIME_S <= iat <= now + PROOF_LIFETIME_S:
        raise DPoPError("DPoP proof expired or issued in the future")
    if not isinstance(claims.get("jti"), str) or not claims["jti"]:
        raise DPoPError("DPoP proof lacks jti")


def validate_proof(proof: str, htm: str, htu: str, access_token: str, jkt: str) -> ValidatedProof:
    """Validate a DPoP proof for a resource call (RFC 9449 §4.3 and §7.1).

    The caller enforces single use of the proof `jti` atomically in storage.

    Args:
        proof: Value of the `DPoP` header.
        htm: HTTP method of the request.
        htu: URL of the request.
        access_token: The access token sent along.
        jkt: Expected thumbprint from `cnf.jkt` of the token.

    Returns:
        Thumbprint, jti and iat of the proof.

    Raises:
        DPoPError: If a check fails.
    """
    header = _head(proof)
    jwk = header["jwk"]
    try:
        key = ECAlgorithm.from_jwk(json.dumps(jwk))
        if not isinstance(key, ec.EllipticCurvePublicKey):
            raise DPoPError("DPoP header contains no public key")
        # We check iat ourselves, with our own window and a clear error message.
        claims = jwt.decode(
            proof, key, algorithms=list(PERMITTED_ALGORITHMS), options={"verify_iat": False}
        )
    except (jwt.PyJWTError, ValueError, TypeError) as error:
        raise DPoPError(f"invalid DPoP proof signature: {error}") from error
    _verify_claims(claims, htm, htu, access_token)
    actual = thumbprint(jwk)
    if actual != jkt:
        raise DPoPError("DPoP key does not match the token (cnf.jkt)", code="invalid_token")
    return ValidatedProof(jkt=actual, jti=claims["jti"], iat=claims["iat"])
