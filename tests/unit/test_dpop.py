"""DPoP proofs: valid and invalid cases (RFC 9449 §4.3)."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import jwt
import pytest
from jwt.algorithms import ECAlgorithm

from delegation.dpop import DPoPError, DPoPKey, thumbprint, token_hash, validate_proof

URL = "http://case-mcp:8000/mcp"
TOKEN = "header.payload.signature"


@pytest.fixture
def key() -> DPoPKey:
    return DPoPKey.new()


def _proof(key: DPoPKey, **overrides: Any) -> str:
    claims = {
        "jti": str(uuid.uuid4()),
        "htm": "POST",
        "htu": URL,
        "iat": int(time.time()),
        "ath": token_hash(TOKEN),
    }
    header = {"typ": "dpop+jwt", "jwk": key.public_jwk}
    header.update(overrides.pop("header", {}))
    claims.update(overrides)
    return jwt.encode(claims, key.private_key, algorithm="ES256", headers=header)


def test_valid_proof(key: DPoPKey) -> None:
    proof = key.proof("POST", URL, access_token=TOKEN)
    result = validate_proof(proof, "POST", URL, TOKEN, key.jkt)
    assert result.jkt == key.jkt


def test_query_and_fragment_are_ignored(key: DPoPKey) -> None:
    proof = key.proof("POST", URL + "?x=1#f", access_token=TOKEN)
    validate_proof(proof, "POST", URL, TOKEN, key.jkt)


def test_thumbprint_rfc9449_example() -> None:
    # The key from the DPoP proof in RFC 9449 §4.2 and its `jkt` from §6.1.
    jwk = {
        "kty": "EC",
        "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
        "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
        "crv": "P-256",
    }
    assert thumbprint(jwk) == "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
    assert thumbprint({**jwk, "kid": "ignored"}) == thumbprint(jwk)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"htm": "GET"}, "htm"),
        ({"htu": "http://elsewhere:8000/mcp"}, "htu"),
        ({"htu": "http://[::1/mcp"}, "valid URL"),
        ({"ath": token_hash("other token")}, "ath"),
        ({"iat": int(time.time()) - 600}, "expired"),
        ({"iat": int(time.time()) + 600}, "expired"),
        ({"jti": ""}, "jti"),
        ({"header": {"typ": "JWT"}}, "typ"),
    ],
)
def test_invalid_claims(key: DPoPKey, overrides: dict[str, Any], message: str) -> None:
    with pytest.raises(DPoPError, match=message):
        validate_proof(_proof(key, **overrides), "POST", URL, TOKEN, key.jkt)


def test_key_that_does_not_match_the_token(key: DPoPKey) -> None:
    other = DPoPKey.new()
    with pytest.raises(DPoPError) as error:
        validate_proof(other.proof("POST", URL, TOKEN), "POST", URL, TOKEN, key.jkt)
    assert error.value.code == "invalid_token"


def test_symmetric_algorithm_denied(key: DPoPKey) -> None:
    claims = {"jti": "1", "htm": "POST", "htu": URL, "iat": int(time.time())}
    header = {"typ": "dpop+jwt", "jwk": key.public_jwk}
    proof = jwt.encode(claims, "shared-secret-of-32-characters-or-more", "HS256", headers=header)
    with pytest.raises(DPoPError, match="not allowed"):
        validate_proof(proof, "POST", URL, TOKEN, key.jkt)


def test_private_key_in_header_denied(key: DPoPKey) -> None:
    jwk = json.loads(ECAlgorithm.to_jwk(key.private_key))
    with pytest.raises(DPoPError, match="private key"):
        validate_proof(_proof(key, header={"jwk": jwk}), "POST", URL, TOKEN, key.jkt)


def test_curve_other_than_p256_denied(key: DPoPKey) -> None:
    jwk = {**key.public_jwk, "crv": "P-384"}
    with pytest.raises(DPoPError, match="P-256"):
        validate_proof(_proof(key, header={"jwk": jwk}), "POST", URL, TOKEN, key.jkt)


def test_forged_signature(key: DPoPKey) -> None:
    header, content, signature = key.proof("POST", URL, TOKEN).split(".")
    forged = f"{header}.{content}.{signature[:-4]}AAAA"
    with pytest.raises(DPoPError, match="signature"):
        validate_proof(forged, "POST", URL, TOKEN, key.jkt)


def test_not_a_jwt() -> None:
    with pytest.raises(DPoPError, match="not a JWT"):
        validate_proof("not-a-jwt", "POST", URL, TOKEN, "x")
