"""DPoP-bewijzen: geldige en ongeldige gevallen (RFC 9449 §4.3)."""

from __future__ import annotations

import json
import time
import uuid
from typing import Any

import jwt
import pytest
from jwt.algorithms import ECAlgorithm

from delegation.dpop import DPoPError, DPoPKey, thumbprint, token_hash, validate_evidence

URL = "http://case-mcp:8000/mcp"
TOKEN = "header.payload.signature"


@pytest.fixture
def key() -> DPoPKey:
    return DPoPKey.new()


def _evidence(key: DPoPKey, **otherwise: Any) -> str:
    claims = {
        "jti": str(uuid.uuid4()),
        "htm": "POST",
        "htu": URL,
        "iat": int(time.time()),
        "ath": token_hash(TOKEN),
    }
    head = {"typ": "dpop+jwt", "jwk": key.public_jwk}
    head.update(otherwise.pop("head", {}))
    claims.update(otherwise)
    return jwt.encode(claims, key.key_priv, algorithm="ES256", headers=head)


def test_valid_evidence(key: DPoPKey) -> None:
    evidence = key.evidence("POST", URL, access_token=TOKEN)
    result = validate_evidence(evidence, "POST", URL, TOKEN, key.jkt)
    assert result.jkt == key.jkt


def test_query_and_fragment_count_not_along(key: DPoPKey) -> None:
    evidence = key.evidence("POST", URL + "?x=1#f", access_token=TOKEN)
    validate_evidence(evidence, "POST", URL, TOKEN, key.jkt)


def test_thumbprint_rfc9449_example() -> None:
    # De sleutel uit het DPoP-bewijs van RFC 9449 §4.2 en zijn `jkt` uit §6.1.
    jwk = {
        "kty": "EC",
        "x": "l8tFrhx-34tV3hRICRDY9zCkDlpBhF42UQUfWVAWBFs",
        "y": "9VE4jf_Ok_o64zbTTlcuNJajHmt6v9TDVrU0CdvGRDA",
        "crv": "P-256",
    }
    assert thumbprint(jwk) == "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
    assert thumbprint({**jwk, "kid": "ignored"}) == thumbprint(jwk)


@pytest.mark.parametrize(
    ("otherwise", "message"),
    [
        ({"htm": "GET"}, "htm"),
        ({"htu": "http://elders:8000/mcp"}, "htu"),
        ({"htu": "http://[::1/mcp"}, "geldige URL"),
        ({"ath": token_hash("ander token")}, "ath"),
        ({"iat": int(time.time()) - 600}, "expired"),
        ({"iat": int(time.time()) + 600}, "expired"),
        ({"jti": ""}, "jti"),
        ({"head": {"typ": "JWT"}}, "typ"),
    ],
)
def test_invalid_claims(key: DPoPKey, otherwise: dict[str, Any], message: str) -> None:
    with pytest.raises(DPoPError, match=message):
        validate_evidence(_evidence(key, **otherwise), "POST", URL, TOKEN, key.jkt)


def test_key_belongs_not_at_token(key: DPoPKey) -> None:
    other = DPoPKey.new()
    with pytest.raises(DPoPError) as error:
        validate_evidence(other.evidence("POST", URL, TOKEN), "POST", URL, TOKEN, key.jkt)
    assert error.value.code == "invalid_token"


def test_symmetric_algorithm_denied(key: DPoPKey) -> None:
    claims = {"jti": "1", "htm": "POST", "htu": URL, "iat": int(time.time())}
    head = {"typ": "dpop+jwt", "jwk": key.public_jwk}
    evidence = jwt.encode(claims, "gedeeld-geheim-van-minstens-32-tekens!!", "HS256", headers=head)
    with pytest.raises(DPoPError, match="niet toegestaan"):
        validate_evidence(evidence, "POST", URL, TOKEN, key.jkt)


def test_private_key_in_head_denied(key: DPoPKey) -> None:
    jwk = json.loads(ECAlgorithm.to_jwk(key.key_priv))
    with pytest.raises(DPoPError, match="privésleutel"):
        validate_evidence(_evidence(key, head={"jwk": jwk}), "POST", URL, TOKEN, key.jkt)


def test_other_curve_then_p256_denied(key: DPoPKey) -> None:
    jwk = {**key.public_jwk, "crv": "P-384"}
    with pytest.raises(DPoPError, match="P-256"):
        validate_evidence(_evidence(key, head={"jwk": jwk}), "POST", URL, TOKEN, key.jkt)


def test_forged_signature(key: DPoPKey) -> None:
    head, content, signature = key.evidence("POST", URL, TOKEN).split(".")
    forged = f"{head}.{content}.{signature[:-4]}AAAA"
    with pytest.raises(DPoPError, match="handtekening"):
        validate_evidence(forged, "POST", URL, TOKEN, key.jkt)


def test_no_jwt() -> None:
    with pytest.raises(DPoPError, match="geen JWT"):
        validate_evidence("no-jwt", "POST", URL, TOKEN, "x")
