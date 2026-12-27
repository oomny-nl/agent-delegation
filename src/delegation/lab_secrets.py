"""Locally generated keys and passwords of the demo.

Everything is created in the secrets directory (a Docker volume) on first start and never enters
git. In production the keys belong in an HSM or key vault.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

from delegation.dpop import DPoPKey

AGENT_KID = "case_assistant-1"
CHECKER_KID = "policy_checker-1"
KEY_FILES = ("agent-client.pem", "agent-dpop.pem", "checker-client.pem", "checker-dpop.pem")


def _write_private_key(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    path.chmod(0o600)


def _read_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise TypeError(f"{path} holds no EC key; remove the secrets directory and start again")
    return key


def _jwks(key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
    jwk = json.loads(ECAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "ES256"})
    return {"keys": [jwk]}


@dataclass(frozen=True)
class LabSecrets:
    """Access to the secrets directory.

    Attributes:
        directory: Path of the secrets directory.
    """

    directory: Path

    def ensure_exist(self) -> None:
        """Generate missing keys and passwords (idempotent)."""
        self.directory.mkdir(parents=True, exist_ok=True)
        for name in KEY_FILES:
            path = self.directory / name
            if not path.exists():
                _write_private_key(path, ec.generate_private_key(ec.SECP256R1()))
        passwords = self.directory / "passwords.json"
        if not passwords.exists():
            values = {
                name: secrets.token_urlsafe(18) for name in ("sanne", "bram", "resource-client")
            }
            passwords.write_text(json.dumps(values, indent=2))
            passwords.chmod(0o600)

    def agent_client_key(self) -> ec.EllipticCurvePrivateKey:
        """Private key the agent authenticates with at Keycloak (private_key_jwt)."""
        return _read_private_key(self.directory / "agent-client.pem")

    def agent_jwks(self) -> dict[str, Any]:
        """Public JWKS of the agent, for registration in Keycloak."""
        return _jwks(self.agent_client_key(), AGENT_KID)

    def agent_dpop(self) -> DPoPKey:
        """DPoP key of the agent, separate from the client key."""
        return DPoPKey(_read_private_key(self.directory / "agent-dpop.pem"))

    def checker_client_key(self) -> ec.EllipticCurvePrivateKey:
        """Private key of the second agent (private_key_jwt), separate from the first agent's."""
        return _read_private_key(self.directory / "checker-client.pem")

    def checker_jwks(self) -> dict[str, Any]:
        """Public JWKS of the second agent, for registration in Keycloak."""
        return _jwks(self.checker_client_key(), CHECKER_KID)

    def checker_dpop(self) -> DPoPKey:
        """DPoP key of the second agent."""
        return DPoPKey(_read_private_key(self.directory / "checker-dpop.pem"))

    def password(self, name: str) -> str:
        """Generated password or client secret, for example `sanne` or `resource-client`."""
        return json.loads((self.directory / "passwords.json").read_text())[name]
