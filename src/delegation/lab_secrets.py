"""Lokaal gegenereerde sleutels en wachtwoorden van de demo.

Alles wordt bij de eerste start in de geheimenmap (een Docker-volume) aangemaakt en komt nooit in
git. In productie horen de sleutels in een HSM of key vault.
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


def _write_priv(path: Path, key: ec.EllipticCurvePrivateKey) -> None:
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    path.write_bytes(pem)
    path.chmod(0o600)


def _read_priv(path: Path) -> ec.EllipticCurvePrivateKey:
    key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise TypeError(f"{path} bevat geen EC-sleutel; verwijder de geheimenmap en start opnieuw")
    return key


def _jwks(key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, Any]:
    jwk = json.loads(ECAlgorithm.to_jwk(key.public_key()))
    jwk.update({"kid": kid, "use": "sig", "alg": "ES256"})
    return {"keys": [jwk]}


@dataclass(frozen=True)
class LabSecrets:
    """Toegang tot de geheimenmap.

    Attributes:
        map: Pad naar de geheimenmap.
    """

    map: Path

    def care_that_ze_exist(self) -> None:
        """Genereer ontbrekende sleutels en wachtwoorden (idempotent)."""
        self.map.mkdir(parents=True, exist_ok=True)
        for name in KEY_FILES:
            path = self.map / name
            if not path.exists():
                _write_priv(path, ec.generate_private_key(ec.SECP256R1()))
        passwords = self.map / "passwords.json"
        if not passwords.exists():
            values = {
                name: secrets.token_urlsafe(18) for name in ("sanne", "bram", "resource-client")
            }
            passwords.write_text(json.dumps(values, indent=2))
            passwords.chmod(0o600)

    def agent_client_key(self) -> ec.EllipticCurvePrivateKey:
        """Privésleutel waarmee de agent zich bij Keycloak authenticeert (private_key_jwt)."""
        return _read_priv(self.map / "agent-client.pem")

    def agent_jwks(self) -> dict[str, Any]:
        """Publieke JWKS van de agent, voor registratie in Keycloak."""
        return _jwks(self.agent_client_key(), AGENT_KID)

    def agent_dpop(self) -> DPoPKey:
        """DPoP-sleutel van de agent (los van de clientsleutel)."""
        return DPoPKey(_read_priv(self.map / "agent-dpop.pem"))

    def checker_client_key(self) -> ec.EllipticCurvePrivateKey:
        """Privésleutel van de tweede agent (private_key_jwt), los van die van de eerste."""
        return _read_priv(self.map / "checker-client.pem")

    def checker_jwks(self) -> dict[str, Any]:
        """Publieke JWKS van de tweede agent, voor registratie in Keycloak."""
        return _jwks(self.checker_client_key(), CHECKER_KID)

    def checker_dpop(self) -> DPoPKey:
        """DPoP-sleutel van de tweede agent."""
        return DPoPKey(_read_priv(self.map / "checker-dpop.pem"))

    def password(self, name: str) -> str:
        """Gegenereerd wachtwoord of clientgeheim, bijvoorbeeld `sanne` of `resource-client`."""
        return json.loads((self.map / "passwords.json").read_text())[name]
