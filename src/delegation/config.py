"""Instellingen uit de omgeving, gedeeld door API, agent, werkplek en bootstrap."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    """Configuratie van de demo-keten.

    Attributes:
        keycloak_url: Basis-URL van Keycloak zoals de containers hem bereiken.
        realm: Naam van de realm.
        resource_url: Canonieke URI van de MCP-server; ook de clientId van de resource in Keycloak.
        lab_secrets_dir: Map met lokaal gegenereerde sleutels en wachtwoorden (nooit in git).
        db_path: SQLite-bestand van de API (mandaten, eenmalig gebruik, audit).
        anchor_path: Apart bestand (eigen volume) met de ketenkop van het auditlog per record.
        max_skew: Maximale klokafwijking in seconden tussen Keycloak en API.
        agent_id: clientId van de agent.
        workstation_id: clientId van de werkplek van de medewerker.
        redirect_uri: Redirect-URI van de werkplek.
        checker_id: clientId van de tweede agent (de beleidstoetser); ook de audience van tokens
            voor zijn A2A-endpoint.
        checker_url: URL van het A2A-endpoint van de tweede agent.
    """

    keycloak_url: str
    realm: str
    resource_url: str
    lab_secrets_dir: Path
    db_path: Path
    max_skew: int
    anchor_path: Path = Path("/anchor/audit-anchor.log")
    agent_id: str = "case_assistant"
    workstation_id: str = "workstation"
    redirect_uri: str = "http://localhost:8765/callback"
    checker_id: str = "policy_checker"
    checker_url: str = "http://policy-checker:8001/a2a"

    @property
    def issuer(self) -> str:
        """Issuer van de realm (Keycloak bepaalt hem uit de host waarmee hij bereikt wordt)."""
        return f"{self.keycloak_url}/realms/{self.realm}"

    @property
    def oidc(self) -> str:
        """Basis van de OpenID Connect-endpoints van de realm."""
        return f"{self.issuer}/protocol/openid-connect"

    @classmethod
    def from_environment(cls) -> Settings:
        """Lees de instellingen uit de omgeving; standaardwaarden horen bij de compose-keten."""
        return cls(
            keycloak_url=_env("KEYCLOAK_URL", "http://keycloak:8080").rstrip("/"),
            realm=_env("REALM", "lindevoort"),
            resource_url=_env("RESOURCE_URL", "http://case-mcp:8000/mcp"),
            lab_secrets_dir=Path(_env("LAB_SECRETS_DIR", "/lab_secrets")),
            db_path=Path(_env("DB_PATH", "/data/delegation.db")),
            max_skew=int(_env("MAX_SKEW", "2")),
            anchor_path=Path(_env("ANCHOR_PATH", "/anchor/audit-anchor.log")),
            checker_url=_env("CHECKER_URL", "http://policy-checker:8001/a2a"),
        )
