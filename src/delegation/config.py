"""Settings from the environment, shared by the API, agents, workstation and bootstrap."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


@dataclass(frozen=True)
class Settings:
    """Configuration of the demo stack.

    Attributes:
        keycloak_url: Base URL of Keycloak as the containers reach it.
        realm: Name of the realm.
        resource_url: Canonical URI of the MCP server; also the resource clientId in Keycloak.
        lab_secrets_dir: Directory with locally generated keys and passwords (never in git).
        db_path: SQLite file of the API (delegations, single use, audit).
        anchor_path: File on its own volume with the chain head of the audit log per record.
        max_skew: Maximum clock skew in seconds between Keycloak and the API.
        agent_id: clientId of the agent.
        workstation_id: clientId of the caseworker's workstation.
        redirect_uri: Redirect URI of the workstation.
        checker_id: clientId of the second agent (the policy checker); also the audience of tokens
            for its A2A endpoint.
        checker_url: URL of the second agent's A2A endpoint.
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
        """Issuer of the realm (Keycloak derives it from the host it is reached at)."""
        return f"{self.keycloak_url}/realms/{self.realm}"

    @property
    def oidc(self) -> str:
        """Base of the realm's OpenID Connect endpoints."""
        return f"{self.issuer}/protocol/openid-connect"

    @classmethod
    def from_environment(cls) -> Settings:
        """Read the settings from the environment; the defaults match the Compose stack."""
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
