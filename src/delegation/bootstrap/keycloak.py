"""Provision the realm `lindevoort` through the Keycloak Admin REST API.

Idempotent: if the realm exists and provisioning was completed (a marker in the secrets directory),
nothing changes; a new realm would get new keys while the API still knows the old ones. If the realm
exists without the marker, an earlier run was cut short: the realm is deleted and provisioned again.
`make demo` begins with `docker compose down -v`, so every demo starts from the same state. The FGAP
v2 permission and the client policy with the `may-act` executor go through the API because a realm
import does not handle them reliably.
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections.abc import Generator
from typing import Any

import httpx2

from delegation.config import Settings
from delegation.lab_secrets import LabSecrets

AGENT_SCOPES = ("case:read", "note:write", "case:handover", "policy:check")
# The second agent only reads. Without `case:handover` and `policy:check` it cannot hand over.
CHECKER_SCOPES = ("case:read",)
TOKEN_LIFETIME_AGENT_S = 60
MARKER = "realm-provisioned"

USERS = (
    {"username": "sanne", "firstName": "Sanne", "lastName": "de Vries", "role": "case_manager"},
    {"username": "bram", "firstName": "Bram", "lastName": "Jansen", "role": "intake"},
)


class BootstrapError(RuntimeError):
    """A provisioning step failed."""


def _verify(reply: httpx2.Response, step: str) -> httpx2.Response:
    if reply.status_code >= 400:
        raise BootstrapError(
            f"{step}: HTTP {reply.status_code} {reply.text[:300]}. "
            "Check that Keycloak 26.8.3 runs with the features from compose.yaml."
        )
    return reply


def wait_for_keycloak(cfg: Settings, timeout_s: int = 180) -> None:
    """Wait until Keycloak's master realm answers."""
    end = time.monotonic() + timeout_s
    while time.monotonic() < end:
        try:
            if httpx2.get(f"{cfg.keycloak_url}/realms/master", timeout=5).status_code == 200:
                return
        except httpx2.HTTPError:
            pass
        time.sleep(2)
    raise BootstrapError(f"Keycloak at {cfg.keycloak_url} not reachable after {timeout_s} s")


class _AdminAuth(httpx2.Auth):
    """Requests a new admin token when the previous one is about to expire (60 s in master)."""

    def __init__(self, cfg: Settings, user: str, password: str) -> None:
        self._url = f"{cfg.keycloak_url}/realms/master/protocol/openid-connect/token"
        self._form = {
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": user,
            "password": password,
        }
        self._token: tuple[str, float] | None = None

    def _valid_token(self) -> str:
        if self._token is None or self._token[1] < time.time() + 10:
            reply = _verify(
                httpx2.post(self._url, data=self._form, timeout=30), "sign in as administrator"
            ).json()
            self._token = (reply["access_token"], time.time() + int(reply["expires_in"]))
        return self._token[0]

    def auth_flow(self, request: httpx2.Request) -> Generator[httpx2.Request, httpx2.Response]:
        """Put a valid admin token on the request."""
        request.headers["Authorization"] = f"Bearer {self._valid_token()}"
        yield request


def admin_client(cfg: Settings, user: str, password: str) -> httpx2.Client:
    """Client for the Admin REST API, signed in through the master realm (renews itself)."""
    auth = _AdminAuth(cfg, user, password)
    auth._valid_token()  # sign in now, so that a wrong password shows up immediately
    return httpx2.Client(base_url=f"{cfg.keycloak_url}/admin/realms", auth=auth, timeout=30)


def _audience_mapper(audience: str) -> dict[str, Any]:
    return {
        "name": "audience",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {
            "included.client.audience": audience,
            "access.token.claim": "true",
            "introspection.token.claim": "true",
        },
    }


def create_realm(admin: httpx2.Client, cfg: Settings) -> None:
    """Create the realm, with events and FGAP v2."""
    _verify(
        admin.post(
            "",
            json={
                "realm": cfg.realm,
                "displayName": "Gemeente Lindevoort (fictief)",
                "enabled": True,
                "adminPermissionsEnabled": True,
                "eventsEnabled": True,
                "eventsExpiration": 86400,
                "adminEventsEnabled": True,
                "accessTokenLifespan": 300,
                "ssoSessionIdleTimeout": 1800,
                "internationalizationEnabled": True,
                "supportedLocales": ["nl", "en"],
                "defaultLocale": "nl",
            },
        ),
        "create realm",
    )


def create_scopes(admin: httpx2.Client, cfg: Settings) -> dict[str, str]:
    """Create tool, management and task scopes; returns name to id."""
    base = f"/{cfg.realm}/client-scopes"
    # Texts on the consent screen, in Dutch: this is what the caseworker of Lindevoort reads.
    text = {
        "case:read": "Dossiers lezen",
        "note:write": "Notities in dossiers schrijven",
        "decision:make": "Besluiten vastleggen",
        "delegation:manage": "Mandaten voor de dossierassistent beheren",
        "delegation:handover": "De assistent dit dossier aan een tweede agent laten voorleggen",
        "case:handover": "Een dossier aan een tweede agent voorleggen",
        "policy:check": "De beleidstoetser om een toets vragen",
    }
    for name, explanation in text.items():
        attributes = {"include.in.token.scope": "true", "display.on.consent.screen": "true"}
        attributes["consent.screen.text"] = explanation
        body = {"name": name, "protocol": "openid-connect", "attributes": attributes}
        receiver = cfg.checker_id if name == "policy:check" else cfg.resource_url
        body["protocolMappers"] = [_audience_mapper(receiver)]
        _verify(admin.post(base, json=body), f"scope {name}")
    task = {
        "name": "task",
        "protocol": "openid-connect",
        "attributes": {
            "include.in.token.scope": "true",
            "display.on.consent.screen": "true",
            "is.parameterized.scope": "true",
            "parameterized.scope.type": "custom",
            "parameterized.scope.regexp": r"^\d{4}-\d{4}$",
            "parameterized.scope.repeatable": "false",
        },
        "protocolMappers": [
            {
                "name": "task",
                "protocol": "openid-connect",
                "protocolMapper": "oidc-parameterized-scope-mapper",
                "config": {
                    "claim.name": "task",
                    "access.token.claim": "true",
                    "introspection.token.claim": "true",
                    "id.token.claim": "false",
                    "jsonType.label": "String",
                    "multivalued": "false",
                },
            }
        ],
    }
    _verify(admin.post(base, json=task), "scope task")
    by_name = {s["name"]: s for s in _verify(admin.get(base), "read scopes").json()}
    delegation = by_name["delegation:client"]
    # Keycloak fills in the name of the agent, so the screen always names the right agent.
    delegation.setdefault("attributes", {})["consent.screen.text"] = "{0} namens u laten handelen"
    _verify(admin.put(f"{base}/{delegation['id']}", json=delegation), "delegation consent text")
    return {name: s["id"] for name, s in by_name.items()}


def _create_client(admin: httpx2.Client, realm: str, body: dict[str, Any]) -> str:
    _verify(admin.post(f"/{realm}/clients", json=body), f"client {body['clientId']}")
    clients = admin.get(f"/{realm}/clients", params={"clientId": body["clientId"]}).json()
    return clients[0]["id"]


def _link_scopes(admin: httpx2.Client, path: str, scopes: dict[str, str], names: tuple) -> None:
    for name in names:
        _verify(admin.put(f"{path}/optional-client-scopes/{scopes[name]}"), f"scope {name}")


def _agent_client(client_id: str, name: str, owner: str, jwks: dict[str, Any]) -> dict[str, Any]:
    """Client settings of an agent: its own key, short-lived DPoP tokens, no roles."""
    return {
        "clientId": client_id,
        "name": name,
        "description": owner,
        "publicClient": False,
        "clientAuthenticatorType": "client-jwt",
        "serviceAccountsEnabled": True,
        "standardFlowEnabled": False,
        "directAccessGrantsEnabled": False,
        "fullScopeAllowed": False,
        "defaultClientScopes": ["basic"],
        "optionalClientScopes": [],
        "attributes": {
            "standard.token.exchange.enabled": "true",
            "access.token.lifespan": str(TOKEN_LIFETIME_AGENT_S),
            "dpop.bound.access.tokens": "true",
            "use.jwks.string": "true",
            "jwks.string": json.dumps(jwks),
            "token.endpoint.auth.signing.alg": "ES256",
        },
    }


def create_clients(
    admin: httpx2.Client, cfg: Settings, lab_secrets: LabSecrets, scopes: dict[str, str]
) -> dict[str, str]:
    """Create the resource, the workstation and both agents; returns clientId to internal id."""
    r = cfg.realm
    ids = {}
    ids[cfg.resource_url] = _create_client(
        admin,
        r,
        {
            "clientId": cfg.resource_url,
            "name": "Dossier-API (MCP-server)",
            "publicClient": False,
            "secret": lab_secrets.password("resource-client"),
            "standardFlowEnabled": False,
            "directAccessGrantsEnabled": False,
            # Service account with view-users only: before a new delegation the API verifies that
            # the Keycloak session of the previous delegation has really ended.
            "serviceAccountsEnabled": True,
            # Keycloak 26.8.2 requires the scope `kc-admin-api` for the Admin API (CVE-2026-19688).
            # Optional: only the token for the session check gets that audience.
            "optionalClientScopes": ["kc-admin-api"],
        },
    )
    ids[cfg.workstation_id] = _create_client(
        admin,
        r,
        {
            "clientId": cfg.workstation_id,
            "name": "Werkplek klantmanagers",
            "publicClient": True,
            "consentRequired": True,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "redirectUris": [cfg.redirect_uri],
            "defaultClientScopes": ["basic", "profile"],
            "optionalClientScopes": [],
            "attributes": {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": "+"},
        },
    )
    owner = "Eigenaar: team Werk en Inkomen; sponsor: afdelingsmanager"
    ids[cfg.agent_id] = _create_client(
        admin,
        r,
        _agent_client(cfg.agent_id, "Dossierassistent (AI-agent)", owner, lab_secrets.agent_jwks()),
    )
    ids[cfg.checker_id] = _create_client(
        admin,
        r,
        _agent_client(
            cfg.checker_id, "Beleidstoetser (AI-agent)", owner, lab_secrets.checker_jwks()
        ),
    )
    workstation_path = f"/{r}/clients/{ids[cfg.workstation_id]}"
    _link_scopes(
        admin,
        workstation_path,
        scopes,
        ("task", "delegation:manage", "delegation:handover", "decision:make", "delegation:client"),
    )
    _link_scopes(admin, f"/{r}/clients/{ids[cfg.agent_id]}", scopes, AGENT_SCOPES)
    _link_scopes(admin, f"/{r}/clients/{ids[cfg.checker_id]}", scopes, CHECKER_SCOPES)
    return ids


def grant_session_view(admin: httpx2.Client, cfg: Settings, ids: dict[str, str]) -> None:
    """Give the service account of the resource only the role `view-users`."""
    r = cfg.realm
    sa = admin.get(f"/{r}/clients/{ids[cfg.resource_url]}/service-account-user").json()
    rm = admin.get(f"/{r}/clients", params={"clientId": "realm-management"}).json()[0]
    role = _verify(admin.get(f"/{r}/clients/{rm['id']}/roles/view-users"), "role view-users")
    _verify(
        admin.post(f"/{r}/users/{sa['id']}/role-mappings/clients/{rm['id']}", json=[role.json()]),
        "assign view-users",
    )


def create_users(admin: httpx2.Client, cfg: Settings, lab_secrets: LabSecrets) -> None:
    """Create the fictional caseworkers with generated passwords."""
    for g in USERS:
        body = {
            "username": g["username"],
            "firstName": g["firstName"],
            "lastName": g["lastName"],
            "email": f"{g['username']}@lindevoort.example",
            "emailVerified": True,
            "enabled": True,
            "attributes": {"role": [g["role"]]},
            "credentials": [
                {
                    "type": "password",
                    "value": lab_secrets.password(g["username"]),
                    "temporary": False,
                }
            ],
        }
        _verify(admin.post(f"/{cfg.realm}/users", json=body), f"user {g['username']}")


def create_delegation_permission(admin: httpx2.Client, cfg: Settings, ids: dict[str, str]) -> None:
    """FGAP v2: only the two agents may act on behalf of caseworkers (scope `delegate`)."""
    r = cfg.realm
    ap = admin.get(f"/{r}/clients", params={"clientId": "admin-permissions"}).json()[0]["id"]
    base = f"/{r}/clients/{ap}/authz/resource-server"
    agents = [ids[cfg.agent_id], ids[cfg.checker_id]]
    policy = _verify(
        admin.post(
            f"{base}/policy/client",
            json={"name": "only-admitted-agents", "clients": agents},
        ),
        "delegation policy",
    ).json()
    _verify(
        admin.post(
            f"{base}/permission/scope",
            json={
                "name": "agents-may-act-for-caseworkers",
                "resourceType": "Users",
                "scopes": ["delegate"],
                "policies": [policy["id"]],
                "decisionStrategy": "UNANIMOUS",
            },
        ),
        "delegation permission",
    )


def create_client_policy(admin: httpx2.Client, cfg: Settings) -> None:
    """Enable the `may-act` executor for all clients (revalidates every `may_act` claim)."""
    r = cfg.realm
    profile = {
        "name": "delegation-check",
        "executors": [{"executor": "may-act", "configuration": {}}],
    }
    _verify(
        admin.put(f"/{r}/client-policies/profiles", json={"profiles": [profile]}),
        "client policy profile",
    )
    policy = {
        "name": "may-act-for-all-clients",
        "enabled": True,
        "conditions": [{"condition": "any-client", "configuration": {}}],
        "profiles": ["delegation-check"],
    }
    _verify(
        admin.put(f"/{r}/client-policies/policies", json={"policies": [policy]}),
        "client policy",
    )


def provision(cfg: Settings, lab_secrets: LabSecrets, admin: httpx2.Client) -> None:
    """Run all provisioning steps."""
    create_realm(admin, cfg)
    scopes = create_scopes(admin, cfg)
    ids = create_clients(admin, cfg, lab_secrets, scopes)
    grant_session_view(admin, cfg, ids)
    create_users(admin, cfg, lab_secrets)
    create_delegation_permission(admin, cfg, ids)
    create_client_policy(admin, cfg)


def main() -> None:
    """Entry point of the `init` container."""
    cfg = Settings.from_environment()
    lab_secrets = LabSecrets(cfg.lab_secrets_dir)
    lab_secrets.ensure_exist()
    wait_for_keycloak(cfg)
    admin = admin_client(
        cfg,
        os.environ.get("KC_BOOTSTRAP_ADMIN_USERNAME", "admin"),
        os.environ["KC_BOOTSTRAP_ADMIN_PASSWORD"],
    )
    marker = cfg.lab_secrets_dir / MARKER
    try:
        if admin.get(f"/{cfg.realm}").status_code == 200:
            if marker.exists():
                print(f"Realm {cfg.realm} exists and is provisioned; nothing to do")
                return
            print(f"Realm {cfg.realm} is not fully provisioned; provisioning again")
            _verify(admin.delete(f"/{cfg.realm}"), "delete incomplete realm")
        marker.unlink(missing_ok=True)
        provision(cfg, lab_secrets, admin)
    except BootstrapError as error:
        print(f"Provisioning failed: {error}", file=sys.stderr)
        raise SystemExit(1) from error
    marker.write_text(f"{cfg.realm}\n")
    print(f"Realm {cfg.realm} provisioned at {cfg.keycloak_url}")


if __name__ == "__main__":
    main()
