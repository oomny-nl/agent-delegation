"""Entra-variant: verzoeken volgens de agent-OBO-flow en claimnormalisatie (gemockt)."""

from __future__ import annotations

from typing import Any

import httpx2
import pytest

from delegation.entra import (
    EntraAgent,
    EntraError,
    blueprint_token,
    managed_identity_token,
    normalize_entra,
    normalize_keycloak,
    on_behalf_of_caseworker,
)

AGENT = EntraAgent("tenant", "blueprint-app", "agent-app", "mi-client")


class _Reply:
    def __init__(self, status: int, content: dict[str, Any]) -> None:
        self.status_code = status
        self._content = content
        self.text = str(content)

    def json(self) -> dict[str, Any]:
        return self._content


@pytest.fixture
def requests(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []

    def post(url: str, data: dict[str, str], **_: Any) -> _Reply:
        seen.append({"url": url, **data})
        return _Reply(200, {"access_token": f"token-{len(seen)}"})

    monkeypatch.setattr(httpx2, "post", post)
    return seen


def test_blueprint_token_used_fmi_path_and_managed_identity(
    requests: list[dict[str, Any]],
) -> None:
    assert blueprint_token(AGENT, "mi-token") == "token-1"
    request = requests[0]
    assert request["client_id"] == "blueprint-app"
    assert request["fmi_path"] == "agent-app"
    assert request["client_assertion"] == "mi-token"
    assert request["scope"] == "api://AzureADTokenExchange/.default"
    assert "client_secret" not in request


def test_obo_by_agent_identity(requests: list[dict[str, Any]]) -> None:
    on_behalf_of_caseworker(AGENT, "t1", "user_token", "api://case_id/case_id.read")
    request = requests[0]
    assert request["client_id"] == "agent-app"
    assert request["grant_type"] == "urn:ietf:params:oauth:grant-type:jwt-bearer"
    assert request["requested_token_use"] == "on_behalf_of"
    assert request["assertion"] == "user_token"
    assert request["client_assertion"] == "t1"


def test_denial_becomes_error(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(httpx2, "post", lambda *a, **k: _Reply(400, {"error": "AADSTS65001"}))
    with pytest.raises(EntraError, match="AADSTS65001"):
        blueprint_token(AGENT, "mi-token")


def test_managed_identity_via_container_apps(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def get(url: str, params: dict[str, str], headers: dict[str, str], **_: Any) -> _Reply:
        seen.update(url=url, params=params, headers=headers)
        return _Reply(200, {"access_token": "mi"})

    monkeypatch.setenv("IDENTITY_ENDPOINT", "http://localhost:42356/msi/token")
    monkeypatch.setenv("IDENTITY_HEADER", "secret-of-the-platform")
    monkeypatch.setattr(httpx2, "get", get)
    assert managed_identity_token("mi-client") == "mi"
    assert seen["params"]["resource"] == "api://AzureADTokenExchange"
    assert seen["headers"]["X-IDENTITY-HEADER"] == "secret-of-the-platform"


# Claims per scenario volgens learn.microsoft.com/entra/agent-id/agent-token-claims.
OBO_ON_BEHALF_OF_HUMAN = {
    "idtyp": "user",
    "xms_idrel": "1",
    "azp": "agent",
    "scp": "case:read",
    "oid": "caseworker",
    "xms_act_fct": "3 11",
}


def test_normalization_keycloak_and_entra_same_outcome() -> None:
    keycloak = normalize_keycloak(
        {"sub": "caseworker", "scope": "case:read", "act": {"client_id": "agent"}}
    )
    entra = normalize_entra(OBO_ON_BEHALF_OF_HUMAN, frozenset({"agent"}))
    assert keycloak == entra


def test_entra_v1_token_with_appid() -> None:
    claims = {k: v for k, v in OBO_ON_BEHALF_OF_HUMAN.items() if k != "azp"} | {"appid": "agent"}
    assert normalize_entra(claims, frozenset({"agent"})).agent == "agent"


@pytest.mark.parametrize(
    ("otherwise", "message"),
    [
        ({"xms_act_fct": None}, "AgentIdentity"),
        ({"xms_act_fct": "3 9"}, "AgentIdentity"),
        # Autonoom (app-only): idtyp app, onderwerp is de agent identity, scp "/".
        (
            {"idtyp": "app", "xms_idrel": "7", "xms_sub_fct": "9 3 11", "scp": "/"},
            "app-only",
        ),
        ({"idtyp": None, "scp": "/"}, "app-only"),
        ({"scp": ""}, "app-only"),
        # Het eigen gebruikersaccount van de agent: idtyp user, maar xms_sub_fct 13.
        ({"xms_sub_fct": "13"}, "gebruikersaccount"),
        ({"azp": "foreign"}, "niet toegelaten"),
        ({"oid": None}, "oid"),
    ],
)
def test_entra_denies(otherwise: dict[str, Any], message: str) -> None:
    claims = {k: v for k, v in (OBO_ON_BEHALF_OF_HUMAN | otherwise).items() if v is not None}
    with pytest.raises(ValueError, match=message):
        normalize_entra(claims, frozenset({"agent"}))


def test_keycloak_without_act() -> None:
    with pytest.raises(ValueError, match="act"):
        normalize_keycloak({"sub": "m", "scope": "x"})
