"""Werkplek van de medewerker: inloggen, toestemming geven, mandaat registreren en intrekken.

De werkplek is in dit ontwerp een vertrouwde component (Sannes eigen client). Het brede
logintoken, het beheertoken en alle refresh tokens blijven hier; de agent krijgt alleen het
subject token, en dat heeft als audience uitsluitend de agent zelf.

Inloggen gebeurt headless: deze code vult het Keycloak-loginformulier in en klikt op het
toestemmingsscherm op "Ja", precies zoals een browser dat doet. Er wordt geen password grant
gebruikt; het is de gewone authorization code flow met PKCE en consent. Het antwoord op de
redirect-URI moet dezelfde `state` dragen als het verzoek en de juiste `iss` (RFC 9207).
"""

from __future__ import annotations

import base64
import hashlib
import html
import re
import secrets
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urljoin, urlsplit

import httpx2

from delegation.config import Settings

FORM_ACTION = re.compile(r'<form[^>]*action="([^"]+)"')
HIDDEN = re.compile(r'<input[^>]*type="hidden"[^>]*name="([^"]+)"[^>]*value="([^"]*)"')
TEXT = re.compile(r"<[^>]+>")
MAX_REDIRECTS = 10


class WorkstationError(RuntimeError):
    """Inloggen, toestemming of mandaatbeheer mislukte."""


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _form(page: str, base: str) -> str:
    found = FORM_ACTION.search(page)
    if found is None:
        raise WorkstationError("Keycloak toonde geen formulier; controleer gebruiker en scopes")
    return urljoin(base, html.unescape(found.group(1)))


def visible_text(page: str) -> str:
    """Leesbare tekst van een HTML-pagina (voor het tonen van het toestemmingsscherm)."""
    without_script = re.sub(r"<script.*?</script>", " ", page, flags=re.DOTALL)
    return re.sub(r"\s+", " ", html.unescape(TEXT.sub(" ", without_script))).strip()


@dataclass
class Tokens:
    """Tokens van één Keycloak-sessie van de medewerker."""

    access_token: str
    refresh_token: str
    id_token: str | None = None
    consent_screen: str = ""


@dataclass
class Workstation:
    """Werkplek-client van één medewerker.

    Attributes:
        inst: Instellingen van de keten.
        gebruiker: Gebruikersnaam in Keycloak.
        wachtwoord: Wachtwoord van de gebruiker.
    """

    cfg: Settings
    user: str
    password: str
    session: Tokens | None = field(default=None, init=False)
    task: str | None = field(default=None, init=False)

    def _browser(self) -> httpx2.Client:
        browser = httpx2.Client(follow_redirects=False, timeout=30)

        def unsafe_allow(_: httpx2.Response) -> None:
            # Keycloak zet Secure-cookies; in de lokale HTTP-keten moeten ze toch terug.
            for cookie in browser.cookies.jar:
                cookie.secure = False

        browser.event_hooks["response"] = [unsafe_allow]
        return browser

    def _is_callback(self, location: str) -> bool:
        purpose, expected = urlsplit(location), urlsplit(self.cfg.redirect_uri)
        return (purpose.scheme, purpose.netloc, purpose.path) == (
            expected.scheme,
            expected.netloc,
            expected.path,
        )

    def _to_callback(self, browser: httpx2.Client, reply: httpx2.Response) -> httpx2.Response:
        """Volg doorverwijzingen binnen Keycloak tot de redirect-URI of een pagina."""
        for _ in range(MAX_REDIRECTS):
            location = reply.headers.get("location", "")
            if reply.status_code not in (302, 303) or self._is_callback(location):
                return reply
            reply = browser.get(urljoin(str(reply.url), location))
        raise WorkstationError(f"meer dan {MAX_REDIRECTS} doorverwijzingen tijdens het inloggen")

    def authorization_code(self, reply: httpx2.Response, state: str) -> str:
        """Autorisatiecode uit het antwoord op de redirect-URI, na controle van state en iss.

        Raises:
            WerkplekFout: Bij een ander antwoord, een afwijkende `state` of `iss`, of een fout
                van Keycloak.
        """
        location = reply.headers.get("location", "")
        if reply.status_code not in (302, 303) or not self._is_callback(location):
            raise WorkstationError(f"geen autorisatiecode ontvangen (HTTP {reply.status_code})")
        params = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
        if not secrets.compare_digest(params.get("state", ""), state):
            raise WorkstationError("state in het antwoord wijkt af; inloggen afgebroken")
        if params.get("iss") != self.cfg.issuer:
            raise WorkstationError(f"iss in het antwoord is {params.get('iss')!r}, niet de realm")
        if "error" in params:
            description = params.get("error_description", "")
            raise WorkstationError(f"Keycloak weigerde: {params['error']} {description}".strip())
        if not params.get("code"):
            raise WorkstationError("antwoord op de redirect-URI zonder autorisatiecode")
        return params["code"]

    def login(self, task: str, extra_scopes: tuple[str, ...] = ()) -> Tokens:
        """Log in met PKCE, geef toestemming voor de agent en de taak, en bewaar de sessie.

        Args:
            taak: Dossiernummer waarvoor de agent een mandaat krijgt, bijvoorbeeld `2026-0142`.
            extra_scopes: Extra scopes, bijvoorbeeld `decision:make` voor een eigen besluit.

        Returns:
            De tokens van de nieuwe sessie (blijven in de werkplek).
        """
        self.log_out()  # een nieuwe taak begint nooit naast een levende oude sessie
        scope = " ".join(
            (
                "openid",
                f"delegation:client:{self.cfg.agent_id}",
                f"task:{task}",
                "delegation:manage",
                *extra_scopes,
            )
        )
        verifier, challenge = _pkce()
        state = secrets.token_urlsafe(16)
        with self._browser() as browser:
            reply = browser.get(
                f"{self.cfg.oidc}/auth",
                params={
                    "client_id": self.cfg.workstation_id,
                    "response_type": "code",
                    "redirect_uri": self.cfg.redirect_uri,
                    "scope": scope,
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                    "state": state,
                    "resource": self.cfg.resource_url,
                    "ui_locales": "nl",
                    # Elk mandaat opnieuw tonen: zonder dit slaat Keycloak een eerder
                    # goedgekeurd dossier (taak:...) over op het toestemmingsscherm.
                    "prompt": "consent",
                },
            )
            reply = browser.post(
                _form(reply.text, str(reply.url)),
                data={"username": self.user, "password": self.password},
            )
            reply = self._to_callback(browser, reply)
            screen = ""
            if reply.status_code == 200:
                screen = visible_text(reply.text)
                hidden = dict(HIDDEN.findall(reply.text))
                reply = browser.post(
                    _form(reply.text, str(reply.url)),
                    data={**hidden, "accept": "Ja"},
                )
                reply = self._to_callback(browser, reply)
        code = self.authorization_code(reply, state)
        tokens = self._token(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.cfg.redirect_uri,
                "code_verifier": verifier,
                "resource": self.cfg.resource_url,
            }
        )
        self.session = Tokens(
            tokens["access_token"], tokens["refresh_token"], tokens.get("id_token"), screen
        )
        self.task = task
        return self.session

    def _token(self, data: dict[str, str]) -> dict[str, Any]:
        reply = httpx2.post(
            f"{self.cfg.oidc}/token",
            data={"client_id": self.cfg.workstation_id, **data},
            timeout=30,
        )
        if reply.status_code != 200:
            raise WorkstationError(f"tokenverzoek geweigerd: {reply.text[:200]}")
        return reply.json()

    def _refine(self, scope: str) -> str:
        if self.session is None:
            raise WorkstationError("niet ingelogd")
        tokens = self._token(
            {
                "grant_type": "refresh_token",
                "refresh_token": self.session.refresh_token,
                "scope": scope,
                "resource": self.cfg.resource_url,
            }
        )
        self.session.refresh_token = tokens.get("refresh_token", self.session.refresh_token)
        return tokens["access_token"]

    def management_token(self) -> str:
        """Token voor mandaatbeheer; verlaat de werkplek nooit."""
        return self._refine(f"openid delegation:manage task:{self.task}")

    def subject_token(self) -> str:
        """Token met `may_act` voor de agent; audience is alleen de agent zelf."""
        return self._refine(f"openid delegation:client:{self.cfg.agent_id} task:{self.task}")

    def own_token(self, scope: str) -> str:
        """Token voor een eigen handeling van de medewerker, bijvoorbeeld een besluit."""
        return self._refine(f"openid {scope}")

    def _api(self) -> str:
        return self.cfg.resource_url.rsplit("/", 1)[0]

    def register_item_delegation(self) -> dict[str, Any]:
        """Registreer het mandaat in de API met het beheertoken."""
        reply = httpx2.post(
            f"{self._api()}/delegations",
            headers={"Authorization": f"Bearer {self.management_token()}"},
            timeout=30,
        )
        if reply.status_code != 201:
            raise WorkstationError(f"mandaat niet geregistreerd: {reply.text[:300]}")
        return reply.json()

    def revoke(self, delegation_id: str) -> None:
        """Trek het mandaat in en beëindig daarna de Keycloak-sessie (vaste volgorde)."""
        reply = httpx2.delete(
            f"{self._api()}/delegations/{delegation_id}",
            headers={"Authorization": f"Bearer {self.management_token()}"},
            timeout=30,
        )
        if reply.status_code != 200:
            raise WorkstationError(f"intrekken mislukt: {reply.text[:300]}")
        self.log_out()

    def log_out(self) -> None:
        """Beëindig de Keycloak-sessie; het subject token van de agent wordt daarmee inactief."""
        if self.session is None:
            return
        reply = httpx2.post(
            f"{self.cfg.oidc}/logout",
            data={
                "client_id": self.cfg.workstation_id,
                "refresh_token": self.session.refresh_token,
            },
            timeout=30,
        )
        if reply.status_code not in (200, 204):
            raise WorkstationError(f"uitloggen mislukt: HTTP {reply.status_code}")
        self.session = None
