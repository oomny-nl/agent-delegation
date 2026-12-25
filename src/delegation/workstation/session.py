"""The caseworker's workstation: sign in, consent, register and revoke a delegation.

In this design the workstation is a trusted component (Sanne's own client). The broad sign-in token,
the management token and all refresh tokens stay here; the agent only gets the subject token, and
the only audience of that token is the agent itself.

Sign-in is headless: this code fills in the Keycloak login form and clicks "Ja" on the consent
screen, exactly as a browser would. No password grant is used; it is the regular authorization code
flow with PKCE and consent. The response at the redirect URI must carry the same `state` as the
request and the right `iss` (RFC 9207).

Handing over to a second agent needs a second consent in the same session. Keycloak accepts only one
`delegation:client` agent per sign-in request, and the last consent replaces the previous one: after
it, Keycloak issues no new subject token for the first agent. The workstation therefore obtains that
token just before; after a handover the first agent can continue for five minutes at most.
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
    """Sign-in, consent or delegation management failed."""


def _pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _form(page: str, base: str) -> str:
    found = FORM_ACTION.search(page)
    if found is None:
        raise WorkstationError("Keycloak showed no form; check the user and the scopes")
    return urljoin(base, html.unescape(found.group(1)))


def visible_text(page: str) -> str:
    """Readable text of an HTML page (to show the consent screen)."""
    without_script = re.sub(r"<script.*?</script>", " ", page, flags=re.DOTALL)
    return re.sub(r"\s+", " ", html.unescape(TEXT.sub(" ", without_script))).strip()


@dataclass
class Tokens:
    """Tokens of one Keycloak session of the caseworker."""

    access_token: str
    refresh_token: str
    id_token: str | None = None
    consent_screen: str = ""


@dataclass
class Workstation:
    """Workstation client of one caseworker.

    Attributes:
        cfg: Settings of the stack.
        user: Username in Keycloak.
        password: Password of the user.
    """

    cfg: Settings
    user: str
    password: str
    session: Tokens | None = field(default=None, init=False)
    task: str | None = field(default=None, init=False)
    _cookies: Any = field(default=None, init=False, repr=False)
    _handover_refresh: str | None = field(default=None, init=False, repr=False)
    _kept_subject: str | None = field(default=None, init=False, repr=False)

    def _browser(self) -> httpx2.Client:
        browser = httpx2.Client(follow_redirects=False, timeout=30, cookies=self._cookies)

        def allow_insecure_cookies(_: httpx2.Response) -> None:
            # Keycloak sets Secure cookies; over HTTP in the local stack they must still go back.
            for cookie in browser.cookies.jar:
                cookie.secure = False

        browser.event_hooks["response"] = [allow_insecure_cookies]
        return browser

    def _is_callback(self, location: str) -> bool:
        target, expected = urlsplit(location), urlsplit(self.cfg.redirect_uri)
        return (target.scheme, target.netloc, target.path) == (
            expected.scheme,
            expected.netloc,
            expected.path,
        )

    def _follow_to_callback(
        self, browser: httpx2.Client, reply: httpx2.Response
    ) -> httpx2.Response:
        """Follow redirects within Keycloak up to the redirect URI or a page."""
        for _ in range(MAX_REDIRECTS):
            location = reply.headers.get("location", "")
            if reply.status_code not in (302, 303) or self._is_callback(location):
                return reply
            reply = browser.get(urljoin(str(reply.url), location))
        raise WorkstationError(f"more than {MAX_REDIRECTS} redirects during sign-in")

    def authorization_code(self, reply: httpx2.Response, state: str) -> str:
        """Authorization code from the response at the redirect URI, after checking state and iss.

        Raises:
            WorkstationError: On any other response, a different `state` or `iss`, or an error from
                Keycloak.
        """
        location = reply.headers.get("location", "")
        if reply.status_code not in (302, 303) or not self._is_callback(location):
            raise WorkstationError(f"no authorization code received (HTTP {reply.status_code})")
        params = {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}
        if not secrets.compare_digest(params.get("state", ""), state):
            raise WorkstationError("state in the response differs; sign-in aborted")
        if params.get("iss") != self.cfg.issuer:
            raise WorkstationError(f"iss in the response is {params.get('iss')!r}, not the realm")
        if "error" in params:
            description = params.get("error_description", "")
            raise WorkstationError(f"Keycloak refused: {params['error']} {description}".strip())
        if not params.get("code"):
            raise WorkstationError("response at the redirect URI without an authorization code")
        return params["code"]

    def _request(self, browser: httpx2.Client, scope: str) -> tuple[httpx2.Response, str, str]:
        """Start an authorization request with PKCE; returns response, state and code verifier."""
        verifier, challenge = _pkce()
        state = secrets.token_urlsafe(16)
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
                # Show every delegation again: without this Keycloak skips a case approved earlier
                # (task:...) on the consent screen.
                "prompt": "consent",
            },
        )
        return reply, state, verifier

    def _consent(
        self, browser: httpx2.Client, reply: httpx2.Response
    ) -> tuple[httpx2.Response, str]:
        """Click "Ja" on the consent screen; returns the response and the screen text."""
        reply = self._follow_to_callback(browser, reply)
        if reply.status_code != 200:
            return reply, ""
        screen = visible_text(reply.text)
        hidden = dict(HIDDEN.findall(reply.text))
        reply = browser.post(
            _form(reply.text, str(reply.url)),
            data={**hidden, "accept": "Ja"},
        )
        return self._follow_to_callback(browser, reply), screen

    def _redeem(self, reply: httpx2.Response, state: str, verifier: str) -> dict[str, Any]:
        """Exchange the authorization code for tokens."""
        return self._token(
            {
                "grant_type": "authorization_code",
                "code": self.authorization_code(reply, state),
                "redirect_uri": self.cfg.redirect_uri,
                "code_verifier": verifier,
                "resource": self.cfg.resource_url,
            }
        )

    def login(self, task: str, extra_scopes: tuple[str, ...] = ()) -> Tokens:
        """Sign in with PKCE, consent to the agent and the task, and keep the session.

        Args:
            task: Case number the agent gets a delegation for, for example `2026-0142`.
            extra_scopes: Extra scopes, for example `decision:make` for a decision of her own.

        Returns:
            The tokens of the new session (they stay in the workstation).
        """
        self.log_out()  # a new task never starts next to a live old session
        scope = " ".join(
            (
                "openid",
                f"delegation:client:{self.cfg.agent_id}",
                f"task:{task}",
                "delegation:manage",
                *extra_scopes,
            )
        )
        with self._browser() as browser:
            reply, state, verifier = self._request(browser, scope)
            reply = browser.post(
                _form(reply.text, str(reply.url)),
                data={"username": self.user, "password": self.password},
            )
            reply, screen = self._consent(browser, reply)
            self._cookies = browser.cookies
        tokens = self._redeem(reply, state, verifier)
        self.session = Tokens(
            tokens["access_token"], tokens["refresh_token"], tokens.get("id_token"), screen
        )
        self.task = task
        return self.session

    def permit_handover(self, delegation_id: str) -> str:
        """Permit the assistant to hand this case to the policy checker (read only).

        A second consent in the same Keycloak session: the screen names the second agent and the
        task. After that the API records the permission with the delegation.

        Args:
            delegation_id: The assistant's active delegation.

        Returns:
            The text of the consent screen.
        """
        kept = self.subject_token()
        scope = f"openid {self._checker_scope()} delegation:handover"
        with self._browser() as browser:
            reply, state, verifier = self._request(browser, scope)
            reply, screen = self._consent(browser, reply)
        self._handover_refresh = self._redeem(reply, state, verifier)["refresh_token"]
        self._kept_subject = kept
        token = self._refresh(
            self._handover_refresh, f"openid delegation:handover task:{self.task}"
        )["access_token"]
        reply = httpx2.put(
            f"{self._api()}/delegations/{delegation_id}/handover",
            headers={"Authorization": f"Bearer {token}"},
            timeout=30,
        )
        if reply.status_code != 200:
            raise WorkstationError(f"handover permission not recorded: {reply.text[:300]}")
        return screen

    def _checker_scope(self) -> str:
        return f"delegation:client:{self.cfg.checker_id} task:{self.task}"

    def checker_subject_token(self) -> str:
        """Token with `may_act` for the second agent; useless to the first."""
        if self._handover_refresh is None:
            raise WorkstationError("handover is not permitted; ask for consent first")
        reply = self._refresh(self._handover_refresh, f"openid {self._checker_scope()}")
        return reply["access_token"]

    def _token(self, data: dict[str, str]) -> dict[str, Any]:
        reply = httpx2.post(
            f"{self.cfg.oidc}/token",
            data={"client_id": self.cfg.workstation_id, **data},
            timeout=30,
        )
        if reply.status_code != 200:
            raise WorkstationError(f"token request refused: {reply.text[:200]}")
        return reply.json()

    def _refresh(self, refresh_token: str, scope: str) -> dict[str, Any]:
        return self._token(
            {
                "grant_type": "refresh_token",
                "refresh_token": refresh_token,
                "scope": scope,
                "resource": self.cfg.resource_url,
            }
        )

    def _downscope(self, scope: str) -> str:
        if self.session is None:
            raise WorkstationError("not signed in")
        tokens = self._refresh(self.session.refresh_token, scope)
        self.session.refresh_token = tokens.get("refresh_token", self.session.refresh_token)
        return tokens["access_token"]

    def management_token(self) -> str:
        """Token for delegation management; never leaves the workstation."""
        return self._downscope(f"openid delegation:manage task:{self.task}")

    def subject_token(self) -> str:
        """Token with `may_act` for the agent; its only audience is the agent itself."""
        if self._kept_subject is not None:
            return self._kept_subject  # after the second consent Keycloak issues no new one
        return self._downscope(f"openid delegation:client:{self.cfg.agent_id} task:{self.task}")

    def own_token(self, scope: str) -> str:
        """Token for an action by the caseworker herself, for example a decision."""
        return self._downscope(f"openid {scope}")

    def _api(self) -> str:
        return self.cfg.resource_url.rsplit("/", 1)[0]

    def register_delegation(self) -> dict[str, Any]:
        """Register the delegation in the API with the management token."""
        reply = httpx2.post(
            f"{self._api()}/delegations",
            headers={"Authorization": f"Bearer {self.management_token()}"},
            timeout=30,
        )
        if reply.status_code != 201:
            raise WorkstationError(f"delegation not registered: {reply.text[:300]}")
        return reply.json()

    def revoke(self, delegation_id: str) -> None:
        """Revoke the delegation, then end the Keycloak session (fixed order)."""
        reply = httpx2.delete(
            f"{self._api()}/delegations/{delegation_id}",
            headers={"Authorization": f"Bearer {self.management_token()}"},
            timeout=30,
        )
        if reply.status_code != 200:
            raise WorkstationError(f"revocation failed: {reply.text[:300]}")
        self.log_out()

    def log_out(self) -> None:
        """End the Keycloak session; that makes the agent's subject token inactive."""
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
            raise WorkstationError(f"sign-out failed: HTTP {reply.status_code}")
        self.session = self._cookies = self._handover_refresh = self._kept_subject = None
