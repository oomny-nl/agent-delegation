"""MCP-verbinding van de agent met per verzoek het juiste token en een vers DPoP-bewijs.

Protocolverzoeken (`initialize`, `tools/list`) gebruiken een protocoltoken met de leesscope; dat
token wordt door de API niet verbruikt. Een `tools/call` gebruikt het token dat de agent vlak
ervoor speciaal voor die ene actie heeft opgehaald (`AgentAuth.volgende`); dat wordt bij gebruik
meteen weggegooid, zodat het nooit voor een tweede verzoek dient.
"""

from __future__ import annotations

import json
import time
from collections.abc import AsyncGenerator, Generator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field

import httpx2
from mcp.client.client import Client
from mcp.client.streamable_http import streamable_http_client

from delegation.agent.broker import Broker, DelegatedToken


@dataclass
class AgentAuth(httpx2.Auth):
    """httpx2-authenticatie: zet `Authorization: DPoP` en een DPoP-bewijs op elk verzoek.

    Attributes:
        makelaar: Tokenmakelaar van de agent.
        subject_token: Subject token van de medewerker.
    """

    broker: Broker
    subject_token: str
    requires_request_body = True
    next: DelegatedToken | None = field(default=None, init=False)
    last_denial: str | None = field(default=None, init=False)
    _protocol: DelegatedToken | None = field(default=None, init=False)

    def _protocol_token(self) -> str:
        if self._protocol is None or self._protocol.expires < time.time() + 5:
            self._protocol = self.broker.delegated(self.subject_token, "case:read")
        return self._protocol.value

    def prepare(self) -> None:
        """Haal het protocoltoken vooraf op, zodat een weigering direct bij de aanroeper komt."""
        self._protocol_token()

    def auth_flow(self, request: httpx2.Request) -> Generator[httpx2.Request, httpx2.Response]:
        """Voeg token en bewijs toe aan het verzoek."""
        method = None
        if request.content:
            try:
                method = json.loads(request.content).get("method")
            except (ValueError, AttributeError):
                method = None
        if method == "tools/call":
            ready, self.next = self.next, None
            if ready is None:
                raise RuntimeError("tools/call zonder vooraf opgehaald token voor deze actie")
            token = ready.value
        else:
            token = self._protocol_token()
        request.headers["Authorization"] = f"DPoP {token}"
        request.headers["DPoP"] = self.broker.dpop.evidence(
            request.method, str(request.url), access_token=token
        )
        self.last_denial = None
        reply = yield request
        if reply.status_code in (401, 403):
            self.last_denial = reply.headers.get("www-authenticate", "")


@asynccontextmanager
async def connect(broker: Broker, subject_token: str) -> AsyncGenerator[tuple[Client, AgentAuth]]:
    """Open een MCP-sessie met de dossier-API namens de medewerker."""
    auth = AgentAuth(broker, subject_token)
    auth.prepare()
    async with (
        httpx2.AsyncClient(auth=auth, timeout=30) as http,
        Client(streamable_http_client(broker.meta.resource, http_client=http)) as client,
    ):
        yield client, auth
