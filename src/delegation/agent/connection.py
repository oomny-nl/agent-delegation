"""MCP connection of the agent, with the right token and a fresh DPoP proof per request.

Protocol requests (`initialize`, `tools/list`) use a protocol token with the read scope; the API
does not consume that token. A `tools/call` uses the token the agent obtained just before for that
one action (`AgentAuth.next`); it is discarded on use, so it never serves a second request.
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
    """httpx2 authentication: puts `Authorization: DPoP` and a DPoP proof on every request.

    Attributes:
        broker: Token broker of the agent.
        subject_token: Subject token of the caseworker.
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
        """Obtain the protocol token in advance, so that a refusal reaches the caller directly."""
        self._protocol_token()

    def auth_flow(self, request: httpx2.Request) -> Generator[httpx2.Request, httpx2.Response]:
        """Add token and proof to the request."""
        method = None
        if request.content:
            try:
                method = json.loads(request.content).get("method")
            except (ValueError, AttributeError):
                method = None
        if method == "tools/call":
            ready, self.next = self.next, None
            if ready is None:
                raise RuntimeError("tools/call without a token obtained for this action")
            token = ready.value
        else:
            token = self._protocol_token()
        request.headers["Authorization"] = f"DPoP {token}"
        request.headers["DPoP"] = self.broker.dpop.proof(
            request.method, str(request.url), access_token=token
        )
        self.last_denial = None
        reply = yield request
        if reply.status_code in (401, 403):
            self.last_denial = reply.headers.get("www-authenticate", "")


@asynccontextmanager
async def connect(broker: Broker, subject_token: str) -> AsyncGenerator[tuple[Client, AgentAuth]]:
    """Open an MCP session with the case API on behalf of the caseworker."""
    auth = AgentAuth(broker, subject_token)
    auth.prepare()
    async with (
        httpx2.AsyncClient(auth=auth, timeout=30) as http,
        Client(streamable_http_client(broker.meta.resource, http_client=http)) as client,
    ):
        yield client, auth
