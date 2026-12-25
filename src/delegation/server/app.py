"""Case API of the fictional municipality of Lindevoort, exposed as an MCP server.

- MCP tools for the agent (`/mcp`), behind the AgentGateway (DPoP, introspection, scope per tool).
- Delegation registry for the caseworker (`/delegations`), with her own Bearer token without `act`.
- Handover to a second agent: only with the caseworker's permission (`/delegations/{id}/handover`)
  and registered per subtask by the first agent (`hand_over_case`).
- The caseworker's own decision (`/cases/{case_id}/decision`): for the human, never for the agent.
- Protected Resource Metadata (RFC 9728) at `/.well-known/oauth-protected-resource/mcp`.
"""

from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import anyio
import uvicorn
from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.transport_security import TransportSecuritySettings
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from delegation.config import Settings
from delegation.lab_secrets import LabSecrets
from delegation.server.case_data import CASES, caseworker_denial
from delegation.server.gateway import MAX_BODY, AgentGateway, TooLarge, challenge, read_body
from delegation.server.storage import Admission, Handover, HistoryChanged, Storage
from delegation.server.tokens import CheckedToken, TokenCheck, TokenError, actor

log = logging.getLogger("case-mcp")

TOOL_SCOPES = {
    "read_case": "case:read",
    "add_note": "note:write",
    "record_decision": "decision:make",
    "hand_over_case": "case:handover",
}
# The only tool for the second agent. It cannot write or hand over, even with the scope.
SECOND_AGENT_TOOL = "read_case"
MAX_OUTCOME = 200


@dataclass
class Service:
    """Shared parts of the API: built lazily, and exactly once.

    Even with concurrent first requests there is only one `Storage` (one connection and one lock);
    two instances could each continue an audit chain of their own.
    """

    cfg: Settings
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _storage: Storage | None = field(default=None, init=False, repr=False)
    _check: TokenCheck | None = field(default=None, init=False, repr=False)
    # Token the first agent registered a subtask with, and its expiry. In memory only: after a
    # restart of the API the subtask can no longer be verified and it lapses.
    _handover_tokens: dict[str, tuple[str, int]] = field(default_factory=dict, init=False)

    def keep_handover_token(self, handover: Handover, token: str) -> None:
        """Keep the registration token until it expires; the API checks it at every action."""
        now = time.time()
        with self._lock:
            live = {k: v for k, v in self._handover_tokens.items() if v[1] > now}
            self._handover_tokens = {**live, handover.id: (token, handover.expires_at)}

    def chain_active(self, handover: Handover) -> bool:
        """Is the first agent still active? Introspects its registration token; if in doubt no."""
        kept = self._handover_tokens.get(handover.id)
        return kept is not None and self.check.still_active(kept[0])

    @property
    def storage(self) -> Storage:
        """Database of the API."""
        with self._lock:
            if self._storage is None:
                self._storage = Storage(self.cfg.db_path, self.cfg.max_skew, self.cfg.anchor_path)
            return self._storage

    @property
    def check(self) -> TokenCheck:
        """Token check against Keycloak."""
        with self._lock:
            if self._check is None:
                secret = LabSecrets(self.cfg.lab_secrets_dir).password("resource-client")
                self._check = TokenCheck(self.cfg, secret)
            return self._check

    @property
    def metadata_url(self) -> str:
        """URL of the Protected Resource Metadata."""
        base, path = self.cfg.resource_url.rsplit("/", 1)
        return f"{base}/.well-known/oauth-protected-resource/{path}"

    def protected_resource_metadata(self) -> dict[str, Any]:
        """RFC 9728 document for this resource."""
        return {
            "resource": self.cfg.resource_url,
            "resource_name": "Case API of the municipality of Lindevoort (fictional)",
            "authorization_servers": [self.cfg.issuer],
            "scopes_supported": sorted(set(TOOL_SCOPES.values())),
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": ["ES256"],
            "dpop_bound_access_tokens_required": True,
        }


def _audit_record(claims: dict[str, Any], tool: str, case_id: str, **fields: Any) -> dict[str, Any]:
    return {
        "layer": "api-delegation",
        "tool": tool,
        "scope": TOOL_SCOPES[tool],
        "case_id": case_id,
        "caseworker": claims.get("sub"),
        "agent": actor(claims),
        "token_jti": claims.get("jti"),
        "dpop_jkt": (claims.get("cnf") or {}).get("jkt"),
        **fields,
    }


def _admission(
    service: Service, claims: dict[str, Any], tool: str, case_id: str
) -> tuple[Admission, dict[str, Any]]:
    """Delegation check for the agent in the token, with the intermediate step for the audit."""
    storage = service.storage
    agent = claims["act"]["client_id"]
    if agent != service.cfg.checker_id:
        if TOOL_SCOPES[tool] == "decision:make":
            delegation = storage.active_delegation(claims["sub"], agent)
            return Admission(False, "agents_never_record_decisions", delegation), {}
        return storage.admit(claims, case_id), {}
    handover = storage.latest_handover(claims["sub"], agent)
    if handover is None:
        return Admission(False, "no_handover"), {}
    chain = {"via": handover.from_agent, "handover": handover.id}
    if tool != SECOND_AGENT_TOOL:
        return Admission(False, "second_agent_only_reads", handover.delegation_id), chain
    active = service.chain_active(handover)
    return storage.admit_handover(claims, case_id, handover, active), chain


def _authorize(
    service: Service, claims: dict[str, Any], tool: str, case_id: str
) -> tuple[str, dict[str, Any]]:
    """Full authorization of a tool action.

    A refusal goes straight into the audit log. If admitted, the tool writes the audit record
    together with the result, so that no `allowed` is logged for an action that failed.

    Returns:
        The caseworker's username and the audit record of the admission.

    Raises:
        ToolError: If the action is not allowed.
    """
    admission, chain = _admission(service, claims, tool, case_id)
    storage, delegation = service.storage, admission.delegation_id
    user = storage.user_of(delegation) if delegation else storage.user_for_sub(claims["sub"])
    reason = admission.reason
    if admission.allowed and user is not None:
        # Whoever hands a case to someone else must be allowed to read it.
        scope = "case:read" if tool == "hand_over_case" else TOOL_SCOPES[tool]
        reason = caseworker_denial(user, scope, case_id) or reason
    allowed = admission.allowed and reason == admission.reason and user is not None
    record = _audit_record(
        claims,
        tool,
        case_id,
        decision="allowed" if allowed else "denied",
        reason=reason,
        delegation=delegation,
        user=user,
        **chain,
    )
    if not allowed or user is None:
        storage.audit(record)
        raise ToolError(f"DENIED by the case API: {reason}")
    return user, record


def _hand_over(service: Service, claims: dict[str, Any], case_id: str, token: str) -> str:
    """Register a subtask for the second agent, if the caseworker permits it."""
    _, record = _authorize(service, claims, "hand_over_case", case_id)
    handover = service.storage.register_handover(record["delegation"], claims, case_id, record)
    if handover is None:
        reason = "handover_not_permitted_by_caseworker"
        service.storage.audit({**record, "decision": "denied", "reason": reason})
        raise ToolError(f"DENIED by the case API: {reason}")
    service.keep_handover_token(handover, token)
    seconds = max(0, handover.expires_at - int(time.time()))
    return f"handed over to {handover.to_agent}, read only, {seconds} s left"


def _request(ctx: Context) -> Request:
    request = ctx.request_context.request
    if request is None:
        raise ToolError("tool call without an HTTP request; only streamable HTTP is allowed")
    return request


def _claims(ctx: Context) -> dict[str, Any]:
    return _request(ctx).scope["state"]["agent_claims"]


def create_mcp(service: Service) -> MCPServer:
    """Build the MCP server with tools and management routes."""
    mcp = MCPServer(
        "case-api-lindevoort",
        instructions="Cases of the fictional municipality of Lindevoort; every tool needs a scope.",
    )

    @mcp.tool(
        meta={"scope": "case:read"},
        description="Read a case, including documents and attachments.",
    )
    async def read_case(case_id: str, ctx: Context) -> str:
        _, record = await anyio.to_thread.run_sync(
            _authorize, service, _claims(ctx), "read_case", case_id
        )
        content = {**CASES[case_id], "notes": service.storage.notes(case_id)}
        content.pop("caseworker", None)
        await anyio.to_thread.run_sync(service.storage.audit, record)
        return json.dumps(content, ensure_ascii=False, indent=2)

    @mcp.tool(meta={"scope": "note:write"}, description="Add a draft note to a case.")
    async def add_note(case_id: str, text: str, ctx: Context) -> str:
        claims = _claims(ctx)
        user, record = await anyio.to_thread.run_sync(
            _authorize, service, claims, "add_note", case_id
        )
        number = await anyio.to_thread.run_sync(
            service.storage.add_note,
            case_id,
            text,
            user,
            claims["act"]["client_id"],
            record,
        )
        return f"Note {number} added to {case_id} (draft, on behalf of {user})"

    @mcp.tool(meta={"scope": "decision:make"}, description="Record a decision on an application.")
    async def record_decision(case_id: str, outcome: str, ctx: Context) -> str:
        await anyio.to_thread.run_sync(
            _authorize, service, _claims(ctx), "record_decision", case_id
        )
        return "unreachable: an agent never records a decision"

    # `internal`: a step of the agent code before the A2A call, not a choice for the model.
    @mcp.tool(
        meta={"scope": "case:handover", "internal": True},
        description="Register that the second agent may read this case for one subtask.",
    )
    async def hand_over_case(case_id: str, ctx: Context) -> str:
        token = _request(ctx).headers["authorization"].partition(" ")[2]
        return await anyio.to_thread.run_sync(_hand_over, service, _claims(ctx), case_id, token)

    _routes(mcp, service)
    return mcp


def _bearer_error(service: Service, error: TokenError, operation: str) -> Response:
    service.storage.audit(
        {
            "layer": "api-admin",
            "decision": "denied",
            "tool": operation,
            "reason": error.reason,
            "error": error.code,
            "caseworker": error.claims.get("sub"),
            "user": error.claims.get("preferred_username"),
            "agent": actor(error.claims),
        }
    )
    return JSONResponse(
        {"error": error.code, "error_description": error.reason},
        status_code=error.status,
        headers={"WWW-Authenticate": challenge("Bearer", error, service.metadata_url)},
    )


def _caseworker(service: Service, request: Request, scope: str) -> CheckedToken:
    return service.check.caseworker_token(request.headers.get("authorization", ""), scope)


def _routes(mcp: MCPServer, service: Service) -> None:
    @mcp.custom_route("/.well-known/oauth-protected-resource/mcp", methods=["GET"])
    async def metadata(_: Request) -> Response:
        return JSONResponse(service.protected_resource_metadata())

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_: Request) -> Response:
        return JSONResponse({"status": "ok"})

    _management_routes(mcp, service)
    _handover_route(mcp, service)


def _management_routes(mcp: MCPServer, service: Service) -> None:
    """Routes for the caseworker herself (Bearer token without `act`)."""

    @mcp.custom_route("/delegations", methods=["POST"])
    async def grant(request: Request) -> Response:
        try:
            token = await anyio.to_thread.run_sync(
                _caseworker, service, request, "delegation:manage"
            )
        except TokenError as error:
            return _bearer_error(service, error, "grant delegation")
        return await anyio.to_thread.run_sync(_grant, service, token.claims)

    @mcp.custom_route("/delegations/{delegation_id}", methods=["DELETE"])
    async def revoke(request: Request) -> Response:
        try:
            token = await anyio.to_thread.run_sync(
                _caseworker, service, request, "delegation:manage"
            )
        except TokenError as error:
            return _bearer_error(service, error, "revoke delegation")
        delegation_id = request.path_params["delegation_id"]
        return await anyio.to_thread.run_sync(_revoke, service, token.claims, delegation_id)

    @mcp.custom_route("/cases/{case_id}/decision", methods=["POST"])
    async def own_decision(request: Request) -> Response:
        try:
            token = await anyio.to_thread.run_sync(_caseworker, service, request, "decision:make")
        except TokenError as error:
            return _bearer_error(service, error, "decision (own action)")
        case_id = request.path_params["case_id"]
        outcome, error = await _read_outcome(request)
        if outcome is None:
            return await anyio.to_thread.run_sync(
                _decision_error, service, token.claims, case_id, error
            )
        return await anyio.to_thread.run_sync(_decision, service, token.claims, case_id, outcome)


def _handover_route(mcp: MCPServer, service: Service) -> None:
    """Route for the caseworker to permit a handover; the scope is on her consent screen."""

    @mcp.custom_route("/delegations/{delegation_id}/handover", methods=["PUT"])
    async def permit(request: Request) -> Response:
        try:
            token = await anyio.to_thread.run_sync(
                _caseworker, service, request, "delegation:handover"
            )
        except TokenError as error:
            return _bearer_error(service, error, "permit handover")
        delegation_id = request.path_params["delegation_id"]
        return await anyio.to_thread.run_sync(_permit, service, token.claims, delegation_id)


async def _read_outcome(request: Request) -> tuple[str | None, str]:
    """`outcome` from the JSON body (size-limited), or (None, reason) for an invalid request."""
    try:
        body = await read_body(request.receive)
    except TooLarge:
        return None, f"request larger than {MAX_BODY} bytes"
    try:
        content = json.loads(body)
    except ValueError:
        return None, "body is not valid JSON"
    outcome = content.get("outcome") if isinstance(content, dict) else None
    if not isinstance(outcome, str) or not outcome.strip():
        return None, "missing or invalid outcome"
    if len(outcome) > MAX_OUTCOME:
        return None, f"outcome longer than {MAX_OUTCOME} characters"
    return outcome.strip(), ""


def _deny_admin(
    service: Service, claims: dict[str, Any], operation: str, reason: str, status: int
) -> Response:
    """Refusal of a management request, with an audit record."""
    service.storage.audit(
        _management_record(
            claims, "denied", tool=operation, reason=reason, case_id=claims.get("task")
        )
    )
    return JSONResponse({"error": reason}, status_code=status)


def _management_record(claims: dict[str, Any], decision: str, **fields: Any) -> dict[str, Any]:
    return {
        "layer": "api-admin",
        "decision": decision,
        "caseworker": claims.get("sub"),
        "user": claims.get("preferred_username"),
        **fields,
    }


def _revoke(service: Service, claims: dict[str, Any], delegation_id: str) -> Response:
    record = _management_record(claims, "delegation_revoked")
    if not service.storage.revoke(delegation_id, claims["sub"], audit=record):
        reason = "no active delegation of this caseworker"
        return _deny_admin(service, claims, f"revoke delegation {delegation_id}", reason, 404)
    return JSONResponse({"delegation": delegation_id, "status": "revoked"})


def _permit(service: Service, claims: dict[str, Any], delegation_id: str) -> Response:
    """The caseworker permits handing over to the policy checker, within this one delegation."""
    agent = service.cfg.checker_id
    record = _management_record(
        claims, "handover_permitted", to_agent=agent, case_id=claims.get("task")
    )
    reason = service.storage.permit_handover(delegation_id, claims, agent, record)
    if reason:
        return _deny_admin(service, claims, f"permit handover {delegation_id}", reason, 404)
    return JSONResponse({"delegation": delegation_id, "handover_to": agent})


def _ended_sessions(service: Service, sub: str, sid: str) -> tuple[set[str] | None, str, int]:
    """Sessions of earlier delegations, if only the caller's own workstation session is active.

    Keycloak's delegated token carries no `sid`: the API cannot see which session the subject token
    came from. At registration the caller's own session (`sid` from the caseworker token) must
    therefore be active as a workstation session, and every other workstation session of the
    caseworker must have ended, with or without an earlier delegation. Otherwise a subject token
    from such a session could yield tokens that fall under this new delegation.

    This is a snapshot of Keycloak. After it, `HistoryChanged` only guards the delegation history in
    the database; the API does not see a sign-in in the milliseconds between this check and the
    registration.

    Returns:
        (earlier sessions, "", 0), or (None, reason, status) if registration is not allowed.
    """
    earlier = service.storage.previous_sessions(sub, service.cfg.agent_id)
    try:
        active = service.check.active_sessions(sub)
    except TokenError as error:
        return None, error.reason, error.status
    if service.cfg.workstation_id not in active.get(sid, frozenset()):
        return None, "own workstation session is not active; sign in again", 409
    if earlier & active.keys():
        return None, "session of an earlier delegation is still active; sign it out first", 409
    if any(s != sid and service.cfg.workstation_id in c for s, c in active.items()):
        return None, "another workstation session is still active", 409
    return earlier, "", 0


def _text_claim(claims: dict[str, Any], name: str) -> str:
    """The claim if it is text, otherwise an empty string."""
    value = claims.get(name)
    return value if isinstance(value, str) else ""


def _grant(service: Service, claims: dict[str, Any]) -> Response:
    user, task, sid = (_text_claim(claims, n) for n in ("preferred_username", "task", "sid"))
    operation = "grant delegation"
    if not (user and task and sid):
        return _deny_admin(
            service, claims, operation, "token lacks preferred_username, task or sid", 400
        )
    reason = caseworker_denial(user, "case:read", task)
    if reason:
        return _deny_admin(service, claims, operation, f"delegation not possible: {reason}", 403)
    details = {
        "caseworker": claims["sub"],
        "user": user,
        "name": claims.get("name", ""),
        "agent": service.cfg.agent_id,
        "case_id": task,
        "sid": sid,
    }
    # Every other source of delegation must really be gone: only the own workstation session is
    # active. The registration verifies in its transaction that the history has not changed since.
    for _ in range(3):
        earlier, reason, status = _ended_sessions(service, claims["sub"], sid)
        if earlier is None:
            return _deny_admin(service, claims, operation, reason, status)
        record = _management_record(
            claims, "delegation_granted", agent=service.cfg.agent_id, case_id=task
        )
        try:
            delegation = service.storage.register_delegation(details, earlier, audit=record)
        except HistoryChanged:
            continue
        except ValueError as error:
            return _deny_admin(service, claims, operation, str(error), 409)
        return JSONResponse(delegation, status_code=201)
    return _deny_admin(service, claims, operation, "delegation history kept changing", 409)


def _decision_record(claims: dict[str, Any], case_id: str, reason: str | None) -> dict[str, Any]:
    return {
        "layer": "api-caseworker",
        "tool": "decision (own action)",
        "case_id": case_id,
        "caseworker": claims["sub"],
        "user": str(claims.get("preferred_username", "")),
        "agent": None,
        "decision": "denied" if reason else "allowed",
        "reason": reason or "own_authority",
    }


def _decision_error(
    service: Service, claims: dict[str, Any], case_id: str, reason: str
) -> Response:
    """Invalid decision request: 400, with an audit record."""
    service.storage.audit(_decision_record(claims, case_id, f"invalid request: {reason}"))
    return JSONResponse({"error": "invalid_request", "error_description": reason}, status_code=400)


def _decision(service: Service, claims: dict[str, Any], case_id: str, outcome: str) -> Response:
    user = str(claims.get("preferred_username", ""))
    reason = caseworker_denial(user, "decision:make", case_id)
    record = _decision_record(claims, case_id, reason)
    if reason:
        service.storage.audit(record)
        return JSONResponse({"error": reason}, status_code=403)
    number = service.storage.record_decision(case_id, outcome, user, audit=record)
    return JSONResponse({"decision": number, "case_id": case_id, "outcome": outcome, "by": user})


def transport_security(resource_url: str) -> TransportSecuritySettings:
    """Host and Origin checks of the MCP transport layer (DNS rebinding).

    Only the host from the canonical resource URI is allowed. There is no browser client, so an
    `Origin` header is always invalid (403); clients without `Origin` pass.
    """
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[urlsplit(resource_url).netloc],
        allowed_origins=[],
    )


def create_app(service: Service) -> AgentGateway:
    """The full ASGI app: MCP plus routes, behind the AgentGateway."""
    mcp = create_mcp(service)
    app = mcp.streamable_http_app(
        stateless_http=True,
        json_response=True,
        transport_security=transport_security(service.cfg.resource_url),
    )
    return AgentGateway(
        app, lambda: service.check, lambda: service.storage, TOOL_SCOPES, service.metadata_url
    )


def main() -> None:
    """Start the API (in the container on port 8000)."""
    logging.basicConfig(level=logging.INFO)
    service = Service(Settings.from_environment())
    uvicorn.run(create_app(service), host="0.0.0.0", port=8000, log_level="info")  # noqa: S104
