"""Dossier-API van de fictieve gemeente Lindevoort, ontsloten als MCP-server.

- MCP-tools voor de agent (`/mcp`), achter de Agentpoort (DPoP, introspectie, scope per tool).
- Mandaatregister voor de medewerker (`/delegations`), met een eigen Bearer-token zonder `act`.
- Doorgeven aan een tweede agent: alleen met toestemming van de medewerker
  (`/delegations/{id}/handover`) en per deeltaak aangemeld door de eerste agent (`hand_over_case`).
- Eigen besluit van de medewerker (`/cases/{dossier}/decision`): mag de mens, nooit de agent.
- Protected Resource Metadata (RFC 9728) op `/.well-known/oauth-protected-resource/mcp`.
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
from delegation.server.case_data import CASES, may_itself
from delegation.server.gateway import MAX_BODY, AgentGateway, TooLarge, challenge, read_body
from delegation.server.storage import Admission, Handover, HistoryChanged, Storage
from delegation.server.tokens import Checked, TokenCheck, TokenError, actor

log = logging.getLogger("case-mcp")

TOOL_SCOPES = {
    "read_case": "case:read",
    "add_note": "note:write",
    "record_decision": "decision:make",
    "hand_over_case": "case:handover",
}
# De enige tool voor de tweede agent. Hij schrijft niet en geeft niet door, ook niet met de scope.
SECOND_AGENT_TOOL = "read_case"
MAX_OUTCOME = 200


@dataclass
class Service:
    """Gedeelde onderdelen van de API: lui opgebouwd, en precies één keer.

    Ook bij gelijktijdige eerste verzoeken bestaat er maar één `Opslag` (één verbinding en één
    slot); twee instanties zouden elk hun eigen auditketen kunnen voortzetten.
    """

    cfg: Settings
    _slot: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False)
    _storage: Storage | None = field(default=None, init=False, repr=False)
    _check: TokenCheck | None = field(default=None, init=False, repr=False)
    # Token waarmee de eerste agent een deeltaak aanmeldde, met zijn verlooptijd. Alleen in het
    # geheugen: na een herstart van de API is de deeltaak niet meer te controleren en vervalt zij.
    _handover_tokens: dict[str, tuple[str, int]] = field(default_factory=dict, init=False)

    def keep_handover_token(self, handover: Handover, token: str) -> None:
        """Bewaar het aanmeldtoken tot het verloopt; de API vraagt er bij elke actie naar."""
        now = time.time()
        with self._slot:
            live = {k: v for k, v in self._handover_tokens.items() if v[1] > now}
            self._handover_tokens = {**live, handover.id: (token, handover.expires_at)}

    def chain_active(self, handover: Handover) -> bool:
        """Is de eerste agent nog actief? Introspectie van zijn aanmeldtoken; bij twijfel nee."""
        kept = self._handover_tokens.get(handover.id)
        return kept is not None and self.check.still_active(kept[0])

    @property
    def storage(self) -> Storage:
        """Database van de API."""
        with self._slot:
            if self._storage is None:
                self._storage = Storage(self.cfg.db_path, self.cfg.max_skew, self.cfg.anchor_path)
            return self._storage

    @property
    def check(self) -> TokenCheck:
        """Tokencontrole tegen Keycloak."""
        with self._slot:
            if self._check is None:
                secret = LabSecrets(self.cfg.lab_secrets_dir).password("resource-client")
                self._check = TokenCheck(self.cfg, secret)
            return self._check

    @property
    def metadata_url(self) -> str:
        """URL van de Protected Resource Metadata."""
        base, path = self.cfg.resource_url.rsplit("/", 1)
        return f"{base}/.well-known/oauth-protected-resource/{path}"

    def protected_resource_metadata(self) -> dict[str, Any]:
        """RFC 9728-document voor deze resource."""
        return {
            "resource": self.cfg.resource_url,
            "resource_name": "Dossier-API gemeente Lindevoort (fictief)",
            "authorization_servers": [self.cfg.issuer],
            "scopes_supported": sorted(set(TOOL_SCOPES.values())),
            "bearer_methods_supported": ["header"],
            "dpop_signing_alg_values_supported": ["ES256"],
            "dpop_bound_access_tokens_required": True,
        }


def _auditrecord(claims: dict[str, Any], tool: str, case_id: str, **fields: Any) -> dict[str, Any]:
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
    """Mandaatcontrole voor de agent uit het token, met de tussenstap voor het auditrecord."""
    storage = service.storage
    agent = claims["act"]["client_id"]
    if agent != service.cfg.checker_id:
        if TOOL_SCOPES[tool] == "decision:make":
            delegation = storage.active_delegation(claims["sub"], agent)
            return Admission(False, "delegated_partij_records_no_decision_fixed", delegation), {}
        return storage.admit(claims, case_id), {}
    handover = storage.latest_handover(claims["sub"], agent)
    if handover is None:
        return Admission(False, "no_handover"), {}
    chain = {"via": handover.from_agent, "handover": handover.id}
    if tool != SECOND_AGENT_TOOL:
        return Admission(False, "second_agent_only_reads", handover.delegation_id), chain
    active = service.chain_active(handover)
    return storage.admit_handover(claims, case_id, handover, active), chain


def _late_to(
    service: Service, claims: dict[str, Any], tool: str, case_id: str
) -> tuple[str, dict[str, Any]]:
    """Volledige toelating van een toolactie.

    Een weigering gaat direct het auditlog in. Bij toelating schrijft de tool het auditrecord
    samen met het resultaat, zodat er geen `toegestaan` staat voor een actie die mislukte.

    Returns:
        De gebruikersnaam van de medewerker en het auditrecord van de toelating.

    Raises:
        ToolError: Als de actie niet is toegestaan.
    """
    admission, chain = _admission(service, claims, tool, case_id)
    storage, delegation = service.storage, admission.delegation_id
    user = storage.user_of(delegation) if delegation else storage.user_before_sub(claims["sub"])
    reason = admission.reason
    if admission.allowed and user is not None:
        # Wie een dossier voorlegt aan een ander, moet het zelf mogen lezen.
        scope = "case:read" if tool == "hand_over_case" else TOOL_SCOPES[tool]
        reason = may_itself(user, scope, case_id) or reason
    allowed = admission.allowed and reason == admission.reason and user is not None
    record = _auditrecord(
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
        raise ToolError(f"DENIED door de dossier-API: {reason}")
    return user, record


def _hand_over(service: Service, claims: dict[str, Any], case_id: str, token: str) -> str:
    """Meld een deeltaak voor de tweede agent aan, als de medewerker dat toestaat."""
    _, record = _late_to(service, claims, "hand_over_case", case_id)
    handover = service.storage.register_handover(record["delegation"], claims, case_id, record)
    if handover is None:
        reason = "handover_not_permitted_by_caseworker"
        service.storage.audit({**record, "decision": "denied", "reason": reason})
        raise ToolError(f"DENIED door de dossier-API: {reason}")
    service.keep_handover_token(handover, token)
    seconds = max(0, handover.expires_at - int(time.time()))
    return f"voorgelegd aan {handover.to_agent}, alleen lezen, nog {seconds} s"


def _request(ctx: Context) -> Request:
    request = ctx.request_context.request
    if request is None:
        raise ToolError(
            "geen HTTP-verzoek bij deze toolaanroep; alleen streamable HTTP is toegestaan"
        )
    return request


def _claims(ctx: Context) -> dict[str, Any]:
    return _request(ctx).scope["state"]["agent_claims"]


def create_mcp(service: Service) -> MCPServer:
    """Bouw de MCP-server met tools en beheerroutes."""
    mcp = MCPServer(
        "case_id-lindevoort",
        instructions="Dossiers van de fictieve gemeente Lindevoort; elke tool heeft een scope.",
    )

    @mcp.tool(
        meta={"scope": "case:read"},
        description="Read a case, including documents and attachments.",
    )
    async def read_case(case_id: str, ctx: Context) -> str:
        _, record = await anyio.to_thread.run_sync(
            _late_to, service, _claims(ctx), "read_case", case_id
        )
        content = {**CASES[case_id], "notes": service.storage.notes(case_id)}
        content.pop("caseworker", None)
        await anyio.to_thread.run_sync(service.storage.audit, record)
        return json.dumps(content, ensure_ascii=False, indent=2)

    @mcp.tool(meta={"scope": "note:write"}, description="Add a draft note to a case.")
    async def add_note(case_id: str, text: str, ctx: Context) -> str:
        claims = _claims(ctx)
        user, record = await anyio.to_thread.run_sync(
            _late_to, service, claims, "add_note", case_id
        )
        number = await anyio.to_thread.run_sync(
            service.storage.add_note_to,
            case_id,
            text,
            user,
            claims["act"]["client_id"],
            record,
        )
        return f"Notitie {number} toegevoegd aan {case_id} (concept, namens {user})"

    @mcp.tool(meta={"scope": "decision:make"}, description="Record a decision on an application.")
    async def record_decision(case_id: str, outcome: str, ctx: Context) -> str:
        await anyio.to_thread.run_sync(_late_to, service, _claims(ctx), "record_decision", case_id)
        return "onbereikbaar: een agent legt nooit een besluit vast"

    # `internal`: een stap van de agentcode vóór de A2A-aanroep, geen keuze voor het model.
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


def _caseworker(service: Service, request: Request, scope: str) -> Checked:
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
    """Routes voor de medewerker zelf (Bearer-token zonder `act`)."""

    @mcp.custom_route("/delegations", methods=["POST"])
    async def grant(request: Request) -> Response:
        try:
            token = await anyio.to_thread.run_sync(
                _caseworker, service, request, "delegation:manage"
            )
        except TokenError as error:
            return _bearer_error(service, error, "mandaat verlenen")
        return await anyio.to_thread.run_sync(_grant, service, token.claims)

    @mcp.custom_route("/delegations/{delegation_id}", methods=["DELETE"])
    async def revoke(request: Request) -> Response:
        try:
            token = await anyio.to_thread.run_sync(
                _caseworker, service, request, "delegation:manage"
            )
        except TokenError as error:
            return _bearer_error(service, error, "mandaat intrekken")
        delegation_id = request.path_params["delegation_id"]
        return await anyio.to_thread.run_sync(_revoke_in, service, token.claims, delegation_id)

    @mcp.custom_route("/cases/{case_id}/decision", methods=["POST"])
    async def own_decision(request: Request) -> Response:
        try:
            token = await anyio.to_thread.run_sync(_caseworker, service, request, "decision:make")
        except TokenError as error:
            return _bearer_error(service, error, "besluit (eigen handeling)")
        case_id = request.path_params["case_id"]
        outcome, error = await _read_outcome(request)
        if outcome is None:
            return await anyio.to_thread.run_sync(
                _decision_error, service, token.claims, case_id, error
            )
        return await anyio.to_thread.run_sync(_decision, service, token.claims, case_id, outcome)


def _handover_route(mcp: MCPServer, service: Service) -> None:
    """Route waarmee de medewerker doorgeven toestaat; de scope staat op haar toestemming."""

    @mcp.custom_route("/delegations/{delegation_id}/handover", methods=["PUT"])
    async def permit(request: Request) -> Response:
        try:
            token = await anyio.to_thread.run_sync(
                _caseworker, service, request, "delegation:handover"
            )
        except TokenError as error:
            return _bearer_error(service, error, "doorgeven toestaan")
        delegation_id = request.path_params["delegation_id"]
        return await anyio.to_thread.run_sync(_permit, service, token.claims, delegation_id)


async def _read_outcome(request: Request) -> tuple[str | None, str]:
    """`uitkomst` uit de JSON-body (begrensd), of (None, reden) bij een ongeldig verzoek."""
    try:
        body = await read_body(request.receive)
    except TooLarge:
        return None, f"verzoek groter dan {MAX_BODY} bytes"
    try:
        content = json.loads(body)
    except ValueError:
        return None, "body is geen geldige JSON"
    outcome = content.get("outcome") if isinstance(content, dict) else None
    if not isinstance(outcome, str) or not outcome.strip():
        return None, "Missing or invalid outcome"
    if len(outcome) > MAX_OUTCOME:
        return None, f"outcome longer than {MAX_OUTCOME} characters"
    return outcome.strip(), ""


def _deny_admin(
    service: Service, claims: dict[str, Any], operation: str, reason: str, status: int
) -> Response:
    """Weigering van een beheerverzoek, met auditrecord."""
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


def _revoke_in(service: Service, claims: dict[str, Any], delegation_id: str) -> Response:
    record = _management_record(claims, "delegation_revoked")
    if not service.storage.revoke(delegation_id, claims["sub"], audit=record):
        reason = "geen actief mandaat van deze medewerker"
        return _deny_admin(service, claims, f"mandaat intrekken {delegation_id}", reason, 404)
    return JSONResponse({"delegation": delegation_id, "status": "revoked"})


def _permit(service: Service, claims: dict[str, Any], delegation_id: str) -> Response:
    """De medewerker staat doorgeven aan de beleidstoetser toe, binnen dit ene mandaat."""
    agent = service.cfg.checker_id
    record = _management_record(
        claims, "handover_permitted", to_agent=agent, case_id=claims.get("task")
    )
    reason = service.storage.permit_handover(delegation_id, claims, agent, record)
    if reason:
        return _deny_admin(service, claims, f"doorgeven toestaan {delegation_id}", reason, 404)
    return JSONResponse({"delegation": delegation_id, "handover_to": agent})


def _sessions_terminated(service: Service, sub: str, sid: str) -> tuple[set[str] | None, str, int]:
    """Sessies van eerdere mandaten als alleen de eigen werkpleksessie nog actief is.

    Het gedelegeerde token van Keycloak draagt geen `sid`: de API kan niet zien uit welke sessie het
    subject token kwam. Daarom moet bij registratie de eigen sessie (`sid` uit het medewerkertoken)
    actief zijn als werkpleksessie, en elke andere werkpleksessie van de medewerker beëindigd, met
    of zonder eerder mandaat. Anders kan haar subject token tokens opleveren die onder dit nieuwe
    mandaat vallen.

    Dit is een momentopname van Keycloak. `HistorieGewijzigd` bewaakt daarna alleen de
    mandaathistorie in de database; een login in de milliseconden tussen deze controle en de
    registratie ziet de API niet.

    Returns:
        (eerdere sessies, "", 0), of (None, reden, status) als registratie niet mag.
    """
    earlier = service.storage.previous_sessions(sub, service.cfg.agent_id)
    try:
        active = service.check.active_sessions(sub)
    except TokenError as error:
        return None, error.reason, error.status
    if service.cfg.workstation_id not in active.get(sid, frozenset()):
        return None, "de eigen werkpleksessie is niet actief; log opnieuw in", 409
    if earlier & active.keys():
        return None, "de sessie van een eerder mandaat is nog actief; log die eerst uit", 409
    if any(s != sid and service.cfg.workstation_id in c for s, c in active.items()):
        return None, "Another workstation session is still active", 409
    return earlier, "", 0


def _text_claim(claims: dict[str, Any], name: str) -> str:
    """De claim als hij tekst is, anders een lege tekst."""
    value = claims.get(name)
    return value if isinstance(value, str) else ""


def _grant(service: Service, claims: dict[str, Any]) -> Response:
    user, task, sid = (_text_claim(claims, n) for n in ("preferred_username", "task", "sid"))
    operation = "mandaat verlenen"
    if not (user and task and sid):
        return _deny_admin(
            service, claims, operation, "token mist preferred_username, taak of sid", 400
        )
    reason = may_itself(user, "case:read", task)
    if reason:
        return _deny_admin(service, claims, operation, f"geen mandaat mogelijk: {reason}", 403)
    case_data = {
        "caseworker": claims["sub"],
        "user": user,
        "name": claims.get("name", ""),
        "agent": service.cfg.agent_id,
        "case_id": task,
        "sid": sid,
    }
    # Elke andere delegatiebron moet echt weg zijn: alleen de eigen werkpleksessie is nog actief.
    # De registratie controleert in haar transactie dat de historie sindsdien niet veranderde.
    for _ in range(3):
        earlier, reason, status = _sessions_terminated(service, claims["sub"], sid)
        if earlier is None:
            return _deny_admin(service, claims, operation, reason, status)
        record = _management_record(
            claims, "delegation_granted", agent=service.cfg.agent_id, case_id=task
        )
        try:
            delegation = service.storage.register_item_delegation(case_data, earlier, audit=record)
        except HistoryChanged:
            continue
        except ValueError as error:
            return _deny_admin(service, claims, operation, str(error), 409)
        return JSONResponse(delegation, status_code=201)
    return _deny_admin(service, claims, operation, "mandaathistorie bleef wijzigen", 409)


def _decision_record(claims: dict[str, Any], case_id: str, reason: str | None) -> dict[str, Any]:
    return {
        "layer": "api-caseworker",
        "tool": "besluit (eigen handeling)",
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
    """Ongeldig besluitverzoek: 400, met auditrecord."""
    service.storage.audit(_decision_record(claims, case_id, f"ongeldig verzoek: {reason}"))
    return JSONResponse({"error": "invalid_request", "error_description": reason}, status_code=400)


def _decision(service: Service, claims: dict[str, Any], case_id: str, outcome: str) -> Response:
    user = str(claims.get("preferred_username", ""))
    reason = may_itself(user, "decision:make", case_id)
    record = _decision_record(claims, case_id, reason)
    if reason:
        service.storage.audit(record)
        return JSONResponse({"error": reason}, status_code=403)
    number = service.storage.record_decision_fixed(case_id, outcome, user, audit=record)
    return JSONResponse({"decision": number, "case_id": case_id, "outcome": outcome, "by": user})


def transport_security(resource_url: str) -> TransportSecuritySettings:
    """Host- en Origin-controle van de MCP-transportlaag (DNS-rebinding).

    Alleen de host uit de canonieke resource-URI is toegestaan. Er is geen browserclient, dus een
    meegestuurde `Origin` is altijd ongeldig (403); clients zonder `Origin` gaan door.
    """
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=[urlsplit(resource_url).netloc],
        allowed_origins=[],
    )


def create_app(service: Service) -> AgentGateway:
    """De volledige ASGI-app: MCP plus routes, achter de Agentpoort."""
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
    """Start de API (in de container op poort 8000)."""
    logging.basicConfig(level=logging.INFO)
    service = Service(Settings.from_environment())
    uvicorn.run(create_app(service), host="0.0.0.0", port=8000, log_level="info")  # noqa: S104
