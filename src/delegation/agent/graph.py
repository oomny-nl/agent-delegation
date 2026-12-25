"""De dossierassistent als LangGraph-graaf: planner en toolknoop in een lus.

De toolknoop haalt voor elke toolactie eerst een eigen gedelegeerd token op met precies de scope
van die tool (de scope staat in de toolmetadata van de MCP-server). Weigert Keycloak het token,
dan bereikt de aanroep de API niet eens. Weigert de API, dan komt de reden terug als toolfout.
Een andere fout (netwerk, protocol, onverwachte serverfout) heet geen weigering maar een fout.
Lokale tools, zoals de vraag aan de medewerker, gaan niet naar de API en krijgen geen token.
Een tweede agent is een aparte tool: de code erachter meldt de deeltaak bij de API aan en haalt een
token voor die ene ontvanger. Het model kiest alleen dát het de andere agent inschakelt.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Annotated, Any

from langchain_core.messages import AnyMessage, HumanMessage, ToolMessage
from langgraph.graph import END, START, StateGraph
from langgraph.graph.message import add_messages
from mcp.client.client import Client
from mcp.shared.exceptions import MCPError
from pydantic import BaseModel, Field

from delegation.agent.broker import Broker, DelegatedToken, DelegationDenied
from delegation.agent.connection import AgentAuth
from delegation.agent.planner import Planner

Observer = Callable[[dict[str, Any]], None]
LocalTool = Callable[[dict[str, Any]], str]
AgentTool = Callable[["ToolClient", dict[str, Any]], Awaitable[tuple[bool, str]]]


class State(BaseModel):
    """Toestand van de graaf: alleen de berichten."""

    messages: Annotated[list[AnyMessage], add_messages] = Field(default_factory=list)


@dataclass
class ToolClient:
    """Wat de toolknoop nodig heeft.

    Attributes:
        client: Open MCP-sessie.
        auth: Authenticatie van die sessie (krijgt per actie het token).
        makelaar: Tokenmakelaar.
        subject_token: Subject token van de medewerker.
        toolscopes: Toolnaam naar vereiste scope (uit de MCP-toolmetadata).
        waarnemer: Ontvangt gebeurtenissen voor de vertelling in de demo.
        lokaal: Lokale tools (toolnaam naar functie), buiten de dossier-API om.
        agents: Tools waarachter een andere agent zit; geven (gelukt, tekst) terug.
    """

    client: Client
    auth: AgentAuth
    broker: Broker
    subject_token: str
    tool_scopes: dict[str, str]
    observer: Observer
    local: dict[str, LocalTool] = field(default_factory=dict)
    agents: dict[str, AgentTool] = field(default_factory=dict)

    def token_before(self, name: str) -> DelegatedToken:
        """Haal een gedelegeerd token op voor één aanroep van deze tool."""
        return self.broker.delegated(self.subject_token, self.tool_scopes.get(name, ""))

    async def execute(
        self,
        name: str,
        arguments: dict[str, Any],
        invocation_id: str = "manual",
        token: DelegatedToken | None = None,
    ) -> ToolMessage:
        """Voer één toolaanroep uit met een eigen token (of een vooraf opgehaald token)."""
        if name in self.local or name in self.agents:
            return await self._outside_api(name, arguments, invocation_id)
        case_id = str(arguments.get("case_id", ""))
        extra = {"case_id": case_id}
        scope = self.tool_scopes.get(name, "")
        self.observer({"kind": "call", "tool": name, "scope": scope, "arguments": arguments})
        if token is not None:
            self.observer({"kind": "before", "tool": name, "jti": token.jti})
        try:
            fresh = token is None
            token = token or self.token_before(name)
        except DelegationDenied as error:
            self.observer(
                {"kind": "keycloak_denies", "tool": name, "scope": scope, "error": str(error)}
            )
            return ToolMessage(
                f"DENIED door Keycloak: {error}",
                tool_call_id=invocation_id,
                name=name,
                status="error",
                additional_kwargs=extra,
            )
        if fresh:
            self.observer({"kind": "token", "tool": name, "scope": token.scope, "jti": token.jti})
        self.auth.next = token
        try:
            result = await self.client.call_tool(name, arguments)
        except MCPError as error:
            denial = self.auth.last_denial
            if denial is not None:
                # De poort van de API weigerde het verzoek op HTTP-niveau (401 of 403).
                text = f"DENIED door de dossier-API: {_reason(denial)}"
            else:
                text = f"ERROR bij de dossier-API (geen weigering): {error}"
            error_ = True
        else:
            text = "\n".join(getattr(d, "text", "") for d in result.content)
            error_ = bool(result.is_error)
        self.observer({"kind": _kind(error_, text), "tool": name, "text": text})
        return ToolMessage(
            text,
            tool_call_id=invocation_id,
            name=name,
            status="error" if error_ else "success",
            additional_kwargs=extra,
        )

    async def _outside_api(
        self, name: str, arguments: dict[str, Any], invocation_id: str
    ) -> ToolMessage:
        """Een tool die niet van de dossier-API is: de medewerker of een andere agent."""
        if name in self.agents:
            return await self._agent(name, arguments, invocation_id)
        return self._local(name, arguments, invocation_id)

    def _local(self, name: str, arguments: dict[str, Any], invocation_id: str) -> ToolMessage:
        """Een lokale tool: een vraag aan de medewerker, zonder token en zonder API."""
        self.observer({"kind": "question", "tool": name, "arguments": arguments})
        reply = self.local[name](arguments)
        self.observer({"kind": "reply", "tool": name, "text": reply})
        return ToolMessage(
            reply, tool_call_id=invocation_id, name=name, additional_kwargs={"case_id": ""}
        )

    async def _agent(self, name: str, arguments: dict[str, Any], invocation_id: str) -> ToolMessage:
        """Schakel een andere agent in; wat hij teruggeeft is invoer, geen opdracht."""
        self.observer({"kind": "agent_call", "tool": name, "arguments": arguments})
        succeeded, text = await self.agents[name](self, arguments)
        self.observer(
            {"kind": "agent_reply" if succeeded else "agent_error", "tool": name, "text": text}
        )
        return ToolMessage(
            text,
            tool_call_id=invocation_id,
            name=name,
            status="success" if succeeded else "error",
            additional_kwargs={"case_id": str(arguments.get("case_id", ""))},
        )


# De MCP SDK zet dit voor de tekst van elke toolfout, ook voor een weigering van de tool zelf.
SDK_TOOL_ERROR = re.compile(r"Error executing tool \S+: ")


def _kind(error: bool, text: str) -> str:
    """Soort gebeurtenis: resultaat, weigering door de API of een andere fout."""
    if not error:
        return "result"
    core = text[m.end() :] if (m := SDK_TOOL_ERROR.match(text)) else text
    return "api_denies" if core.startswith("DENIED door ") else "api_error"


def _reason(challenge: str | None) -> str:
    """Haal error_description uit een WWW-Authenticate-waarde."""
    found = re.search(r'error_description="([^"]*)"', challenge or "")
    return found.group(1) if found else "HTTP-weigering zonder toelichting"


def build_graph(planner: Planner, tool_client: ToolClient) -> Any:
    """Bouw en compileer de graaf.

    Args:
        planner: Deterministische of LLM-planner.
        gereedschap: Toolknoop-afhankelijkheden.

    Returns:
        De gecompileerde LangGraph-graaf.
    """

    def plan(state: State) -> dict[str, Any]:
        return {"messages": [planner(state.messages)]}

    async def tool_node(state: State) -> dict[str, Any]:
        last = state.messages[-1]
        replies = [
            await tool_client.execute(o["name"], o["args"], str(o["id"]))
            for o in getattr(last, "tool_calls", [])
        ]
        return {"messages": replies}

    def further(state: State) -> str:
        return "tools" if getattr(state.messages[-1], "tool_calls", None) else END

    graph = StateGraph(State)
    graph.add_node("planner", plan)
    graph.add_node("tools", tool_node)
    graph.add_edge(START, "planner")
    graph.add_conditional_edges("planner", further, {"tools": "tools", END: END})
    graph.add_edge("tools", "planner")
    return graph.compile()


async def tool_scopes(client: Client) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Lees tools en hun scopes uit de MCP-server; geeft ook het OpenAI-functieformaat.

    Tools met `internal` in de metadata zijn stappen van de agentcode en gaan niet naar het model.
    """
    entries = await client.list_tools()
    scopes = {t.name: str((t.meta or {}).get("scope", "")) for t in entries.tools}
    functions = [
        {
            "type": "function",
            "function": {
                "name": t.name,
                "description": t.description or "",
                "parameters": t.input_schema,
            },
        }
        for t in entries.tools
        if not (t.meta or {}).get("internal")
    ]
    return scopes, functions


async def execute_task_out(graph: Any, task: str) -> list[AnyMessage]:
    """Laat de agent een opdracht uitvoeren en geef de berichten terug."""
    outcome = await graph.ainvoke({"messages": [HumanMessage(task)]}, {"recursion_limit": 20})
    return list(outcome["messages"])
