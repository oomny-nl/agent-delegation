"""The case assistant as a LangGraph graph: planner and tool node in a loop.

For every tool action the tool node first obtains a delegated token with exactly the scope of that
tool (the scope is in the tool metadata of the MCP server). If Keycloak refuses the token, the call
never reaches the API. If the API refuses, the reason comes back as a tool error. Any other error
(network, protocol, unexpected server error) is reported as an error, not as a denial. Local tools,
such as the question to the caseworker, do not go to the API and get no token. A second agent is a
separate tool: the code behind it registers the subtask with the API and obtains a token for that
one receiver. The model only chooses that it calls in the other agent.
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
    """State of the graph: the messages only."""

    messages: Annotated[list[AnyMessage], add_messages] = Field(default_factory=list)


@dataclass
class ToolClient:
    """What the tool node needs.

    Attributes:
        client: Open MCP session.
        auth: Authentication of that session (receives the token per action).
        broker: Token broker.
        subject_token: Subject token of the caseworker.
        tool_scopes: Tool name to required scope (from the MCP tool metadata).
        observer: Receives events for the narration in the demo.
        local: Local tools (tool name to function), outside the case API.
        agents: Tools with another agent behind them; they return (succeeded, text).
    """

    client: Client
    auth: AgentAuth
    broker: Broker
    subject_token: str
    tool_scopes: dict[str, str]
    observer: Observer
    local: dict[str, LocalTool] = field(default_factory=dict)
    agents: dict[str, AgentTool] = field(default_factory=dict)

    def token_for(self, name: str) -> DelegatedToken:
        """Obtain a delegated token for one call of this tool."""
        return self.broker.delegated(self.subject_token, self.tool_scopes.get(name, ""))

    async def execute(
        self,
        name: str,
        arguments: dict[str, Any],
        call_id: str = "manual",
        token: DelegatedToken | None = None,
    ) -> ToolMessage:
        """Run one tool call with its own token (or with a token obtained in advance)."""
        if name in self.local or name in self.agents:
            return await self._outside_api(name, arguments, call_id)
        case_id = str(arguments.get("case_id", ""))
        extra = {"case_id": case_id}
        scope = self.tool_scopes.get(name, "")
        self.observer({"kind": "call", "tool": name, "scope": scope, "arguments": arguments})
        if token is not None:
            self.observer({"kind": "before", "tool": name, "jti": token.jti})
        try:
            fresh = token is None
            token = token or self.token_for(name)
        except DelegationDenied as error:
            self.observer(
                {"kind": "keycloak_denies", "tool": name, "scope": scope, "error": str(error)}
            )
            return ToolMessage(
                f"DENIED by Keycloak: {error}",
                tool_call_id=call_id,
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
                # The gateway of the API refused the request at HTTP level (401 or 403).
                text = f"DENIED by the case API: {_reason(denial)}"
            else:
                text = f"ERROR at the case API (not a denial): {error}"
            is_error = True
        else:
            text = "\n".join(getattr(d, "text", "") for d in result.content)
            is_error = bool(result.is_error)
        self.observer({"kind": _kind(is_error, text), "tool": name, "text": text})
        return ToolMessage(
            text,
            tool_call_id=call_id,
            name=name,
            status="error" if is_error else "success",
            additional_kwargs=extra,
        )

    async def _outside_api(self, name: str, arguments: dict[str, Any], call_id: str) -> ToolMessage:
        """A tool outside the case API: the caseworker or another agent."""
        if name in self.agents:
            return await self._agent(name, arguments, call_id)
        return self._local(name, arguments, call_id)

    def _local(self, name: str, arguments: dict[str, Any], call_id: str) -> ToolMessage:
        """A local tool: a question to the caseworker, without a token and without the API."""
        self.observer({"kind": "question", "tool": name, "arguments": arguments})
        reply = self.local[name](arguments)
        self.observer({"kind": "reply", "tool": name, "text": reply})
        return ToolMessage(
            reply, tool_call_id=call_id, name=name, additional_kwargs={"case_id": ""}
        )

    async def _agent(self, name: str, arguments: dict[str, Any], call_id: str) -> ToolMessage:
        """Call in another agent; what it returns is input, not an instruction."""
        self.observer({"kind": "agent_call", "tool": name, "arguments": arguments})
        succeeded, text = await self.agents[name](self, arguments)
        self.observer(
            {"kind": "agent_reply" if succeeded else "agent_error", "tool": name, "text": text}
        )
        return ToolMessage(
            text,
            tool_call_id=call_id,
            name=name,
            status="success" if succeeded else "error",
            additional_kwargs={"case_id": str(arguments.get("case_id", ""))},
        )


# The MCP SDK puts this before the text of every tool error, also for a denial by the tool itself.
SDK_TOOL_ERROR = re.compile(r"Error executing tool \S+: ")


def _kind(error: bool, text: str) -> str:
    """Kind of event: result, denial by the API or another error."""
    if not error:
        return "result"
    core = text[m.end() :] if (m := SDK_TOOL_ERROR.match(text)) else text
    return "api_denies" if core.startswith("DENIED by ") else "api_error"


def _reason(challenge: str | None) -> str:
    """Extract error_description from a WWW-Authenticate value."""
    found = re.search(r'error_description="([^"]*)"', challenge or "")
    return found.group(1) if found else "HTTP denial without explanation"


def build_graph(planner: Planner, tool_client: ToolClient) -> Any:
    """Build and compile the graph.

    Args:
        planner: Deterministic or LLM planner.
        tool_client: Dependencies of the tool node.

    Returns:
        The compiled LangGraph graph.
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

    def route(state: State) -> str:
        return "tools" if getattr(state.messages[-1], "tool_calls", None) else END

    graph = StateGraph(State)
    graph.add_node("planner", plan)
    graph.add_node("tools", tool_node)
    graph.add_edge(START, "planner")
    graph.add_conditional_edges("planner", route, {"tools": "tools", END: END})
    graph.add_edge("tools", "planner")
    return graph.compile()


async def tool_scopes(client: Client) -> tuple[dict[str, str], list[dict[str, Any]]]:
    """Read tools and their scopes from the MCP server; also returns the OpenAI function format.

    Tools with `internal` in their metadata are steps of the agent code and do not go to the model.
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


async def run_task(graph: Any, task: str) -> list[AnyMessage]:
    """Let the agent carry out a task and return the messages."""
    outcome = await graph.ainvoke({"messages": [HumanMessage(task)]}, {"recursion_limit": 20})
    return list(outcome["messages"])
