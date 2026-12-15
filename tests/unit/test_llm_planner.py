"""De LLM-route: echte toolschema's gaan naar een OpenAI-compatibele endpoint (nagebootst)."""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any

import pytest
from langchain_core.messages import HumanMessage

from delegation.agent.planner import LLM_ENVIRONMENT, llm_model, llm_planner

TOOLS = [
    {
        "type": "function",
        "function": {
            "name": "read_case",
            "description": "Lees een dossier.",
            "parameters": {
                "type": "object",
                "properties": {"case_id": {"type": "string"}},
                "required": ["case_id"],
            },
        },
    }
]


RECEIVED: list[dict[str, Any]] = []


class _Model(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        length = int(self.headers["Content-Length"])
        RECEIVED.append(json.loads(self.rfile.read(length)))
        reply = {
            "id": "chatcmpl-1",
            "object": "chat.completion",
            "created": 0,
            "model": "fake-model",
            "choices": [
                {
                    "index": 0,
                    "finish_reason": "tool_calls",
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_1",
                                "type": "function",
                                "function": {
                                    "name": "read_case",
                                    "arguments": json.dumps({"case_id": "2026-0142"}),
                                },
                            }
                        ],
                    },
                }
            ],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
        }
        data = json.dumps(reply).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, format: str, *args: Any) -> None:
        return


@pytest.fixture
def model(monkeypatch: pytest.MonkeyPatch) -> Iterator[str]:
    server = HTTPServer(("127.0.0.1", 0), _Model)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.delenv("AZURE_OPENAI_ENDPOINT", raising=False)
    monkeypatch.setenv("OPENAI_BASE_URL", f"http://127.0.0.1:{server.server_port}/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "fake-key-only-before-test")
    monkeypatch.setenv("OPENAI_MODEL", "fake-model")
    yield "ok"
    server.shutdown()


def test_llm_planner_sends_real_schemas_and_reads_tool_calls(model: str) -> None:
    RECEIVED.clear()
    reply = llm_planner(TOOLS)([HumanMessage("Vat dossier 2026-0142 samen.")])
    assert reply.tool_calls[0]["name"] == "read_case"
    assert reply.tool_calls[0]["args"] == {"case_id": "2026-0142"}
    request = RECEIVED[0]
    assert request["model"] == "fake-model"
    assert request["tools"][0]["function"]["parameters"]["required"] == ["case_id"]
    assert request["messages"][0]["role"] == "system"
    assert "temperature" not in request  # redeneermodellen weigeren een afwijkende waarde


def test_llm_planner_with_own_system_prompt(model: str) -> None:
    RECEIVED.clear()
    llm_planner(TOOLS, "Eigen systeemprompt.")([HumanMessage("Vat dossier 2026-0142 samen.")])
    assert RECEIVED[0]["messages"][0]["content"] == "Eigen systeemprompt."


def test_llm_model_handles_empty_environment_variables_as_not_assigned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Compose geeft niet-ingevulde variabelen leeg door; dan gelden de standaardwaarden."""
    for name in LLM_ENVIRONMENT:
        monkeypatch.setenv(name, "")
    monkeypatch.setenv("OPENAI_API_KEY", "fake-key-only-before-test")
    model = llm_model()
    assert type(model).__name__ == "ChatOpenAI"
    assert model.model_name == "gpt-5-mini"
    assert str(model.root_client.base_url) == "https://api.openai.com/v1/"


def test_llm_model_chooses_azure_with_endpoint(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in LLM_ENVIRONMENT:
        monkeypatch.setenv(name, "")
    monkeypatch.setenv("AZURE_OPENAI_ENDPOINT", "https://example.openai.azure.com")
    monkeypatch.setenv("AZURE_OPENAI_DEPLOYMENT", "assistant")
    monkeypatch.setenv("AZURE_OPENAI_API_KEY", "fake-key-only-before-test")
    monkeypatch.setenv("OPENAI_API_VERSION", "2024-10-21")
    model = llm_model()
    assert type(model).__name__ == "AzureChatOpenAI"
    assert model.deployment_name == "assistant"
    assert str(model.root_client.base_url).startswith(
        "https://example.openai.azure.com/openai/deployments/assistant"
    )
