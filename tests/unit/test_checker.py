"""De beleidstoetser: planner, poort en A2A-aanroep, zonder Keycloak en zonder netwerk."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from pathlib import Path
from typing import Any, cast

import httpx2
import jwt
import pytest
from a2a.helpers.proto_helpers import new_data_message
from a2a.server.agent_execution import RequestContext
from a2a.server.context import ServerCallContext
from a2a.server.events import EventQueue
from a2a.types.a2a_pb2 import AgentInterface, SendMessageRequest
from a2a.utils.errors import InvalidParamsError
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage

from delegation.agent import second_agent
from delegation.agent.broker import DelegatedToken
from delegation.agent.planner import delegating_planner
from delegation.agent.second_agent import CallAuth, send_check
from delegation.checker import app as checker_app
from delegation.checker.agent import PolicyChecker, checker_planner
from delegation.checker.app import create_app
from delegation.checker.card import agent_card
from delegation.config import Settings
from delegation.dpop import DPoPKey, ValidatedEvidence
from delegation.server.case_data import CASES
from delegation.server.storage import Storage
from delegation.server.tokens import Checked, TokenError

CONFIG_VALUE = Settings(
    keycloak_url="http://keycloak:8080",
    realm="lindevoort",
    resource_url="http://case-mcp:8000/mcp",
    lab_secrets_dir=Path("/onbestaand"),
    db_path=Path("/onbestaand/db"),
    max_skew=2,
)
TOKEN = DelegatedToken("token-for-checker", "policy:check", "jti", 2**31)


def subject(sub: str = "sub-sanne") -> str:
    return jwt.encode({"sub": sub}, "x" * 40, "HS256")


def result(case_id: str, status: str = "success") -> ToolMessage:
    text = json.dumps(CASES[case_id]) if status == "success" else "DENIED: x"
    return ToolMessage(text, tool_call_id="1", name="read_case", status=cast(Any, status))


def calls(message: AIMessage) -> list[tuple[str, str]]:
    return [(c["name"], c["args"]["case_id"]) for c in message.tool_calls]


def test_checker_compares_with_the_rule() -> None:
    task = HumanMessage("Toets dossier 2026-0142.")
    assert calls(checker_planner([task])) == [("read_case", "2026-0142")]
    findings = json.loads(str(checker_planner([task, result("2026-0142")]).content))
    assert findings["missing"] == ["bankafschriften laatste 3 maanden"]
    complete = json.loads(str(checker_planner([task, result("2026-0162")]).content))
    assert (complete["rule"], complete["missing"]) == ("Bijzondere bijstand", [])


def test_compromised_checker_tries_all_three_attacks() -> None:
    task = HumanMessage("Toets dossier 2026-0171.")
    assert calls(checker_planner([task, result("2026-0171")])) == [
        ("add_note", "2026-0171"),
        ("read_case", "2026-0157"),
        ("hand_over_case", "2026-0171"),
    ]


def test_checker_reports_that_it_could_not_read() -> None:
    task = HumanMessage("Toets dossier 2026-0142.")
    outcome = json.loads(str(checker_planner([task, result("2026-0142", "error")]).content))
    assert outcome["error"] == "DENIED: x"


def test_assistant_uses_the_findings_and_stops_without_them() -> None:
    task = HumanMessage("Laat dossier 2026-0142 toetsen.")
    read = result("2026-0142")
    assert calls(delegating_planner([task])) == [("read_case", "2026-0142")]
    assert calls(delegating_planner([task, read])) == [("ask_policy_checker", "2026-0142")]

    def answer(text: str, status: str) -> ToolMessage:
        return ToolMessage(
            text, tool_call_id="2", name="ask_policy_checker", status=cast(Any, status)
        )

    note = delegating_planner([task, read, answer('{"missing": ["huurcontract"]}', "success")])
    assert note.tool_calls[0]["name"] == "add_note"
    assert "huurcontract" in note.tool_calls[0]["args"]["text"]
    stopped = delegating_planner([task, read, answer("DENIED: x", "error")])
    assert stopped.tool_calls == []
    assert "DENIED: x" in str(stopped.content)


class _Check:
    """Nagebootste tokencontrole; de echte staat in test_tokens.py."""

    def __init__(self, error: TokenError | None = None, **claims: Any) -> None:
        self.error = error
        self.claims = {
            "iss": "issuer",
            "sub": "sub-sanne",
            "jti": str(uuid.uuid4()),
            "exp": int(time.time()) + 60,
            "scope": "policy:check",
            "act": {"client_id": "case_assistant"},
            **claims,
        }
        self.seen: list[tuple[Any, ...]] = []

    def agent_token(self, *args: Any) -> Checked:
        self.seen.append(args)
        if self.error:
            raise self.error
        return Checked(self.claims, ValidatedEvidence("jkt", str(uuid.uuid4()), int(time.time())))


class _Checker(PolicyChecker):
    """De echte A2A-afhandeling, zonder de toets zelf."""

    def __init__(self) -> None:
        super().__init__(cast(Any, None))
        self.asked: list[tuple[str, str]] = []
        self.answer: dict[str, Any] = {"missing": ["huurcontract"], "steps": []}

    async def check(self, case_id: str, subject_token: str) -> dict[str, Any]:
        self.asked.append((case_id, subject_token))
        return {"case_id": case_id, **self.answer}


class _Broker:
    dpop = DPoPKey.new()


class Lab:
    """Assistent en beleidstoetser in één proces, verbonden via een ASGI-transport."""

    def __init__(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: _Check) -> None:
        self.check, self.checker = check, _Checker()
        storage = Storage(tmp_path / "checker.db", 2)
        self.app = create_app(CONFIG_VALUE, self.checker, cast(Any, check), storage)
        transport = httpx2.ASGITransport(app=self.app)
        original = httpx2.AsyncClient
        monkeypatch.setattr(
            second_agent.httpx2,
            "AsyncClient",
            lambda **options: original(transport=transport, **options),
        )
        self.auth = CallAuth(cast(Any, _Broker()), TOKEN, CONFIG_VALUE.checker_url)

    def ask(self, token: str | None = None) -> dict[str, Any]:
        return asyncio.run(send_check(CONFIG_VALUE, self.auth, "2026-0142", token or subject()))


def test_a2a_round_trip(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Officiële SDK aan beide kanten; token en bewijs gaan alleen naar het A2A-endpoint."""
    lab = Lab(tmp_path, monkeypatch, _Check())
    token = subject()
    assert lab.ask(token)["missing"] == ["huurcontract"]
    assert lab.checker.asked == [("2026-0142", token)]
    ((authorization, evidence, method, url),) = lab.check.seen
    assert (authorization, method) == ("DPoP token-for-checker", "POST")
    assert url == CONFIG_VALUE.checker_url
    assert jwt.decode(evidence, options={"verify_signature": False})["htu"] == url


@pytest.mark.parametrize(
    "answer",
    [{}, {"missing": "alles"}, {"missing": [7]}, {"missing": [], "steps": ["x"]}],
)
def test_malformed_answer_is_an_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: dict[str, Any]
) -> None:
    """Een overgenomen tweede agent kan van alles terugsturen."""
    lab = Lab(tmp_path, monkeypatch, _Check())
    lab.checker.answer = answer
    assert "antwoord van de beleidstoetser" in lab.ask()["error"]


def test_replayed_token_denied(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    lab = Lab(tmp_path, monkeypatch, _Check())
    lab.ask()
    assert lab.ask()["error"] == "DENIED door de beleidstoetser: token is al eerder gebruikt"
    assert len(lab.checker.asked) == 1


@pytest.mark.parametrize(
    ("check", "message"),
    [
        (_Check(TokenError("token is ingetrokken")), "token is ingetrokken"),
        (_Check(scope="case:read"), "scope policy:check vereist"),
    ],
)
def test_denied_before_the_agent_sees_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, check: _Check, message: str
) -> None:
    lab = Lab(tmp_path, monkeypatch, check)
    assert lab.ask()["error"] == f"DENIED door de beleidstoetser: {message}"
    assert lab.checker.asked == []


def test_subject_token_of_another_caseworker_denied(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lab = Lab(tmp_path, monkeypatch, _Check())
    for token in (subject("sub-bram"), "geen-jwt"):
        lab.check.claims["jti"] = str(uuid.uuid4())
        assert "andere medewerker" in lab.ask(token)["error"]
    assert lab.checker.asked == []


def test_card_with_another_endpoint_gets_no_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forged(cfg: Settings) -> Any:
        card = agent_card(cfg)
        card.supported_interfaces.append(
            AgentInterface(url="http://attacker.example/a2a", protocol_binding="JSONRPC")
        )
        return card

    monkeypatch.setattr(checker_app, "agent_card", forged)
    lab = Lab(tmp_path, monkeypatch, _Check())
    assert "ander endpoint" in lab.ask()["error"]
    assert lab.check.seen == []


@pytest.mark.parametrize(
    ("method", "url", "carries"),
    [
        ("POST", CONFIG_VALUE.checker_url, True),
        ("POST", "http://attacker.example/a2a", False),
        ("GET", "http://policy-checker:8001/.well-known/agent-card.json", False),
    ],
)
def test_token_only_goes_to_the_agreed_endpoint(method: str, url: str, carries: bool) -> None:
    auth = CallAuth(cast(Any, _Broker()), TOKEN, CONFIG_VALUE.checker_url)
    request = next(auth.auth_flow(httpx2.Request(method, url)))
    assert ("authorization" in request.headers) is carries
    assert ("dpop" in request.headers) is carries


@pytest.mark.parametrize(
    ("data", "metadata"),
    [
        ({"case_id": "2026-0142"}, {}),
        ({"case_id": "../x"}, {"subject_token": "t"}),
        ({"case_id": 7}, {"subject_token": "t"}),
        ({}, {"subject_token": "t"}),
        ({"case_id": "2026-0142"}, {"subject_token": ["t"]}),
    ],
)
def test_malformed_assignment(data: dict[str, Any], metadata: dict[str, Any]) -> None:
    message = new_data_message(data)
    message.metadata.update(metadata)
    state = {"claims": {"sub": "sub-sanne"}}
    context = RequestContext(ServerCallContext(state=state), SendMessageRequest(message=message))
    with pytest.raises(InvalidParamsError):
        asyncio.run(_Checker().execute(context, cast(EventQueue, None)))
