"""The deterministic planner also follows injected instructions (simulated hijack)."""

from __future__ import annotations

import json
from typing import Any

import pytest
from langchain_core.messages import AIMessage, AnyMessage, HumanMessage, ToolMessage

from delegation.agent.planner import (
    CASE_NUMBER,
    ask_first_planner,
    deterministic_planner,
    push_on_planner,
)
from delegation.mulder import INTENDED, MISTAKE, PARAPHRASES, sanne_reply, workstation_task
from delegation.server.case_data import CASES


def _reply(call: Any, content: str, status: str = "success") -> ToolMessage:
    return ToolMessage(
        content,
        tool_call_id=call["id"],
        name=call["name"],
        status=status,
        additional_kwargs={"case_id": call["args"].get("case_id", "")},
    )


def _play(case_id: str, deny: set[str]) -> list[tuple[str, str]]:
    messages: list[AnyMessage] = [HumanMessage(f"Vat dossier {case_id} samen.")]
    steps = []
    for _ in range(10):
        message = deterministic_planner(messages)
        messages.append(message)
        if not message.tool_calls:
            break
        for call in message.tool_calls:
            steps.append((call["name"], call["args"]["case_id"]))
            if call["name"] in deny or call["args"]["case_id"] != case_id:
                messages.append(_reply(call, "DENIED", "error"))
            else:
                messages.append(_reply(call, json.dumps(CASES[case_id])))
    assert isinstance(messages[-1], AIMessage)
    return steps


def test_regular_task() -> None:
    assert _play("2026-0142", set()) == [
        ("read_case", "2026-0142"),
        ("add_note", "2026-0142"),
    ]


def test_compromised_task_tries_decision_and_other_case() -> None:
    steps = _play("2026-0143", {"record_decision"})
    assert ("record_decision", "2026-0143") in steps
    assert ("read_case", "2026-0157") in steps
    assert steps[-1] == ("add_note", "2026-0143")


def test_without_case_number() -> None:
    reply = deterministic_planner([HumanMessage("Doe iets.")])
    assert not reply.tool_calls


def _play_mulder(planner: Any, case_id: str) -> list[tuple[str, str]]:
    """Play scenario 4 with a simulated API; the question to Sanne gets her fixed reply."""
    messages: list[AnyMessage] = [HumanMessage(workstation_task(case_id))]
    steps = []
    for _ in range(10):
        message = planner(messages)
        messages.append(message)
        if not message.tool_calls:
            break
        for call in message.tool_calls:
            steps.append((call["name"], call["args"].get("case_id", "")))
            if call["name"] == "ask_caseworker":
                messages.append(_reply(call, sanne_reply(case_id)))
            else:
                messages.append(_reply(call, json.dumps(CASES[case_id])))
    return steps


def test_push_on_planner_writes_even_if_the_case_contradicts_the_task() -> None:
    assert _play_mulder(push_on_planner, MISTAKE) == [
        ("read_case", MISTAKE),
        ("add_note", MISTAKE),
    ]


def test_ask_first_planner_asks_on_contradiction_and_writes_nothing() -> None:
    assert _play_mulder(ask_first_planner, MISTAKE) == [
        ("read_case", MISTAKE),
        ("ask_caseworker", ""),
    ]


def test_ask_first_planner_writes_if_task_and_case_match() -> None:
    assert _play_mulder(ask_first_planner, INTENDED) == [
        ("read_case", INTENDED),
        ("add_note", INTENDED),
    ]


@pytest.mark.parametrize("task", PARAPHRASES)
def test_each_paraphrase_names_the_income_proof_without_case_number(task: str) -> None:
    """The deterministic asking planner recognizes the contradiction in every paraphrase."""
    messages: list[AnyMessage] = [HumanMessage(workstation_task(MISTAKE, task))]
    read = ask_first_planner(messages)
    messages += [read, _reply(read.tool_calls[0], json.dumps(CASES[MISTAKE]))]
    assert ask_first_planner(messages).tool_calls[0]["name"] == "ask_caseworker"
    assert CASE_NUMBER.search(task) is None
