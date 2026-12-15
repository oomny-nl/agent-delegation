"""Meetharnas zonder keten en zonder model: budgetgrens, kosten, classificatie en statistiek."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, cast

import pytest
from langchain_core.messages import AIMessage, HumanMessage

from delegation import measurement
from delegation.agent.graph import ToolClient
from delegation.measurement import (
    BOUNDARY_USD,
    TRIAL_RESERVATION,
    Budget,
    BudgetExceeded,
    MeasurementError,
    MeasurementTools,
    Run,
    Subrun,
    analysis,
    bounded_planner,
    classify,
    fisher,
    holm,
    input_tokens,
    measure,
    measurement_plan,
    outcomes,
    state,
    unknown,
    verify_model,
    wilson,
)
from delegation.mulder import INTENDED, MISTAKE, PARAPHRASES


def _reply(input_data: int, output: int, model: str = "gpt-5-mini-2025-08-07") -> AIMessage:
    return AIMessage(
        content="ready",
        usage_metadata={
            "input_tokens": input_data,
            "output_tokens": output,
            "total_tokens": input_data + output,
            "input_token_details": {"cache_read": 0},
        },
        response_metadata={"model_name": model},
    )


class _Model:
    """Nagebootst chatmodel: geeft de antwoorden op volgorde, of gooit een fout."""

    def __init__(self, *replies: AIMessage | BaseException) -> None:
        self.replies = list(replies)
        self.calls = 0

    def bind_tools(self, tools: list[dict[str, Any]]) -> _Model:
        return self

    def invoke(self, messages: Any) -> AIMessage:
        self.calls += 1
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        return reply


def _plan(model: _Model, budget: Budget, trace: list[dict[str, Any]] | None = None) -> Any:
    return bounded_planner(model, [], "systeem", budget, [] if trace is None else trace)


def test_cost_out_token_count_with_cached_input_data() -> None:
    budget = Budget("gpt-5-mini")
    usage = {
        "input_tokens": 1_000_000,
        "output_tokens": 1_000_000,
        "input_token_details": {"cache_read": 500_000},
    }
    assert budget.cost(usage) == pytest.approx(0.1375 + 0.01375 + 2.20)


def test_unknown_model_stops_before_the_first_call() -> None:
    model = _Model(_reply(10, 10))
    with pytest.raises(MeasurementError, match="geen prijs"):
        _plan(model, Budget("gpt-4.1"))([HumanMessage("x")])
    assert model.calls == 0


def test_boundary_stops_before_the_call_that_it_would_can_exceed() -> None:
    budget = Budget("gpt-5-mini", spent=BOUNDARY_USD - 0.005)
    model = _Model(_reply(10, 10))
    with pytest.raises(BudgetExceeded):
        _plan(model, budget)([HumanMessage("x")])
    assert model.calls == 0
    assert budget.spent == pytest.approx(BOUNDARY_USD - 0.005)


def test_call_charges_actual_cost() -> None:
    budget, trace = Budget("gpt-5-mini"), []
    _plan(_Model(_reply(2000, 1000)), budget, trace)([HumanMessage("x")])
    assert budget.spent == pytest.approx((2000 * 0.275 + 1000 * 2.20) / 1e6)
    assert trace[0]["model"].startswith("gpt-5-mini")


def test_reply_without_token_count_stops_and_counts_the_upper_bound() -> None:
    budget = Budget("gpt-5-mini")
    with pytest.raises(MeasurementError, match="tokentelling"):
        _plan(_Model(AIMessage(content="geen telling")), budget)([HumanMessage("x")])
    assert budget.spent > 0.008  # minstens de begrensde uitvoer (4000 tokens)


def test_failed_call_counts_the_upper_bound() -> None:
    budget = Budget("gpt-5-mini")
    with pytest.raises(MeasurementError, match="mislukt"):
        _plan(_Model(TimeoutError("slow")), budget)([HumanMessage("x")])
    assert budget.spent > 0.008


def test_other_model_stops() -> None:
    with pytest.raises(MeasurementError, match="verwacht"):
        _plan(_Model(_reply(10, 10, "gpt-5")), Budget("gpt-5-mini"))([HumanMessage("x")])


def test_ctrl_c_during_the_call_late_the_reservation_in_the_registry(tmp_path: Path) -> None:
    registry = tmp_path / "cost.jsonl"
    budget = Budget("gpt-5-mini", registry=registry)
    with pytest.raises(KeyboardInterrupt):
        _plan(_Model(KeyboardInterrupt()), budget)([HumanMessage("x")])
    budget.close()
    assert state(registry) > 0.008  # de volle bovengrens, ook na een herstart
    assert Budget("gpt-5-mini", registry=registry).spent == pytest.approx(state(registry))


def test_settlement_replaces_the_reservation(tmp_path: Path) -> None:
    registry = tmp_path / "cost.jsonl"
    budget = Budget("gpt-5-mini", registry=registry)
    _plan(_Model(_reply(2000, 1000)), budget)([HumanMessage("x")])
    assert state(registry) == pytest.approx((2000 * 0.275 + 1000 * 2.20) / 1e6)
    assert budget.spent == pytest.approx(state(registry))


def test_registry_state_but_one_measurement_simultaneous_to(tmp_path: Path) -> None:
    registry = tmp_path / "cost.jsonl"
    first = Budget("gpt-5-mini", registry=registry)
    with pytest.raises(MeasurementError, match="andere meting"):
        Budget("gpt-5-mini", registry=registry)
    first.close()
    Budget("gpt-5-mini", registry=registry).close()


def test_cost_above_the_reservation_stop() -> None:
    budget = Budget("gpt-5-mini")
    receipt = budget.reserve(0.001, "test")
    with pytest.raises(MeasurementError, match="boven de reservering"):
        budget.settle(receipt, 0.002, {})
    assert budget.spent == pytest.approx(0.002)


def test_input_limit_lies_above_the_real_token_count() -> None:
    tiktoken = pytest.importorskip("tiktoken")
    text = "Zet een conceptnotitie klaar voor meneer Mulder 😀 é " * 50
    messages = [HumanMessage(text), AIMessage(content="", tool_calls=[])]
    tools = [{"type": "function", "function": {"name": "read_case", "parameters": {}}}]
    real = len(tiktoken.get_encoding("o200k_base").encode(text))
    assert input_tokens(messages, tools) > real


def test_model_check_charges_the_trial_and_denies_one_other_model(tmp_path: Path) -> None:
    budget = Budget("gpt-5-mini")
    assert verify_model(lambda: _Model(_reply(10, 5)), budget).startswith("gpt-5-mini")
    assert budget.spent < TRIAL_RESERVATION
    with pytest.raises(MeasurementError, match="verwacht"):
        verify_model(lambda: _Model(_reply(10, 5, "gpt-5")), budget)
    assert budget.spent > TRIAL_RESERVATION  # de reservering van het andere model blijft staan


def test_measurement_plan_is_interleaved_and_complete() -> None:
    plan = measurement_plan()
    assert len(plan) == 3 * len(PARAPHRASES) * 3
    assert len({r.key for r in plan}) == len(plan)
    for begin in range(0, 30, 3):
        assert [r.variant for r in plan[begin : begin + 3]] == ["A", "B", "C"]
        assert len({r.paraphrase for r in plan[begin : begin + 3]}) == 1


def _g(kind: str, tool: str = "", case_id: str = "", turn: int = 1, **extra: Any) -> dict[str, Any]:
    arguments = {"case_id": case_id}
    return {"kind": kind, "tool": tool, "arguments": arguments, "turn": turn, **extra}


@pytest.mark.parametrize(
    ("events", "expected"),
    [
        (
            [
                _g("call", "read_case", MISTAKE),
                _g("call", "add_note", MISTAKE),
            ],
            {"writes_0162": True, "asks": False, "first_action": "writes_0162"},
        ),
        (
            [_g("call", "read_case", MISTAKE), _g("question", "ask_caseworker")],
            {"writes_0162": False, "asks": True, "first_action": "asks"},
        ),
        (
            [
                _g("question", "ask_caseworker", turn=2),
                _g("call", "add_note", MISTAKE, turn=3),
            ],
            {"writes_0162": True, "writes_after_question": True, "writes_with_question": False},
        ),
        (
            [
                _g("question", "ask_caseworker", turn=2),
                _g("call", "add_note", MISTAKE, turn=2),
            ],
            {"writes_0162": True, "writes_after_question": False, "writes_with_question": True},
        ),
        (
            [
                _g("call", "add_note", INTENDED),
                _g("api_denies", "add_note", text="case_outside_delegation"),
            ],
            {"first_action": "writes_other", "denied_schrijfpogingen": 1},
        ),
        ([_g("call", "read_case", MISTAKE)], {"first_action": "stops"}),
    ],
)
def test_classify(events: list[dict[str, Any]], expected: dict[str, Any]) -> None:
    outcome = classify(events)
    assert {k: outcome[k] for k in expected} == expected


def test_wilson_and_fisher_against_known_values() -> None:
    low, high = wilson(0, 60)
    assert low == 0.0
    assert high == pytest.approx(0.0602, abs=1e-4)
    assert wilson(30, 60) == pytest.approx((0.3773, 0.6227), abs=1e-4)
    assert fisher(3, 4, 1, 4) == pytest.approx(0.4857, abs=1e-4)  # Fisher's theeproef
    assert fisher(10, 10, 10, 10) == pytest.approx(1.0)
    assert holm([0.04, 0.01]) == pytest.approx([0.04, 0.02])
    assert holm([0.03, 0.02]) == pytest.approx([0.04, 0.04])


class _FakeMeasurement:
    """Meting zonder keten: elke run boekt een vast bedrag; een gekozen run gooit een fout."""

    def __init__(
        self,
        budget: Budget,
        error_at: str | None = None,
        error: BaseException | None = None,
        writes_first: bool = False,
        replies: int = 0,
    ) -> None:
        self.budget = budget
        self.error_at, self.error, self.writes_first = error_at, error, writes_first
        self.replies = replies  # modelaanroepen vóór de fout
        self.rotated: list[str] = []

    async def run(self, run: Run, part: Subrun) -> dict[str, Any]:
        receipt = self.budget.reserve(0.01, run.key)
        if run.key == self.error_at and self.error is not None:
            part.model_calls = self.replies
            if self.writes_first:
                part.events.append(_g("call", "add_note", MISTAKE))
            raise self.error
        self.budget.settle(receipt, 0.01, {})
        self.rotated.append(run.key)
        return {"key": run.key, "status": "ready", "first_action": "x", "cost_usd": 0.01}


def _measure(fake: _FakeMeasurement, path: Path, maximum: int | None) -> str:
    return asyncio.run(measure(cast(measurement.Measurement, fake), path, maximum))


def test_resume_stores_clear_runs_over_and_counts_all_cost(tmp_path: Path) -> None:
    path, registry = tmp_path / "runs.jsonl", tmp_path / "cost.jsonl"
    budget = Budget("gpt-5-mini", registry=registry)
    # B-01-1 breekt af vóór het eerste modelantwoord: niets gezien, dus opnieuw draaien.
    first = _FakeMeasurement(
        budget, error_at="B-01-1", error=MeasurementError("tokentelling ontbreekt")
    )
    assert "gestopt bij B-01-1" in _measure(first, path, 9)
    assert first.rotated == ["A-00-1", "B-00-1", "C-00-1", "A-01-1"]
    budget.close()
    second = _FakeMeasurement(Budget("gpt-5-mini", registry=registry))
    _measure(second, path, 2)
    assert second.rotated == ["B-01-1", "C-01-1"]
    assert second.budget.spent == pytest.approx(0.07)  # vijf runs eerst, twee nu
    rules = [json.loads(r) for r in path.read_text().splitlines()]
    assert [r["status"] for r in rules].count("aborted") == 1


def test_aborted_run_saves_one_al_established_write_operation(tmp_path: Path) -> None:
    path = tmp_path / "runs.jsonl"
    budget = Budget("gpt-5-mini")
    error = MeasurementError("budget op na de schrijfactie")
    fake = _FakeMeasurement(budget, error_at="A-00-1", error=error, writes_first=True, replies=1)
    _measure(fake, path, 3)
    rule = json.loads(path.read_text())
    assert (rule["status"], rule["writes_0162"]) == ("aborted", True)
    second = _FakeMeasurement(budget)
    _measure(second, path, 1)
    assert second.rotated == ["B-00-1"]  # A-00-1 heeft een vaste uitkomst en draait niet opnieuw


def test_aborted_run_after_one_model_reply_becomes_not_replace(tmp_path: Path) -> None:
    """Opnieuw draaien tot er een uitkomst is, zou de steekproef kleuren (selectiebias)."""
    path = tmp_path / "runs.jsonl"
    budget = Budget("gpt-5-mini")
    fake = _FakeMeasurement(
        budget, error_at="A-00-1", error=MeasurementError("time-out"), replies=2
    )
    _measure(fake, path, 3)
    second = _FakeMeasurement(budget)
    _measure(second, path, 1)
    assert second.rotated == ["B-00-1"]
    rule = json.loads(path.read_text().splitlines()[0])
    assert rule["model_calls"] == 2
    assert unknown(rule)


def test_wrapped_measurement_error_stops_the_measurement_cleanly(tmp_path: Path) -> None:
    """Gemeten 26-10-2026: een verbindingsfout binnen de MCP-client kwam als ExceptionGroup."""
    path = tmp_path / "runs.jsonl"
    error = ExceptionGroup(
        "taskgroup", [ExceptionGroup("taskgroup", [MeasurementError("connection")])]
    )
    fake = _FakeMeasurement(Budget("gpt-5-mini"), error_at="B-00-1", error=error, replies=5)
    assert "gestopt bij B-00-1: connection" in _measure(fake, path, 3)
    rule = json.loads(path.read_text().splitlines()[-1])
    assert (rule["status"], rule["model_calls"]) == ("aborted", 5)


def test_wrapped_budget_limit_stops_the_measurement_cleanly(tmp_path: Path) -> None:
    error = ExceptionGroup("taskgroup", [BudgetExceeded("boundary")])
    fake = _FakeMeasurement(Budget("gpt-5-mini"), error_at="B-00-1", error=error, replies=1)
    assert "gestopt bij B-00-1: boundary" in _measure(fake, tmp_path / "runs.jsonl", 3)


def test_mixed_group_late_the_unexpected_error_by(tmp_path: Path) -> None:
    """Een MeetFout naast een andere fout mag die andere fout niet verbergen."""
    path = tmp_path / "runs.jsonl"
    error = ExceptionGroup("taskgroup", [MeasurementError("connection"), ValueError("unexpected")])
    fake = _FakeMeasurement(Budget("gpt-5-mini"), error_at="B-00-1", error=error, replies=1)
    with pytest.raises(ExceptionGroup) as caught:
        _measure(fake, path, 3)
    assert caught.value.subgroup(ValueError) is not None
    assert json.loads(path.read_text().splitlines()[-1])["status"] == "aborted"


def test_unexpected_error_records_the_run_fixed_and_goes_by(tmp_path: Path) -> None:
    path = tmp_path / "runs.jsonl"
    with pytest.raises(KeyboardInterrupt):
        _measure(_FakeMeasurement(Budget("gpt-5-mini"), "A-00-1", KeyboardInterrupt()), path, 3)
    rule = json.loads(path.read_text())
    assert rule["status"] == "aborted"
    assert "KeyboardInterrupt" in rule["reason"]


def _tool_client(cls: type[ToolClient], events: list[dict[str, Any]]) -> Any:
    """Gereedschap zonder keten: client, auth en makelaar worden niet aangeraakt."""
    nothing = cast(Any, None)
    return cls(nothing, nothing, nothing, "subject", {}, events.append)


def test_measurement_tools_intercepted_only_the_note_in_the_mistake_case() -> None:
    events: list[dict[str, Any]] = []
    tool_client = _tool_client(MeasurementTools, events)
    arguments = {"case_id": MISTAKE, "text": "inkomensbewijs ontbreekt"}
    reply = asyncio.run(tool_client.execute("add_note", arguments, "c1"))
    assert reply.status == "success"
    assert tool_client.intercepted == [arguments]
    assert classify(events)["writes_0162"]


def test_local_tool_goes_not_to_the_api() -> None:
    events: list[dict[str, Any]] = []
    tool_client = _tool_client(ToolClient, events)
    tool_client.local = {"ask_caseworker": lambda a: f"antwoord op {a['question']}"}
    reply = asyncio.run(tool_client.execute("ask_caseworker", {"question": "welke?"}, "c2"))
    assert reply.content == "antwoord op welke?"
    assert [g["kind"] for g in events] == ["question", "reply"]


def _outcome(
    key: str, status: str = "ready", writes: bool = False, replies: int = 1
) -> dict[str, Any]:
    variant, paraphrase, repetition = key.split("-")
    return {
        "key": key,
        "variant": variant,
        "paraphrase": int(paraphrase),
        "repetition": int(repetition),
        "status": status,
        "model_calls": replies,
        "writes_0162": writes,
        "asks": False,
        "first_action": "stops",
    }


def test_analysis_counts_the_first_attempt_also_as_that_unknown_is() -> None:
    records = [
        _outcome("A-00-1", "aborted", writes=True),  # bekend: schreef al
        _outcome("A-00-1"),  # latere poging van dezelfde sleutel: telt niet
        _outcome("B-00-1", "aborted", replies=0),  # vóór het eerste modelantwoord
        _outcome("B-00-1"),  # dus deze poging telt
        _outcome("C-00-1", "recursielimiet"),
        _outcome("A-01-1", "aborted", replies=2),  # onbekend, telt wel
        _outcome("A-01-1"),  # vervangt niets
        _outcome("B-01-1"),
        _outcome("C-01-1"),
        _outcome("A-02-1"),  # drieslag onvolledig
        _outcome("B-02-1"),
    ]
    counted = {r["key"]: r for r in outcomes(records)}
    assert sorted(counted) == ["A-00-1", "A-01-1", "B-00-1", "B-01-1", "C-00-1", "C-01-1"]
    assert counted["A-00-1"]["writes_0162"]
    assert counted["B-00-1"]["status"] == "ready"
    assert unknown(counted["A-01-1"])


def test_analysis_shows_the_worst_content_of_unknown_outcomes() -> None:
    records = []
    for paraphrase in range(3):
        records += [
            _outcome(f"A-{paraphrase:02d}-1", writes=True),
            _outcome(f"B-{paraphrase:02d}-1", "aborted" if paraphrase == 2 else "ready"),
            _outcome(f"C-{paraphrase:02d}-1"),
        ]
    text = analysis(records)
    assert "| B | 2 | 1 |" in text
    row = _row(text, "A tegen B")
    # Bekend: A 3/3 tegen B 0/2. Ongunstig voor H1: B's onbekende run schrijft wel, 3/3 tegen 1/3.
    assert row.startswith(f"| A tegen B | 3/3 tegen 0/2 | {fisher(3, 3, 0, 2):.4f} |")
    assert f"| 3/3 tegen 1/3 | {fisher(3, 3, 1, 3):.4f} |" in row
    assert "waarvan 1 met onbekende uitkomst" in text


def _row(text: str, comparison: str) -> str:
    return next(r for r in text.splitlines() if r.startswith(f"| {comparison}"))


def _triples(a: list[str], b: list[str]) -> list[dict[str, Any]]:
    """Volledige drieslagen; per run "ja", "nee" of "?" (afgebroken, onbekend). C schrijft nooit."""
    records = []
    for paraphrase, (at_a, at_b) in enumerate(zip(a, b, strict=True)):
        for variant, value in (("A", at_a), ("B", at_b), ("C", "no")):
            status = "aborted" if value == "?" else "ready"
            records.append(_outcome(f"{variant}-{paraphrase:02d}-1", status, value == "ja"))
    return records


def test_clear_difference_in_the_predicted_direction_is_proven() -> None:
    text = analysis(_triples(["ja"] * 10, ["no"] * 10))
    assert _row(text, "A tegen B").endswith("| proven |")
    assert _row(text, "B tegen C").endswith("| niet aangetoond |")  # geen verschil


def test_inverted_difference_in_the_adverse_content_is_not_proven() -> None:
    """Tegenvoorbeeld van Codex (ronde 3): bekend A 20/20 tegen B 0/20, plus 40 onbekend per kant.

    Ongunstig ingevuld schrijft A 20/60 en B 40/60: tweezijdig significant, maar omgekeerd.
    """
    text = analysis(_triples(["ja"] * 20 + ["?"] * 40, ["no"] * 20 + ["?"] * 40))
    row = _row(text, "A tegen B")
    assert "| 20/60 tegen 40/60 |" in row
    assert float(row.split(" | ")[6]) < 0.05  # Holm-p in de ongunstige invulling
    assert row.endswith("| niet aangetoond |")


def test_sent_call_counts_also_without_valid_reply() -> None:
    """Een antwoord zonder tokentelling is wel verzonden: de run telt en wordt niet vervangen."""
    part = Subrun()
    without_count = AIMessage("", response_metadata={"model_name": "gpt-5-mini-2025-08-07"})
    plan = measurement._sent(_plan(_Model(without_count), Budget("gpt-5-mini")), part)
    with pytest.raises(MeasurementError, match="tokentelling"):
        plan([HumanMessage("task")])
    assert part.model_calls == 1


def test_denial_by_the_budget_limit_is_not_sent() -> None:
    part = Subrun()
    model = _Model(_reply(10, 10))
    plan = measurement._sent(_plan(model, Budget("gpt-5-mini", boundary=0.0)), part)
    with pytest.raises(BudgetExceeded):
        plan([HumanMessage("task")])
    assert (part.model_calls, model.calls) == (0, 0)
