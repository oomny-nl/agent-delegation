"""De demo faalt als een scenario een andere uitkomst geeft dan het ontwerp."""

from __future__ import annotations

import pytest

from delegation import demo


def test_expected_order_succeeds() -> None:
    demo.EVENTS[:] = [
        {"kind": "keycloak_denies", "scope": "decision:make"},
        {"kind": "api_denies", "text": "DENIED: case_outside_delegation"},
        {"kind": "result", "tool": "add_note"},
    ]
    demo.expected(
        "scenario 2",
        [
            ("keycloak_denies", "decision:make"),
            ("api_denies", "case_outside_delegation"),
            ("result", "add_note"),
        ],
    )
    assert demo.EVENTS == []


def test_mismatch_late_demo_failures() -> None:
    """Een toegestane actie waar een weigering hoorde, stopt de demo."""
    demo.EVENTS[:] = [{"kind": "result", "tool": "read_case", "text": "2026-0157"}]
    with pytest.raises(demo.DemoMismatch, match="case_outside_delegation"):
        demo.expected("scenario 2", [("api_denies", "case_outside_delegation")])


def test_wrong_order_late_demo_failures() -> None:
    demo.EVENTS[:] = [
        {"kind": "result", "tool": "add_note"},
        {"kind": "keycloak_denies", "scope": "decision:make"},
    ]
    with pytest.raises(demo.DemoMismatch):
        demo.expected(
            "scenario 2",
            [("keycloak_denies", "decision:make"), ("result", "add_note")],
        )


def test_forbidden_event_late_demo_failures() -> None:
    """De vrager in scenario 4b mag niets schrijven, ook niet naast de verwachte vraag."""
    demo.EVENTS[:] = [
        {"kind": "result", "tool": "read_case"},
        {"kind": "call", "tool": "add_note", "arguments": {"case_id": "2026-0162"}},
        {"kind": "reply", "text": "2026-0161"},
    ]
    with pytest.raises(demo.DemoMismatch, match="hoort hier niet"):
        demo.expected(
            "scenario 4b",
            [("result", "read_case"), ("reply", "2026-0161")],
            forbidden=(("call", "add_note"),),
        )


def _trail(*entries: tuple[str, str, str]) -> list[dict[str, str]]:
    chain = {"agent": "policy_checker", "user": "sanne", "via": "case_assistant"}
    return [
        {"tool": tool, "case_id": case_id, "decision": decision, **chain}
        for tool, case_id, decision in entries
    ]


EXPECTED = (("read_case", "2026-0171", "allowed"), ("read_case", "2026-0157", "denied"))


def test_checker_trail_as_designed() -> None:
    demo._verify_checker_trail([{"decision": "delegation_granted"}, *_trail(*EXPECTED)])


@pytest.mark.parametrize(
    "records",
    [
        [],
        _trail(EXPECTED[0]),
        _trail(EXPECTED[0], ("read_case", "2026-0157", "allowed")),
        _trail(*EXPECTED, ("add_note", "2026-0171", "allowed")),
        [{**r, "via": "other"} for r in _trail(*EXPECTED)],
    ],
)
def test_deviating_checker_trail_fails_the_demo(records: list[dict[str, str]]) -> None:
    with pytest.raises(demo.DemoMismatch, match="onverwacht spoor"):
        demo._verify_checker_trail(records)
