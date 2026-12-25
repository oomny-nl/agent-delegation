"""Rechten van de medewerker zelf: caseload en rol."""

from __future__ import annotations

import pytest

from delegation.server.case_data import may_itself


@pytest.mark.parametrize(
    ("user", "operation", "case_id", "expected"),
    [
        ("sanne", "case:read", "2026-0142", None),
        ("sanne", "note:write", "2026-0143", None),
        ("sanne", "decision:make", "2026-0142", None),
        ("sanne", "note:write", "2026-0161", None),
        ("sanne", "note:write", "2026-0162", None),
        ("sanne", "case:read", "2026-0171", None),
        ("sanne", "case:read", "2026-0201", "case_id_not_in_caseload_caseworker"),
        ("bram", "case:read", "2026-0142", None),
        ("bram", "note:write", "2026-0142", "caseworker_may_dit_itself_not"),
        ("bram", "case:read", "2026-0157", "case_id_not_in_caseload_caseworker"),
        ("unknown", "case:read", "2026-0142", "caseworker_unknown_in_vakapplicatie"),
        ("sanne", "case:read", "9999-9999", "case_id_exists_not"),
    ],
)
def test_may_itself(user: str, operation: str, case_id: str, expected: str | None) -> None:
    assert may_itself(user, operation, case_id) == expected
