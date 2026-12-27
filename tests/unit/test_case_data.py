"""Permissions of the caseworker herself: caseload and role."""

from __future__ import annotations

import pytest

from delegation.server.case_data import caseworker_denial


@pytest.mark.parametrize(
    ("user", "operation", "case_id", "expected"),
    [
        ("sanne", "case:read", "2026-0142", None),
        ("sanne", "note:write", "2026-0143", None),
        ("sanne", "decision:make", "2026-0142", None),
        ("sanne", "note:write", "2026-0161", None),
        ("sanne", "note:write", "2026-0162", None),
        ("sanne", "case:read", "2026-0171", None),
        ("sanne", "case:read", "2026-0201", "case_not_in_caseload"),
        ("bram", "case:read", "2026-0142", None),
        ("bram", "note:write", "2026-0142", "caseworker_lacks_permission"),
        ("bram", "case:read", "2026-0157", "case_not_in_caseload"),
        ("unknown", "case:read", "2026-0142", "caseworker_unknown_in_case_system"),
        ("sanne", "case:read", "9999-9999", "case_not_found"),
    ],
)
def test_caseworker_denial(user: str, operation: str, case_id: str, expected: str | None) -> None:
    assert caseworker_denial(user, operation, case_id) == expected
