"""Mandaatregister, binding aan de uitgiftetijd, eenmalig gebruik en auditketen."""

from __future__ import annotations

import json
import math
import sqlite3
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

from delegation.server.storage import (
    HistoryChanged,
    Storage,
    read_anchor,
    verify_against_anchor,
    verify_chain,
)

ISS = "http://keycloak:8080/realms/lindevoort"


@pytest.fixture
def storage(tmp_path: Path) -> Storage:
    return Storage(tmp_path / "delegation.db", max_skew=2)


def delegation(
    storage: Storage, case_id: str = "2026-0142", sid: str | None = None
) -> dict[str, Any]:
    checked = storage.previous_sessions("sub-sanne", "case_assistant")
    return storage.register_item_delegation(
        {
            "caseworker": "sub-sanne",
            "user": "sanne",
            "name": "Sanne de Vries",
            "agent": "case_assistant",
            "case_id": case_id,
            "sid": sid or str(uuid.uuid4()),
        },
        checked,
    )


def claims(iat: float, jti: str | None = None) -> dict[str, Any]:
    return {
        "iss": ISS,
        "sub": "sub-sanne",
        "act": {"client_id": "case_assistant"},
        "iat": int(iat),
        "exp": int(iat) + 60,
        "jti": jti or str(uuid.uuid4()),
    }


def test_valid_from_lies_strict_after_registration(storage: Storage) -> None:
    m = delegation(storage)
    assert m["valid_from"] == math.floor(m["granted_at"]) + 1 + 2


def test_allowed_within_delegation(storage: Storage) -> None:
    m = delegation(storage)
    decision = storage.admit(claims(m["valid_from"]), "2026-0142")
    assert (decision.allowed, decision.reason) == (True, "within_delegation")


def test_token_out_same_second_as_registration(storage: Storage) -> None:
    m = delegation(storage)
    decision = storage.admit(claims(math.floor(m["granted_at"])), "2026-0142")
    assert decision.reason == "delegation_still_not_valid"


def test_case_id_outside_delegation(storage: Storage) -> None:
    m = delegation(storage)
    assert storage.admit(claims(m["valid_from"]), "2026-0157").reason == "case_outside_delegation"


def test_token_single_use(storage: Storage) -> None:
    m = delegation(storage)
    c = claims(m["valid_from"])
    assert storage.admit(c, "2026-0142").allowed
    assert storage.admit(c, "2026-0142").reason == "token_already_used"


def test_denied_token_becomes_not_consumes(storage: Storage) -> None:
    m = delegation(storage)
    c = claims(m["valid_from"])
    assert not storage.admit(c, "2026-0157").allowed
    assert storage.admit(c, "2026-0142").allowed


def test_revocation_works_before_al_issued_tokens(storage: Storage) -> None:
    m = delegation(storage)
    before = [claims(m["valid_from"]) for _ in range(2)]
    assert storage.revoke(m["id"], "sub-sanne")
    assert [storage.admit(c, "2026-0142").reason for c in before] == ["delegation_revoked"] * 2


def test_only_owner_revokes_in(storage: Storage) -> None:
    m = delegation(storage)
    assert not storage.revoke(m["id"], "sub-iemand-otherwise")


def test_change_trial_old_token_gets_no_new_delegation(storage: Storage) -> None:
    a = delegation(storage, "2026-0142")
    token_a = claims(a["valid_from"])
    storage.revoke(a["id"], "sub-sanne")
    time.sleep(max(0.0, a["valid_from"] - time.time()) + 1.1)
    delegation(storage, "2026-0157")
    decision = storage.admit(token_a, "2026-0157")
    assert (decision.allowed, decision.reason) == (False, "token_out_earlier_delegation")


def test_no_second_active_delegation(storage: Storage) -> None:
    """Vervangen gaat alleen via intrekken; zo kan de werkplek de oude sessie eerst afsluiten."""
    a = delegation(storage)
    with pytest.raises(ValueError, match="actief mandaat"):
        delegation(storage, "2026-0143")
    storage.revoke(a["id"], "sub-sanne")
    assert delegation(storage, "2026-0143")["status"] == "active"


def test_previous_sessions(storage: Storage) -> None:
    a = delegation(storage, sid="session-a")
    storage.revoke(a["id"], "sub-sanne")
    delegation(storage, "2026-0143", sid="session-b")
    assert storage.previous_sessions("sub-sanne", "case_assistant") == {"session-a", "session-b"}


def test_one_delegation_per_session(storage: Storage) -> None:
    delegation(storage, sid="session-1")
    with pytest.raises(ValueError, match="sessie"):
        delegation(storage, "2026-0143", sid="session-1")


def test_no_delegation(storage: Storage) -> None:
    assert storage.admit(claims(time.time()), "2026-0142").reason == "no_delegation"


def test_concurrent_usage_of_one_token(storage: Storage) -> None:
    m = delegation(storage)
    c = claims(m["valid_from"])
    start = threading.Barrier(16)

    def attempt(_: int) -> str:
        start.wait()
        return storage.admit(c, "2026-0142").reason

    # map() geeft elke uitzondering in een draad door; zo telt een gecrashte poging niet stil mee.
    with ThreadPoolExecutor(16) as pool:
        reasons = list(pool.map(attempt, range(16)))
    assert sorted(reasons) == ["token_already_used"] * 15 + ["within_delegation"]


def test_registration_and_revocation_write_their_audit_along(tmp_path: Path) -> None:
    storage = _with_anchor(tmp_path)
    case_data = {
        "caseworker": "sub-sanne",
        "user": "sanne",
        "name": "",
        "agent": "case_assistant",
        "case_id": "2026-0142",
        "sid": "session-1",
    }
    m = storage.register_item_delegation(case_data, set(), audit={"decision": "delegation_granted"})
    assert storage.revoke(m["id"], "sub-sanne", audit={"decision": "delegation_revoked"})
    assert not storage.revoke(m["id"], "sub-sanne", audit={"decision": "delegation_revoked"})
    records = storage.auditlog()
    assert [(r["decision"], r["delegation"]) for r in records] == [
        ("delegation_granted", m["id"]),
        ("delegation_revoked", m["id"]),
    ]
    assert verify_against_anchor(records, read_anchor(tmp_path / "anchor" / "anchor.log")) == (
        True,
        "intact",
    )


def test_failed_auditrecord_runs_the_registration_back(storage: Storage) -> None:
    case_data = {
        "caseworker": "sub-sanne",
        "user": "sanne",
        "name": "",
        "agent": "case_assistant",
        "case_id": "2026-0142",
        "sid": "session-1",
    }
    with pytest.raises(TypeError):
        storage.register_item_delegation(
            case_data, set(), audit={"not_value-serialiseerbaar": object()}
        )
    assert storage.delegations() == []
    assert storage.auditlog() == []


def test_note_and_decision_write_their_audit_along(storage: Storage) -> None:
    number = storage.add_note_to("2026-0142", "t", "sanne", "agent", audit={"decision": "ja"})
    decision = storage.record_decision_fixed(
        "2026-0142", "granted", "sanne", audit={"decision": "ja"}
    )
    assert [(r.get("note"), r.get("decision_id")) for r in storage.auditlog()] == [
        (number, None),
        (None, decision),
    ]


def test_failed_change_late_no_allowed_behind(storage: Storage) -> None:
    storage._db.execute("DROP TABLE decisions")
    with pytest.raises(sqlite3.OperationalError):
        storage.record_decision_fixed("2026-0142", "granted", "sanne", audit={"decision": "ja"})
    assert storage.auditlog() == []


def test_failed_auditrecord_runs_the_note_back(storage: Storage) -> None:
    with pytest.raises(TypeError):
        storage.add_note_to("2026-0142", "t", "sanne", "agent", audit={"x": object()})
    assert storage.notes("2026-0142") == []
    assert storage.auditlog() == []


def test_audit_chain_remains_whole_at_two_connections(tmp_path: Path) -> None:
    """Twee processen op één database: BEGIN IMMEDIATE voorkomt een vertakte keten.

    Beide schrijven naar hetzelfde anker. De volgorde van de ankerregels kan dan afwijken van die
    van de records; keten en anker moeten toch intact zijn.
    """
    anchor = tmp_path / "anchor" / "anchor.log"
    a, b = (Storage(tmp_path / "shared.db", 2, anchor) for _ in range(2))
    start = threading.Barrier(8)

    def write(i: int) -> None:
        start.wait()
        for j in range(25):
            (a if i % 2 else b).audit({"decision": "allowed", "i": i, "j": j})

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(write, range(8)))
    records = a.auditlog()
    rules = read_anchor(anchor)
    assert len(records) == 200
    assert rules is not None
    assert sorted(number for number, _ in rules) == list(range(1, 201))
    assert verify_against_anchor(records, rules) == (True, "intact")


def test_anchor_in_different_order_is_intact(tmp_path: Path) -> None:
    storage = _with_anchor(tmp_path)
    for i in range(2):
        storage.audit({"decision": "allowed", "i": i})
    records = storage.auditlog()
    flipped = [(r["number"], r["hash"]) for r in reversed(records)]
    assert verify_against_anchor(records, flipped) == (True, "intact")
    assert verify_against_anchor(records[:1], flipped)[0] is False


def test_failed_commit_late_the_connection_usable(tmp_path: Path) -> None:
    """Een lezer met een open transactie blokkeert COMMIT; daarna moet de opslag gewoon werken."""
    path = tmp_path / "m.db"
    storage = Storage(path, 2)
    storage._db.execute("PRAGMA busy_timeout = 100")
    reader = sqlite3.connect(path, isolation_level=None)
    reader.execute("BEGIN")
    reader.execute("SELECT * FROM audit").fetchall()
    with pytest.raises(sqlite3.OperationalError, match="locked"):
        storage.audit({"decision": "allowed", "attempt": 1})
    assert not storage._db.in_transaction
    reader.execute("ROLLBACK")
    reader.close()
    record = storage.audit({"decision": "allowed", "attempt": 2})
    assert [r["attempt"] for r in storage.auditlog()] == [2]
    assert record["number"] == 1


def test_dpop_evidence_single_use(storage: Storage) -> None:
    until = int(time.time()) + 60
    assert storage.dpop_evidence_single_use("jkt", "jti-1", until)
    assert not storage.dpop_evidence_single_use("jkt", "jti-1", until)


def _with_anchor(tmp_path: Path) -> Storage:
    return Storage(tmp_path / "db" / "m.db", 2, tmp_path / "anchor" / "anchor.log")


def test_anchor_catches_omitted_tail(tmp_path: Path) -> None:
    storage = _with_anchor(tmp_path)
    for i in range(4):
        storage.audit({"decision": "allowed", "i": i})
    records = storage.auditlog()
    anchor = read_anchor(tmp_path / "anchor" / "anchor.log")
    assert verify_against_anchor(records, anchor) == (True, "intact")
    assert verify_chain(records[:-1]) == (True, None), "zonder anker valt dit niet op"
    assert verify_against_anchor(records[:-1], anchor)[0] is False
    assert verify_against_anchor([], anchor)[0] is False


def test_anchor_catches_recomputed_chain(tmp_path: Path) -> None:
    storage = _with_anchor(tmp_path)
    for i in range(3):
        storage.audit({"decision": "allowed", "i": i})
    other = _with_anchor(tmp_path / "forged")
    for i in range(3):
        other.audit({"decision": "denied", "i": i})
    anchor = read_anchor(tmp_path / "anchor" / "anchor.log")
    assert verify_against_anchor(other.auditlog(), anchor)[0] is False


def test_audit_chain_intact_and_tampering_visible(storage: Storage, tmp_path: Path) -> None:
    for i in range(3):
        storage.audit({"decision": "allowed", "number_in_test": i})
    records = storage.auditlog()
    assert verify_chain(records) == (True, None)
    records[1]["decision"] = "denied"
    assert verify_chain(records) == (False, records[1]["number"])
    omitted = [records[0], records[2]]
    assert verify_chain(omitted)[0] is False
    assert json.dumps(records)  # records zijn serialiseerbaar voor export


def test_dpop_single_use_under_concurrent_read_and_write_operations(storage: Storage) -> None:
    """Regressie: lezen zonder slot liet een hergebruikt bewijs door en gaf InterfaceError."""
    delegation(storage)
    until = int(time.time()) + 60
    start = threading.Barrier(24)

    def evidence() -> bool:
        start.wait()
        return storage.dpop_evidence_single_use("jkt", "same", until)

    def read() -> None:
        start.wait()
        for _ in range(50):
            storage.user_before_sub("sub-sanne")
            storage.auditlog()

    with ThreadPoolExecutor(24) as pool:
        proofs = [pool.submit(evidence) for _ in range(12)]
        readers = [pool.submit(read) for _ in range(12)]
        outcomes = [f.result() for f in proofs]  # een fout in een draad faalt hier de test
        for f in readers:
            f.result()
    assert sorted(outcomes) == [False] * 11 + [True]


def test_registration_with_stale_session_check(storage: Storage) -> None:
    """Race: tussen sessiecontrole en registratie kwam er een mandaat bij; registratie stopt."""
    stale = storage.previous_sessions("sub-sanne", "case_assistant")
    a = delegation(storage, sid="session-a")
    storage.revoke(a["id"], "sub-sanne")
    case_data = {
        "caseworker": "sub-sanne",
        "user": "sanne",
        "name": "",
        "agent": "case_assistant",
        "case_id": "2026-0143",
        "sid": "session-b",
    }
    with pytest.raises(HistoryChanged):
        storage.register_item_delegation(case_data, stale)


def test_missing_of_empty_anchor_is_no_evidence(tmp_path: Path) -> None:
    storage = _with_anchor(tmp_path)
    storage.audit({"decision": "allowed"})
    records = storage.auditlog()
    assert verify_against_anchor(records, None)[0] is False
    assert verify_against_anchor(records, [])[0] is False
    assert verify_against_anchor([], None) == (True, "intact")
    assert read_anchor(tmp_path / "exists-not_value.log") is None
