"""SQLite storage of the API: delegation registry, single use, notes, decisions and audit.

Admitting a tool action (delegation check plus reservation of the token `jti`) happens in one
`BEGIN IMMEDIATE` transaction. Revocation writes in a transaction of its own. A revocation that
commits before the admission blocks the action; an admitted action completes.

The audit log is a hash chain: every record holds the hash of the previous one. Changing or omitting
a record breaks the chain. That is tamper-evident, not tamper-proof: whoever can rewrite the whole
file can also recompute the chain. In production the log belongs in WORM storage.

An audit record is appended to the chain in one `BEGIN IMMEDIATE` transaction (read the previous
hash, add the record), also from a second connection or process. Registering and revoking a
delegation, a note and a decision write their audit record in the same transaction as the change:
there is no change without a record and no `allowed` without a change. The anchor follows after the
commit; if that write fails, the last record is not anchored and verification rejects the log. If
two connections write at the same time, the order of the anchor lines can differ from that of the
records (first 2, then 1); verification therefore uses the highest anchored number, not the last
line.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import sqlite3
import threading
import time
import uuid
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS delegations (
    id TEXT PRIMARY KEY, caseworker TEXT NOT NULL, user TEXT NOT NULL, name TEXT,
    agent TEXT NOT NULL, case_id TEXT NOT NULL, sid TEXT NOT NULL UNIQUE,
    granted_at REAL NOT NULL, valid_from INTEGER NOT NULL,
    status TEXT NOT NULL, revoked_at REAL
);
CREATE TABLE IF NOT EXISTS handover_permissions (
    delegation TEXT PRIMARY KEY, agent TEXT NOT NULL, granted_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS handovers (
    id TEXT PRIMARY KEY, delegation TEXT NOT NULL, from_agent TEXT NOT NULL,
    to_agent TEXT NOT NULL, case_id TEXT NOT NULL, token_jti TEXT NOT NULL,
    created_at REAL NOT NULL, expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS used_tokens (
    iss TEXT NOT NULL, jti TEXT NOT NULL, keep_until INTEGER NOT NULL, PRIMARY KEY (iss, jti)
);
CREATE TABLE IF NOT EXISTS used_dpop_proofs (
    jkt TEXT NOT NULL, jti TEXT NOT NULL, keep_until INTEGER NOT NULL, PRIMARY KEY (jkt, jti)
);
CREATE TABLE IF NOT EXISTS notes (
    number INTEGER PRIMARY KEY, case_id TEXT, text TEXT, on_behalf_of TEXT, by TEXT, timestamp TEXT
);
CREATE TABLE IF NOT EXISTS decisions (
    number INTEGER PRIMARY KEY, case_id TEXT, outcome TEXT, by TEXT, timestamp TEXT
);
CREATE TABLE IF NOT EXISTS audit (
    number INTEGER PRIMARY KEY, record TEXT NOT NULL, previous TEXT NOT NULL, hash TEXT NOT NULL
);
"""

GENESIS = "0" * 64
log = logging.getLogger("audit")


def now_iso() -> str:
    """Current time as ISO 8601 in UTC, in milliseconds."""
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def chain_hash(previous: str, record: dict[str, Any]) -> str:
    """Hash of an audit record, chained to the previous hash."""
    canonical = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((previous + canonical).encode()).hexdigest()


class HistoryChanged(ValueError):
    """The delegation history changed between the session check and the registration."""


@dataclass(frozen=True)
class Admission:
    """Outcome of the delegation check for one tool action."""

    allowed: bool
    reason: str
    delegation_id: str | None = None


@dataclass(frozen=True)
class Handover:
    """A subtask the first agent gave to the second agent under a delegation."""

    id: str
    delegation_id: str
    from_agent: str
    to_agent: str
    case_id: str
    expires_at: int


class Storage:
    """Thread-safe access to the SQLite database of the API."""

    def __init__(self, path: Path, max_skew: int, anchor: Path | None = None) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._anchor = anchor
        if anchor is not None:
            anchor.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        # One connection for all threads: every access, reads included, goes through this lock.
        self._lock = threading.RLock()
        self.max_skew = max_skew

    def _read(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        """Read query under the lock (several threads share the connection)."""
        with self._lock:
            return self._db.execute(sql, params).fetchall()

    @contextmanager
    def _transaction(self) -> Generator[None]:
        """Write transaction under the lock; any exception rolls everything back.

        A failed COMMIT (for example `database is locked`) rolls back too: SQLite then leaves the
        transaction open, and without ROLLBACK every next request on this connection would fail.
        The original error propagates to the caller.
        """
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._db.execute("COMMIT")
            except BaseException as error:
                if self._db.in_transaction:
                    try:
                        self._db.execute("ROLLBACK")
                    except sqlite3.Error as rollback_error:
                        error.add_note(f"ROLLBACK after this error failed too: {rollback_error}")
                raise

    # Delegations ------------------------------------------------------------------------------

    def register_delegation(
        self,
        details: dict[str, str],
        checked_sessions: set[str],
        audit: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Register a delegation, with its audit record in the same transaction.

        Args:
            details: `caseworker` (sub), `user`, `name`, `agent`, `case_id` and `sid`.
            checked_sessions: The sessions of earlier delegations that the caller just verified as
                ended at Keycloak. If the history in the transaction differs, `HistoryChanged`
                follows: the check was no longer current.
            audit: Audit record for the registration; the delegation id is added.

        Returns:
            The registered delegation.

        Raises:
            ValueError: If a delegation was already registered from this Keycloak session, or if
                this caseworker and agent still have an active delegation (revoke that first).
        """
        granted = time.time()
        delegation = {
            "id": str(uuid.uuid4()),
            **details,
            "granted_at": granted,
            "valid_from": math.floor(granted) + 1 + self.max_skew,
            "status": "active",
        }
        with self._lock:
            with self._transaction():
                if self._db.execute(
                    "SELECT 1 FROM delegations WHERE sid = ?", (details["sid"],)
                ).fetchone():
                    raise ValueError("this session already granted a delegation; sign in again")
                if self._db.execute(
                    "SELECT 1 FROM delegations "
                    "WHERE caseworker = ? AND agent = ? AND status = 'active'",
                    (details["caseworker"], details["agent"]),
                ).fetchone():
                    raise ValueError("there is still an active delegation; revoke it first")
                current = {
                    r["sid"]
                    for r in self._db.execute(
                        "SELECT sid FROM delegations WHERE caseworker = ? AND agent = ?",
                        (details["caseworker"], details["agent"]),
                    )
                }
                if current != checked_sessions:
                    raise HistoryChanged("delegation history changed during the session check")
                self._db.execute(
                    "INSERT INTO delegations (id, caseworker, user, name, agent, case_id, sid, "
                    "granted_at, valid_from, status) VALUES (:id, :caseworker, :user, "
                    ":name, :agent, :case_id, :sid, :granted_at, :valid_from, :status)",
                    delegation,
                )
                record = None
                if audit is not None:
                    record = self._write_audit({**audit, "delegation": delegation["id"]})
            if record is not None:
                self._anchor_record(record["number"], record["hash"])
        return delegation

    def revoke(
        self, delegation_id: str, caseworker: str, audit: dict[str, Any] | None = None
    ) -> bool:
        """Revoke an active delegation; only the owner (sub) may do that.

        Args:
            delegation_id: Id of the delegation.
            caseworker: `sub` of the requester; must be the owner.
            audit: Audit record for the revocation, written in the same transaction.

        Returns:
            True if an active delegation of this caseworker was revoked.
        """
        with self._lock:
            with self._transaction():
                cursor = self._db.execute(
                    "UPDATE delegations SET status = 'revoked', revoked_at = ? "
                    "WHERE id = ? AND caseworker = ? AND status = 'active'",
                    (time.time(), delegation_id, caseworker),
                )
                revoked = cursor.rowcount == 1
                record = None
                if revoked and audit is not None:
                    record = self._write_audit({**audit, "delegation": delegation_id})
            if record is not None:
                self._anchor_record(record["number"], record["hash"])
        return revoked

    def previous_sessions(self, caseworker: str, agent: str) -> set[str]:
        """Keycloak sessions (sid) of all earlier delegations of this caseworker and agent."""
        rows = self._read(
            "SELECT sid FROM delegations WHERE caseworker = ? AND agent = ?", (caseworker, agent)
        )
        return {r["sid"] for r in rows}

    def delegations(self) -> list[dict[str, Any]]:
        """All delegations, newest first."""
        rows = self._read("SELECT * FROM delegations ORDER BY granted_at DESC")
        return [dict(r) for r in rows]

    # Handover to a second agent ---------------------------------------------------------------

    def permit_handover(
        self, delegation_id: str, claims: dict[str, Any], agent: str, audit: dict[str, Any]
    ) -> str | None:
        """Record that the caseworker permits handing over to this one agent.

        Without this record it is not allowed. Caseworker, session and case from her token must
        match the active delegation: permission for another case does not count here.

        Args:
            delegation_id: The delegation within which handing over is allowed.
            claims: Checked claims of the caseworker token (`sub`, `sid` and `task`).
            agent: clientId of the second agent.
            audit: Audit record, written in the same transaction.

        Returns:
            None if it was recorded, otherwise the reason for refusal.
        """
        with self._lock:
            with self._transaction():
                row = self._db.execute(
                    "SELECT 1 FROM delegations WHERE id = ? AND caseworker = ? AND sid = ? "
                    "AND case_id = ? AND status = 'active'",
                    (delegation_id, claims["sub"], claims.get("sid"), claims.get("task")),
                ).fetchone()
                if row is None:
                    return "no active delegation of this caseworker, session and task"
                self._db.execute(
                    "INSERT OR REPLACE INTO handover_permissions (delegation, agent, granted_at) "
                    "VALUES (?, ?, ?)",
                    (delegation_id, agent, time.time()),
                )
                record = self._write_audit({**audit, "delegation": delegation_id})
            self._anchor_record(record["number"], record["hash"])
        return None

    def register_handover(
        self, delegation_id: str, claims: dict[str, Any], case_id: str, audit: dict[str, Any]
    ) -> Handover | None:
        """Record that the first agent gives this case to the permitted second agent.

        The second agent comes from the caseworker's permission, never from the request. The subtask
        expires with the token the first agent used to register it.

        Returns:
            The subtask, or None if the caseworker did not permit handing over (then no audit
            record follows; the caller writes it with the reason).
        """
        with self._lock:
            with self._transaction():
                row = self._db.execute(
                    "SELECT agent FROM handover_permissions WHERE delegation = ?", (delegation_id,)
                ).fetchone()
                if row is None:
                    return None
                handover = Handover(
                    str(uuid.uuid4()),
                    delegation_id,
                    claims["act"]["client_id"],
                    row["agent"],
                    case_id,
                    int(claims["exp"]),
                )
                self._db.execute(
                    "INSERT INTO handovers (id, delegation, from_agent, to_agent, case_id, "
                    "token_jti, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        handover.id,
                        delegation_id,
                        handover.from_agent,
                        handover.to_agent,
                        case_id,
                        claims["jti"],
                        time.time(),
                        handover.expires_at,
                    ),
                )
                record = self._write_audit(
                    {**audit, "handover": handover.id, "to_agent": handover.to_agent}
                )
            self._anchor_record(record["number"], record["hash"])
        return handover

    def latest_handover(self, sub: str, agent: str) -> Handover | None:
        """The latest subtask this agent received on behalf of this caseworker."""
        rows = self._read(
            "SELECT h.* FROM handovers h JOIN delegations d ON d.id = h.delegation "
            "WHERE d.caseworker = ? AND h.to_agent = ? ORDER BY h.created_at DESC LIMIT 1",
            (sub, agent),
        )
        if not rows:
            return None
        r = rows[0]
        return Handover(
            r["id"], r["delegation"], r["from_agent"], r["to_agent"], r["case_id"], r["expires_at"]
        )

    # Admission --------------------------------------------------------------------------------

    def _delegation_check(self, claims: dict[str, Any], case_id: str) -> Admission:
        row = self._db.execute(
            "SELECT * FROM delegations WHERE caseworker = ? AND agent = ? "
            "ORDER BY granted_at DESC LIMIT 1",
            (claims["sub"], claims["act"]["client_id"]),
        ).fetchone()
        if row is None:
            return Admission(False, "no_delegation")
        if row["status"] != "active":
            return Admission(False, f"delegation_{row['status']}", row["id"])
        # iat has one-second resolution. Before the second of registration: an earlier delegation.
        # From that second until valid_from: fail closed, not valid yet.
        if claims["iat"] < math.floor(row["granted_at"]):
            return Admission(False, "token_from_earlier_delegation", row["id"])
        if claims["iat"] < row["valid_from"]:
            return Admission(False, "delegation_not_yet_valid", row["id"])
        if case_id != row["case_id"]:
            return Admission(False, "case_outside_delegation", row["id"])
        return Admission(True, "within_delegation", row["id"])

    def _handover_check(
        self, claims: dict[str, Any], case_id: str, handover: Handover, chain_active: bool
    ) -> Admission:
        """The caseworker's delegation first, then the subtask itself."""
        row = self._db.execute(
            "SELECT * FROM delegations WHERE id = ? AND caseworker = ?",
            (handover.delegation_id, claims["sub"]),
        ).fetchone()
        if row is None:
            return Admission(False, "no_delegation")
        checks = (
            (row["status"] != "active", f"delegation_{row['status']}"),
            (claims["iat"] < row["valid_from"], "token_from_earlier_delegation"),
            (handover.expires_at <= time.time(), "handover_expired"),
            (not chain_active, "handing_over_agent_not_active"),
            (case_id != handover.case_id, "case_outside_handover"),
        )
        failed = next((reason for wrong, reason in checks if wrong), None)
        return Admission(failed is None, failed or "within_handover", row["id"])

    def active_delegation(self, sub: str, agent: str) -> str | None:
        """Id of the active delegation of this caseworker and agent, for the audit record."""
        rows = self._read(
            "SELECT id FROM delegations WHERE caseworker = ? AND agent = ? AND status = 'active'",
            (sub, agent),
        )
        return rows[0]["id"] if rows else None

    def user_for_sub(self, sub: str) -> str | None:
        """Username for a `sub`, known from a delegation granted earlier."""
        rows = self._read("SELECT user FROM delegations WHERE caseworker = ? LIMIT 1", (sub,))
        return rows[0]["user"] if rows else None

    def user_of(self, delegation_id: str) -> str:
        """Username of the caseworker of a delegation."""
        return self._read("SELECT user FROM delegations WHERE id = ?", (delegation_id,))[0]["user"]

    def admit(self, claims: dict[str, Any], case_id: str) -> Admission:
        """Delegation check and single-use reservation of the token in one transaction.

        Args:
            claims: Validated claims of the delegated token.
            case_id: Case the tool action works on.

        Returns:
            The admission; with a reason if refused.
        """
        return self._admit(claims, lambda: self._delegation_check(claims, case_id))

    def admit_handover(
        self, claims: dict[str, Any], case_id: str, handover: Handover, chain_active: bool
    ) -> Admission:
        """Admission of the second agent: delegation, subtask and token in one transaction.

        Args:
            claims: Validated claims of the second agent's token.
            case_id: Case the tool action works on.
            handover: The subtask under which the second agent acts.
            chain_active: Whether Keycloak still considers the token active that the first agent
                registered the subtask with; after a kill switch on the first agent it does not.
        """
        return self._admit(
            claims, lambda: self._handover_check(claims, case_id, handover, chain_active)
        )

    def _admit(self, claims: dict[str, Any], check: Callable[[], Admission]) -> Admission:
        """Run the check and, if admitted, reserve the token, in one transaction."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                decision = check()
                if decision.allowed:
                    self._db.execute(
                        "INSERT INTO used_tokens (iss, jti, keep_until) VALUES (?, ?, ?)",
                        (claims["iss"], claims["jti"], claims["exp"] + 30),
                    )
                self._db.execute("COMMIT")
            except sqlite3.IntegrityError:
                self._db.execute("ROLLBACK")
                return Admission(False, "token_already_used", decision.delegation_id)
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        return decision

    def reserve_token(self, claims: dict[str, Any]) -> bool:
        """Reserve a token without a delegation check; False if it was already used.

        For the second agent: it receives the token but has no delegation registry.
        """
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO used_tokens (iss, jti, keep_until) VALUES (?, ?, ?)",
                    (claims["iss"], claims["jti"], claims["exp"] + 30),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    def reserve_dpop_proof(self, jkt: str, jti: str, keep_until: int) -> bool:
        """Reserve a DPoP proof jti; False if the proof was used before."""
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO used_dpop_proofs (jkt, jti, keep_until) VALUES (?, ?, ?)",
                    (jkt, jti, keep_until),
                )
            except sqlite3.IntegrityError:
                return False
            now = int(time.time())
            self._db.execute("DELETE FROM used_dpop_proofs WHERE keep_until < ?", (now,))
            self._db.execute("DELETE FROM used_tokens WHERE keep_until < ?", (now,))
        return True

    # Data -------------------------------------------------------------------------------------

    def _insert_with_audit(
        self, sql: str, params: tuple[Any, ...], audit: dict[str, Any] | None, field_name: str
    ) -> int:
        """Insert plus audit record (with the new number in `field_name`) in one transaction."""
        with self._lock:
            with self._transaction():
                number = int(self._db.execute(sql, params).lastrowid or 0)
                record = (
                    self._write_audit({**audit, field_name: number}) if audit is not None else None
                )
            if record is not None:
                self._anchor_record(record["number"], record["hash"])
        return number

    def add_note(
        self,
        case_id: str,
        text: str,
        on_behalf_of: str,
        by: str,
        audit: dict[str, Any] | None = None,
    ) -> int:
        """Store a note, with the audit record of the admission in the same transaction.

        Returns:
            The note number; the audit record gets it as `note`.
        """
        return self._insert_with_audit(
            "INSERT INTO notes (case_id, text, on_behalf_of, by, timestamp) VALUES (?, ?, ?, ?, ?)",
            (case_id, text, on_behalf_of, by, now_iso()),
            audit,
            "note",
        )

    def notes(self, case_id: str) -> list[dict[str, Any]]:
        """Notes on a case."""
        rows = self._read("SELECT * FROM notes WHERE case_id = ? ORDER BY number", (case_id,))
        return [dict(r) for r in rows]

    def record_decision(
        self, case_id: str, outcome: str, by: str, audit: dict[str, Any] | None = None
    ) -> int:
        """Record a decision by the caseworker herself, with its audit record in one transaction.

        Returns:
            The decision number; the audit record gets it as `decision_id`.
        """
        return self._insert_with_audit(
            "INSERT INTO decisions (case_id, outcome, by, timestamp) VALUES (?, ?, ?, ?)",
            (case_id, outcome, by, now_iso()),
            audit,
            "decision_id",
        )

    # Audit ------------------------------------------------------------------------------------

    def audit(self, record: dict[str, Any]) -> dict[str, Any]:
        """Append a record to the hash chain, in a transaction of its own.

        Returns:
            The record with `number`, `previous` and `hash`.
        """
        with self._lock:
            with self._transaction():
                written = self._write_audit(record)
            self._anchor_record(written["number"], written["hash"])
        return written

    def _write_audit(self, record: dict[str, Any]) -> dict[str, Any]:
        """Append a record to the chain; only within an open `_transaction`."""
        record = {"timestamp": now_iso(), **record}
        last = self._db.execute("SELECT hash FROM audit ORDER BY number DESC LIMIT 1").fetchone()
        previous = last["hash"] if last else GENESIS
        h = chain_hash(previous, record)
        cursor = self._db.execute(
            "INSERT INTO audit (record, previous, hash) VALUES (?, ?, ?)",
            (json.dumps(record, ensure_ascii=False, sort_keys=True), previous, h),
        )
        return {"number": int(cursor.lastrowid or 0), **record, "previous": previous, "hash": h}

    def _anchor_record(self, number: int, h: str) -> None:
        """Write the chain head to a separate file (own volume) and to the log."""
        log.info("audit anchor %d %s", number, h)
        if self._anchor is None:
            return
        with self._anchor.open("a", encoding="utf-8") as file:
            file.write(f"{number} {h}\n")
            file.flush()
            os.fsync(file.fileno())

    def audit_log(self) -> list[dict[str, Any]]:
        """The full audit log in order."""
        rows = self._read("SELECT * FROM audit ORDER BY number")
        return [
            {
                "number": r["number"],
                **json.loads(r["record"]),
                "previous": r["previous"],
                "hash": r["hash"],
            }
            for r in rows
        ]


def read_anchor(path: Path) -> list[tuple[int, str]] | None:
    """Anchor lines (number, hash) from the anchor file; None if the file is missing."""
    if not path.exists():
        return None
    lines = []
    for line in path.read_text(encoding="utf-8").splitlines():
        number, h = line.split()
        lines.append((int(number), h))
    return lines


def verify_against_anchor(
    records: list[dict[str, Any]], anchor: list[tuple[int, str]] | None
) -> tuple[bool, str]:
    """Verify chain and anchor: also catches omitted records at the end and an emptied table.

    An audit log without an anchor (or with an empty one) is no evidence and is rejected; only an
    empty environment without records and without an anchor counts as intact.

    Returns:
        (True, "intact") or (False, reason).
    """
    if not records and not anchor:
        return True, "intact"
    if not anchor:
        return False, "anchor missing or empty; the log cannot be verified"
    intact, error = verify_chain(records)
    if not intact:
        return False, f"chain broken at record {error}"
    return _compare_anchor(records, anchor)


def _compare_anchor(
    records: list[dict[str, Any]], anchor: list[tuple[int, str]]
) -> tuple[bool, str]:
    hashes = {r["number"]: r["hash"] for r in records}
    for number, h in anchor:
        if number not in hashes:
            return False, f"record {number} is in the anchor but missing from the log"
        if hashes[number] != h:
            return False, f"record {number} differs from the anchor"
    if anchor and records and records[-1]["number"] != max(number for number, _ in anchor):
        return False, "log and anchor do not end at the same record"
    return True, "intact"


def verify_chain(records: list[dict[str, Any]]) -> tuple[bool, int | None]:
    """Verify the hash chain of an audit log.

    Returns:
        (True, None) if the chain is intact, otherwise (False, number of the first bad record).
    """
    previous = GENESIS
    for record in records:
        content = {k: v for k, v in record.items() if k not in ("number", "previous", "hash")}
        if record["previous"] != previous or chain_hash(previous, content) != record["hash"]:
            return False, record["number"]
        previous = record["hash"]
    return True, None
