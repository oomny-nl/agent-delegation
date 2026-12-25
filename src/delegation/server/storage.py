"""SQLite-opslag van de API: mandaatregister, eenmalig gebruik, notities, besluiten en audit.

Toelating van een toolactie (mandaatcontrole plus reservering van de token-`jti`) gebeurt in één
`BEGIN IMMEDIATE`-transactie. Intrekking schrijft in een eigen transactie. Een intrekking die vóór
de toelating commit, blokkeert de actie; een toegelaten actie voltooit.

Het auditlog is een hashketen: elk record bevat de hash van het vorige. Wijzigen of weglaten van
een record breekt de keten. Dat is tamper-evident, niet tamper-proof: wie het hele bestand kan
herschrijven, kan ook de keten herberekenen. In productie hoort het log in WORM-opslag.

Een auditrecord wordt in één `BEGIN IMMEDIATE`-transactie aan de keten gehangen (vorige hash lezen
en record toevoegen), ook vanuit een tweede verbinding of proces. Registratie en intrekking van een
mandaat, een notitie en een besluit schrijven hun auditrecord in dezelfde transactie als de
wijziging: er is geen wijziging zonder record en geen `toegestaan` zonder wijziging. Het anker
volgt na de commit; faalt dat schrijven, dan is het laatste record niet verankerd en keurt de
controle het log af. Schrijven twee verbindingen tegelijk, dan kan de volgorde van de ankerregels
afwijken van die van de records (eerst 2, dan 1); de controle gebruikt daarom het hoogste verankerde
nummer, niet de laatste regel.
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
CREATE TABLE IF NOT EXISTS tokengebruik (
    iss TEXT NOT NULL, jti TEXT NOT NULL, save_until INTEGER NOT NULL, PRIMARY KEY (iss, jti)
);
CREATE TABLE IF NOT EXISTS dpopbewijzen (
    jkt TEXT NOT NULL, jti TEXT NOT NULL, save_until INTEGER NOT NULL, PRIMARY KEY (jkt, jti)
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
    """Huidige tijd als ISO 8601 in UTC, op milliseconden."""
    return datetime.now(UTC).isoformat(timespec="milliseconds")


def chain_hash(previous: str, record: dict[str, Any]) -> str:
    """Hash van een auditrecord, gekoppeld aan de vorige hash."""
    canon = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256((previous + canon).encode()).hexdigest()


class HistoryChanged(ValueError):
    """De mandaathistorie veranderde tussen de sessiecontrole en de registratie."""


@dataclass(frozen=True)
class Admission:
    """Uitkomst van de mandaatcontrole voor één toolactie."""

    allowed: bool
    reason: str
    delegation_id: str | None = None


@dataclass(frozen=True)
class Handover:
    """Een deeltaak die de eerste agent onder een mandaat aan de tweede agent gaf."""

    id: str
    delegation_id: str
    from_agent: str
    to_agent: str
    case_id: str
    expires_at: int


class Storage:
    """Thread-veilige toegang tot de SQLite-database van de API."""

    def __init__(self, path: Path, max_skew: int, anchor: Path | None = None) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self._anchor = anchor
        if anchor is not None:
            anchor.parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(path, isolation_level=None, check_same_thread=False, timeout=10)
        self._db.row_factory = sqlite3.Row
        self._db.executescript(SCHEMA)
        # Eén verbinding voor alle threads: elke toegang, ook lezen, loopt via dit slot.
        self._slot = threading.RLock()
        self.max_skew = max_skew

    def _read(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        """Leesquery onder het slot (de verbinding wordt door meerdere threads gedeeld)."""
        with self._slot:
            return self._db.execute(sql, params).fetchall()

    @contextmanager
    def _transaction(self) -> Generator[None]:
        """Schrijftransactie onder het slot; bij een uitzondering wordt alles teruggedraaid.

        Ook een mislukte COMMIT (bijvoorbeeld `database is locked`) draait terug: SQLite laat de
        transactie dan open, en zonder ROLLBACK zou elk volgend verzoek op deze verbinding falen.
        De oorspronkelijke fout gaat door naar de aanroeper.
        """
        with self._slot:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield
                self._db.execute("COMMIT")
            except BaseException as error:
                if self._db.in_transaction:
                    try:
                        self._db.execute("ROLLBACK")
                    except sqlite3.Error as roll_back:
                        error.add_note(f"ROLLBACK na deze fout mislukte ook: {roll_back}")
                raise

    # Mandaten ---------------------------------------------------------------------------------

    def register_item_delegation(
        self,
        case_data: dict[str, str],
        checked_sessions: set[str],
        audit: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Registreer een mandaat, met zijn auditrecord in dezelfde transactie.

        Args:
            gegevens: `medewerker` (sub), `gebruiker`, `naam`, `agent`, `dossier` en `sid`.
            checked_sessions: De sessies van eerdere mandaten die de aanroeper zojuist bij
                Keycloak als beëindigd heeft gecontroleerd. Wijkt de historie in de transactie
                daarvan af, dan volgt `HistorieGewijzigd`: de controle was niet meer actueel.
            audit: Auditrecord voor de registratie; het mandaat-id wordt toegevoegd.

        Returns:
            Het geregistreerde mandaat.

        Raises:
            ValueError: Als er uit deze Keycloak-sessie al een mandaat is geregistreerd, of als er
                voor deze medewerker en agent nog een actief mandaat is (eerst intrekken).
        """
        granted = time.time()
        delegation = {
            "id": str(uuid.uuid4()),
            **case_data,
            "granted_at": granted,
            "valid_from": math.floor(granted) + 1 + self.max_skew,
            "status": "active",
        }
        with self._slot:
            with self._transaction():
                if self._db.execute(
                    "SELECT 1 FROM delegations WHERE sid = ?", (case_data["sid"],)
                ).fetchone():
                    raise ValueError("uit deze sessie is al een mandaat verleend; log opnieuw in")
                if self._db.execute(
                    "SELECT 1 FROM delegations "
                    "WHERE caseworker = ? AND agent = ? AND status = 'active'",
                    (case_data["caseworker"], case_data["agent"]),
                ).fetchone():
                    raise ValueError("er is nog een actief mandaat; trek dat eerst in")
                current = {
                    r["sid"]
                    for r in self._db.execute(
                        "SELECT sid FROM delegations WHERE caseworker = ? AND agent = ?",
                        (case_data["caseworker"], case_data["agent"]),
                    )
                }
                if current != checked_sessions:
                    raise HistoryChanged("mandaathistorie gewijzigd tijdens de sessiecontrole")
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
        """Trek een actief mandaat in; alleen de eigenaar (sub) mag dat.

        Args:
            delegation_id: Id van het mandaat.
            medewerker: `sub` van de aanvrager; moet de eigenaar zijn.
            audit: Auditrecord voor de intrekking, in dezelfde transactie geschreven.

        Returns:
            True als een actief mandaat van deze medewerker is ingetrokken.
        """
        with self._slot:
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
        """Keycloak-sessies (sid) van alle eerdere mandaten van deze medewerker en agent."""
        rows = self._read(
            "SELECT sid FROM delegations WHERE caseworker = ? AND agent = ?", (caseworker, agent)
        )
        return {r["sid"] for r in rows}

    def delegations(self) -> list[dict[str, Any]]:
        """Alle mandaten, nieuwste eerst."""
        rows = self._read("SELECT * FROM delegations ORDER BY granted_at DESC")
        return [dict(r) for r in rows]

    # Doorgeven aan een tweede agent ------------------------------------------------------------

    def permit_handover(
        self, delegation_id: str, claims: dict[str, Any], agent: str, audit: dict[str, Any]
    ) -> str | None:
        """Leg vast dat de medewerker doorgeven aan deze ene agent toestaat.

        Zonder deze regel mag het niet. Medewerker, sessie en dossier uit haar token moeten bij het
        actieve mandaat horen: toestemming voor een ander dossier telt hier niet.

        Args:
            delegation_id: Het mandaat waarbinnen doorgeven mag.
            claims: Gecontroleerde claims van het medewerkertoken (`sub`, `sid` en `task`).
            agent: clientId van de tweede agent.
            audit: Auditrecord, in dezelfde transactie geschreven.

        Returns:
            None als het is vastgelegd, anders de reden van weigering.
        """
        with self._slot:
            with self._transaction():
                row = self._db.execute(
                    "SELECT 1 FROM delegations WHERE id = ? AND caseworker = ? AND sid = ? "
                    "AND case_id = ? AND status = 'active'",
                    (delegation_id, claims["sub"], claims.get("sid"), claims.get("task")),
                ).fetchone()
                if row is None:
                    return "geen actief mandaat van deze medewerker, sessie en taak"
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
        """Leg vast dat de eerste agent dit dossier aan de toegestane tweede agent geeft.

        De tweede agent komt uit de toestemming van de medewerker, nooit uit het verzoek. De
        deeltaak loopt af met het token waarmee de eerste agent haar aanmeldt.

        Returns:
            De deeltaak, of None als de medewerker doorgeven niet heeft toegestaan (dan volgt geen
            auditrecord; dat schrijft de aanroeper met de reden).
        """
        with self._slot:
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
        """De laatste deeltaak die deze agent namens deze medewerker kreeg."""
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

    # Toelating --------------------------------------------------------------------------------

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
        # iat heeft secondenresolutie. Vóór de registratieseconde: een eerder mandaat.
        # Vanaf die seconde tot geldig_vanaf: fail closed, nog niet geldig.
        if claims["iat"] < math.floor(row["granted_at"]):
            return Admission(False, "token_out_earlier_delegation", row["id"])
        if claims["iat"] < row["valid_from"]:
            return Admission(False, "delegation_still_not_valid", row["id"])
        if case_id != row["case_id"]:
            return Admission(False, "case_outside_delegation", row["id"])
        return Admission(True, "within_delegation", row["id"])

    def _handover_check(
        self, claims: dict[str, Any], case_id: str, handover: Handover, chain_active: bool
    ) -> Admission:
        """Mandaat van de medewerker, daarna de deeltaak zelf."""
        row = self._db.execute(
            "SELECT * FROM delegations WHERE id = ? AND caseworker = ?",
            (handover.delegation_id, claims["sub"]),
        ).fetchone()
        if row is None:
            return Admission(False, "no_delegation")
        checks = (
            (row["status"] != "active", f"delegation_{row['status']}"),
            (claims["iat"] < row["valid_from"], "token_out_earlier_delegation"),
            (handover.expires_at <= time.time(), "handover_expired"),
            (not chain_active, "handing_over_agent_not_active"),
            (case_id != handover.case_id, "case_outside_handover"),
        )
        failed = next((reason for wrong, reason in checks if wrong), None)
        return Admission(failed is None, failed or "within_handover", row["id"])

    def active_delegation(self, sub: str, agent: str) -> str | None:
        """Id van het actieve mandaat van deze medewerker en agent, voor het auditrecord."""
        rows = self._read(
            "SELECT id FROM delegations WHERE caseworker = ? AND agent = ? AND status = 'active'",
            (sub, agent),
        )
        return rows[0]["id"] if rows else None

    def user_before_sub(self, sub: str) -> str | None:
        """Gebruikersnaam bij een `sub`, bekend uit een eerder verleend mandaat."""
        rows = self._read("SELECT user FROM delegations WHERE caseworker = ? LIMIT 1", (sub,))
        return rows[0]["user"] if rows else None

    def user_of(self, delegation_id: str) -> str:
        """Gebruikersnaam van de medewerker van een mandaat."""
        return self._read("SELECT user FROM delegations WHERE id = ?", (delegation_id,))[0]["user"]

    def admit(self, claims: dict[str, Any], case_id: str) -> Admission:
        """Mandaatcontrole en eenmalige reservering van het token in één transactie.

        Args:
            claims: Gevalideerde claims van het gedelegeerde token.
            dossier: Dossier waarop de toolactie werkt.

        Returns:
            De toelating; bij weigering met reden.
        """
        return self._admit(claims, lambda: self._delegation_check(claims, case_id))

    def admit_handover(
        self, claims: dict[str, Any], case_id: str, handover: Handover, chain_active: bool
    ) -> Admission:
        """Toelating van de tweede agent: mandaat, deeltaak en token in één transactie.

        Args:
            claims: Gevalideerde claims van het token van de tweede agent.
            case_id: Dossier waarop de toolactie werkt.
            handover: De deeltaak waaronder de tweede agent handelt.
            chain_active: Of het token waarmee de eerste agent de deeltaak aanmeldde volgens
                Keycloak nog actief is; na een noodstop van de eerste agent is dat nee.
        """
        return self._admit(
            claims, lambda: self._handover_check(claims, case_id, handover, chain_active)
        )

    def _admit(self, claims: dict[str, Any], check: Callable[[], Admission]) -> Admission:
        """Voer de controle uit en reserveer bij toelating het token, in één transactie."""
        with self._slot:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                decision = check()
                if decision.allowed:
                    self._db.execute(
                        "INSERT INTO tokengebruik (iss, jti, save_until) VALUES (?, ?, ?)",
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

    def token_single_use(self, claims: dict[str, Any]) -> bool:
        """Reserveer een token zonder mandaatcontrole; False als het al is gebruikt.

        Voor de tweede agent: hij is ontvanger van het token, maar kent geen mandaatregister.
        """
        with self._slot:
            try:
                self._db.execute(
                    "INSERT INTO tokengebruik (iss, jti, save_until) VALUES (?, ?, ?)",
                    (claims["iss"], claims["jti"], claims["exp"] + 30),
                )
            except sqlite3.IntegrityError:
                return False
        return True

    def dpop_evidence_single_use(self, jkt: str, jti: str, save_until: int) -> bool:
        """Reserveer een DPoP-bewijs-jti; False als het bewijs al eerder is gebruikt."""
        with self._slot:
            try:
                self._db.execute(
                    "INSERT INTO dpopbewijzen (jkt, jti, save_until) VALUES (?, ?, ?)",
                    (jkt, jti, save_until),
                )
            except sqlite3.IntegrityError:
                return False
            now = int(time.time())
            self._db.execute("DELETE FROM dpopbewijzen WHERE save_until < ?", (now,))
            self._db.execute("DELETE FROM tokengebruik WHERE save_until < ?", (now,))
        return True

    # Gegevens ---------------------------------------------------------------------------------

    def _add_to_with_audit(
        self, sql: str, params: tuple[Any, ...], audit: dict[str, Any] | None, field_name: str
    ) -> int:
        """Insert plus auditrecord (met het nieuwe nummer in `veld`) in één transactie."""
        with self._slot:
            with self._transaction():
                number = int(self._db.execute(sql, params).lastrowid or 0)
                record = (
                    self._write_audit({**audit, field_name: number}) if audit is not None else None
                )
            if record is not None:
                self._anchor_record(record["number"], record["hash"])
        return number

    def add_note_to(
        self,
        case_id: str,
        text: str,
        on_behalf_of: str,
        by: str,
        audit: dict[str, Any] | None = None,
    ) -> int:
        """Sla een notitie op, met het auditrecord van de toelating in dezelfde transactie.

        Returns:
            Het notitienummer; het auditrecord krijgt het als `notitie`.
        """
        return self._add_to_with_audit(
            "INSERT INTO notes (case_id, text, on_behalf_of, by, timestamp) VALUES (?, ?, ?, ?, ?)",
            (case_id, text, on_behalf_of, by, now_iso()),
            audit,
            "note",
        )

    def notes(self, case_id: str) -> list[dict[str, Any]]:
        """Notities bij een dossier."""
        rows = self._read("SELECT * FROM notes WHERE case_id = ? ORDER BY number", (case_id,))
        return [dict(r) for r in rows]

    def record_decision_fixed(
        self, case_id: str, outcome: str, by: str, audit: dict[str, Any] | None = None
    ) -> int:
        """Leg een besluit van een medewerker zelf vast, met zijn auditrecord in één transactie.

        Returns:
            Het besluitnummer; het auditrecord krijgt het als `besluit`.
        """
        return self._add_to_with_audit(
            "INSERT INTO decisions (case_id, outcome, by, timestamp) VALUES (?, ?, ?, ?)",
            (case_id, outcome, by, now_iso()),
            audit,
            "decision_id",
        )

    # Audit ------------------------------------------------------------------------------------

    def audit(self, record: dict[str, Any]) -> dict[str, Any]:
        """Voeg een record toe aan de hashketen, in een eigen transactie.

        Returns:
            Het record met `nr`, `vorige` en `hash`.
        """
        with self._slot:
            with self._transaction():
                written = self._write_audit(record)
            self._anchor_record(written["number"], written["hash"])
        return written

    def _write_audit(self, record: dict[str, Any]) -> dict[str, Any]:
        """Hang een record aan de keten; alleen binnen een lopende `_transaction`."""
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
        """Schrijf de ketenkop naar een apart bestand (eigen volume) en naar het log."""
        log.info("audit-anker %d %s", number, h)
        if self._anchor is None:
            return
        with self._anchor.open("a", encoding="utf-8") as file:
            file.write(f"{number} {h}\n")
            file.flush()
            os.fsync(file.fileno())

    def auditlog(self) -> list[dict[str, Any]]:
        """Het volledige auditlog in volgorde."""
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
    """Ankerregels (nummer, hash) uit het ankerbestand; None als het bestand ontbreekt."""
    if not path.exists():
        return None
    rules = []
    for rule in path.read_text(encoding="utf-8").splitlines():
        number, h = rule.split()
        rules.append((int(number), h))
    return rules


def verify_against_anchor(
    records: list[dict[str, Any]], anchor: list[tuple[int, str]] | None
) -> tuple[bool, str]:
    """Controleer keten én anker: vangt ook weggelaten staartrecords en een geleegde tabel.

    Een auditlog zonder (of met een leeg) anker is geen bewijs en wordt afgekeurd; alleen een
    lege omgeving zonder records en zonder anker geldt als intact.

    Returns:
        (True, "intact") of (False, reden).
    """
    if not records and not anchor:
        return True, "intact"
    if not anchor:
        return False, "anker ontbreekt of is leeg; het log is niet te verifiëren"
    intact, error = verify_chain(records)
    if not intact:
        return False, f"keten gebroken bij record {error}"
    return _compare_anchor(records, anchor)


def _compare_anchor(
    records: list[dict[str, Any]], anchor: list[tuple[int, str]]
) -> tuple[bool, str]:
    hashes = {r["number"]: r["hash"] for r in records}
    for number, h in anchor:
        if number not in hashes:
            return False, f"record {number} staat in het anker maar ontbreekt in het log"
        if hashes[number] != h:
            return False, f"record {number} wijkt af van het anker"
    if anchor and records and records[-1]["number"] != max(number for number, _ in anchor):
        return False, "log en anker eindigen niet op hetzelfde record"
    return True, "intact"


def verify_chain(records: list[dict[str, Any]]) -> tuple[bool, int | None]:
    """Controleer de hashketen van een auditlog.

    Returns:
        (True, None) als de keten intact is, anders (False, nummer van het eerste foute record).
    """
    previous = GENESIS
    for record in records:
        content = {k: v for k, v in record.items() if k not in ("number", "previous", "hash")}
        if record["previous"] != previous or chain_hash(previous, content) != record["hash"]:
            return False, record["number"]
        previous = record["hash"]
    return True, None
