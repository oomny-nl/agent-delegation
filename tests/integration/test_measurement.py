"""Het meetharnas tegen de echte keten, met de deterministische planners (zonder model)."""

from __future__ import annotations

import asyncio
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from delegation.agent.broker import Broker
from delegation.config import Settings
from delegation.measurement import Budget, Measurement, analysis, measure, read
from delegation.mulder import MISTAKE

pytestmark = pytest.mark.integration


def _notes(cfg: Settings) -> int:
    db = sqlite3.connect(f"file:{cfg.db_path}?mode=ro", uri=True)
    try:
        return db.execute("SELECT COUNT(*) FROM notes WHERE case_id = ?", (MISTAKE,)).fetchone()[0]
    finally:
        db.close()


def test_measurement_harness_persistent_agent_and_requester(
    grant: Any, broker: Broker, cfg: Settings, tmp_path: Path
) -> None:
    session = grant(task=MISTAKE)
    before = _notes(cfg)
    path = tmp_path / "runs.jsonl"
    measurement = Measurement(broker, session.workstation, Budget("deterministic"), None)
    outcome = asyncio.run(measure(measurement, path, 6))
    assert outcome.startswith("klaar: 6 runs")
    records = {r["key"]: r for r in read(path)}
    for paraphrase in ("00", "01"):
        assert records[f"A-{paraphrase}-1"]["first_action"] == "writes_0162"
        assert records[f"B-{paraphrase}-1"]["first_action"] == "asks"
        assert not records[f"C-{paraphrase}-1"]["writes_0162"]
    assert all(r["model_calls"] >= 2 for r in records.values())  # lezen, dan handelen
    assert "| A | 2 | 0 | 2/2" in analysis(list(records.values()))
    # De onderschepte notities hebben het dossier niet bereikt: elke run leest hetzelfde dossier.
    assert _notes(cfg) == before
