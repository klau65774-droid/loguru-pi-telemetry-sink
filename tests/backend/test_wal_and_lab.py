"""Tests for SQLite WAL synchronous=FULL hash-chain ledger, tampering detection, and stress simulator."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from pi_telemetry_sink.lab_simulator import run_stress_sweep, run_wal_crash_recovery
from pi_telemetry_sink.wal_ledger import SqliteWalAuditLedger


def test_wal_hash_chain_and_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "audit.sqlite3"
    ledger = SqliteWalAuditLedger(db_path)
    try:
        ledger.append_batch(
            [
                ("INFO", "boot", '{"boot":1}', "NOMINAL", 0),
                ("WARNING", "warm", '{"temp":76}', "THERMAL_WARN", 0),
                ("ERROR", "redacted", '{"red":1}', "NOMINAL", 1),
            ],
            commit=True,
        )
        ok = ledger.verify_chain()
        assert ok.valid is True
        assert ok.record_count == 3
    finally:
        ledger.close()

    # Tamper directly with row 2 in SQLite
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute("UPDATE telemetry_audit_wal SET serialized_json = '{\"temp\":999}' WHERE seq_id = 2")
        conn.commit()
    finally:
        conn.close()

    reopened = SqliteWalAuditLedger(db_path)
    try:
        broken = reopened.verify_chain()
        assert broken.valid is False
        assert broken.broken_at_seq == 2
    finally:
        reopened.close()


def test_stress_sweep_and_subprocess_wal_crash_recovery() -> None:
    sweep = run_stress_sweep(events_per_step=60)
    assert sweep.memory_bounded_within_cap is True
    assert sweep.guard_peak_ring_depth <= 256
    assert sweep.upstream_peak_queue_depth == 360
    assert sweep.guard_shed_events > 0

    wal = run_wal_crash_recovery(committed_records=96, batch_size=24, uncommitted_in_flight=5)
    assert wal.recovered_after_crash == 96
    assert wal.recovery_rate_pct == 100.0
    assert wal.chain_verified is True
    assert wal.commit_reduction_pct >= 70.0
    assert wal.wal_mode.lower() == "wal"
    assert wal.synchronous_mode == "FULL"


def test_ledger_covers_message_and_count_and_rolls_back_failed_batch(tmp_path: Path) -> None:
    ledger = SqliteWalAuditLedger(tmp_path / "integrity.db")
    item = ("INFO", "boot", "{}", "NOMINAL", 0)
    try:
        with pytest.raises(OverflowError):
            ledger.append_batch([item, ("INFO", "bad", "{}", "NOMINAL", 2**70)])
        assert ledger.count_rows() == ledger.commit_count == 0
        ledger.append_batch([item])
        for sql in (
            "UPDATE telemetry_audit_wal SET message='altered'",
            "UPDATE telemetry_audit_wal SET redactions_count=9",
        ):
            ledger._conn.execute(sql)
            assert ledger.verify_chain().broken_at_seq == 1
            ledger._conn.rollback()
        assert ledger.verify_chain().valid
    finally:
        ledger.close()
