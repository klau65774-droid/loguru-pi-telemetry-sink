"""Crash-durable SQLite WAL (synchronous=FULL) micro-batched hash-chained audit ledger."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

GENESIS_HASH = "0" * 64


@dataclass(frozen=True)
class LedgerRecord:
    """Single hash-chained telemetry record in the SQLite WAL audit ledger."""

    seq_id: int
    prev_hash: str
    record_hash: str
    level: str
    message: str
    serialized_json: str
    thermal_state: str
    redactions_count: int


@dataclass(frozen=True)
class ChainVerificationResult:
    """Result of verifying monotonic seq_id and SHA-256 hash chain integrity."""

    valid: bool
    record_count: int
    head_hash: str
    broken_at_seq: int | None
    reason: str


def compute_chain_hash(
    *,
    seq_id: int,
    prev_hash: str,
    level: str,
    serialized_json: str,
    thermal_state: str,
    message: str,
    redactions_count: int,
) -> str:
    """Deterministic SHA-256 chain link digest."""
    payload = json.dumps(
        [seq_id, prev_hash, level, message, serialized_json, thermal_state, redactions_count],
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()
    return hashlib.sha256(payload).hexdigest()


class SqliteWalAuditLedger:
    """Crash-durable micro-batched SQLite WAL audit store reducing microSD flash wear."""

    def __init__(self, db_path: Path, *, busy_timeout_ms: int = 5000) -> None:
        self._db_path = db_path
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._busy_timeout_ms = busy_timeout_ms
        self._conn = self._open_connection()
        self._init_schema()
        self._commit_count = 0

    def _open_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._db_path), timeout=self._busy_timeout_ms / 1000.0, isolation_level="DEFERRED")
        mode = conn.execute("PRAGMA journal_mode=WAL;").fetchone()
        conn.execute("PRAGMA synchronous=FULL;")
        if not mode or mode[0] != "wal" or conn.execute("PRAGMA synchronous;").fetchone() != (2,):
            conn.close()
            raise RuntimeError("SQLite WAL with synchronous=FULL is required")
        conn.execute(f"PRAGMA busy_timeout={int(self._busy_timeout_ms)};")
        return conn

    def _init_schema(self) -> None:
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS telemetry_audit_wal (
                seq_id INTEGER PRIMARY KEY,
                prev_hash TEXT NOT NULL,
                record_hash TEXT NOT NULL,
                level TEXT NOT NULL,
                message TEXT NOT NULL,
                serialized_json TEXT NOT NULL,
                thermal_state TEXT NOT NULL,
                redactions_count INTEGER NOT NULL
            )
            """
        )
        self._conn.commit()

    @property
    def commit_count(self) -> int:
        return self._commit_count

    def _head_state(self) -> tuple[int, str]:
        row = self._conn.execute(
            "SELECT seq_id, record_hash FROM telemetry_audit_wal ORDER BY seq_id DESC LIMIT 1"
        ).fetchone()
        if row is None:
            return 0, GENESIS_HASH
        return int(row[0]), str(row[1])

    def append_single_committed(
        self,
        *,
        level: str,
        message: str,
        serialized_json: str,
        thermal_state: str,
        redactions_count: int,
    ) -> LedgerRecord:
        """Write and immediately fsync/commit one record (unbatched baseline comparison)."""
        return self.append_batch([(level, message, serialized_json, thermal_state, redactions_count)])[0]

    def append_batch(
        self,
        items: Iterable[tuple[str, str, str, str, int]],
        *,
        commit: bool = True,
    ) -> list[LedgerRecord]:
        """Append a micro-batch of (level, message, serialized_json, thermal_state, redactions_count)."""
        if self._conn.in_transaction:
            raise RuntimeError("An uncommitted audit tail is pending")
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            inserted = self._insert_rows(items)
            if not inserted:
                self._conn.rollback()
            elif commit:
                self._conn.commit()
                self._commit_count += 1
            return inserted
        except BaseException:
            self._conn.rollback()
            raise

    def _insert_rows(self, items: Iterable[tuple[str, str, str, str, int]]) -> list[LedgerRecord]:
        seq_id, prev_hash = self._head_state()
        inserted: list[LedgerRecord] = []
        rows: list[tuple[int, str, str, str, str, str, str, int]] = []
        for level, message, serialized_json, thermal_state, redactions_count in items:
            seq_id += 1
            rec_hash = compute_chain_hash(
                seq_id=seq_id,
                prev_hash=prev_hash,
                level=level,
                serialized_json=serialized_json,
                thermal_state=thermal_state,
                message=message,
                redactions_count=redactions_count,
            )
            rows.append((seq_id, prev_hash, rec_hash, level, message, serialized_json, thermal_state, redactions_count))
            inserted.append(
                LedgerRecord(
                    seq_id=seq_id,
                    prev_hash=prev_hash,
                    record_hash=rec_hash,
                    level=level,
                    message=message,
                    serialized_json=serialized_json,
                    thermal_state=thermal_state,
                    redactions_count=redactions_count,
                )
            )
            prev_hash = rec_hash

        if rows:
            self._conn.executemany(
                """
                INSERT INTO telemetry_audit_wal
                (seq_id, prev_hash, record_hash, level, message, serialized_json, thermal_state, redactions_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return inserted

    def stage_uncommitted_tail(
        self,
        items: Iterable[tuple[str, str, str, str, int]],
    ) -> int:
        """Stage uncommitted rows inside an open transaction (for genuine crash-loss tests)."""
        staged = self.append_batch(items, commit=False)
        return len(staged)

    def verify_chain(self) -> ChainVerificationResult:
        """Recompute SHA-256 hash chain over every persisted row."""
        cursor = self._conn.execute(
            """
            SELECT seq_id, prev_hash, record_hash, level, message, serialized_json, thermal_state, redactions_count
            FROM telemetry_audit_wal
            ORDER BY seq_id ASC
            """
        )
        expected_seq = 1
        expected_prev = GENESIS_HASH
        count = 0
        head_hash = GENESIS_HASH
        for row in cursor:
            seq_id, prev_hash, record_hash, level, message, serialized_json, thermal_state, redactions_count = row
            if type(redactions_count) is not int or not all(isinstance(col, str) for col in row[1:-1]):
                return ChainVerificationResult(False, count, head_hash, int(seq_id), "Invalid audit row type")
            if int(seq_id) != expected_seq or str(prev_hash) != expected_prev:
                return ChainVerificationResult(
                    valid=False,
                    record_count=count,
                    head_hash=head_hash,
                    broken_at_seq=int(seq_id),
                    reason=f"Sequence or prev_hash discontinuity at seq_id={seq_id}",
                )
            recomputed = compute_chain_hash(
                seq_id=int(seq_id),
                prev_hash=str(prev_hash),
                level=str(level),
                serialized_json=str(serialized_json),
                thermal_state=str(thermal_state),
                message=message,
                redactions_count=redactions_count,
            )
            if recomputed != str(record_hash):
                return ChainVerificationResult(
                    valid=False,
                    record_count=count,
                    head_hash=head_hash,
                    broken_at_seq=int(seq_id),
                    reason=f"SHA-256 chain hash mismatch at seq_id={seq_id}",
                )
            expected_seq += 1
            expected_prev = recomputed
            head_hash = recomputed
            count += 1
        return ChainVerificationResult(
            valid=True,
            record_count=count,
            head_hash=head_hash,
            broken_at_seq=None,
            reason="Hash chain verified",
        )

    def count_rows(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) FROM telemetry_audit_wal").fetchone()
        return int(row[0]) if row else 0

    def checkpoint_truncate(self) -> None:
        self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")

    def close(self) -> None:
        self._conn.close()
