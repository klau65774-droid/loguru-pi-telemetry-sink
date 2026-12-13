"""Two-axis Raspberry Pi 4B simulation: thermal/RAM burst ring guard & SQLite WAL crash recovery."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

from .config import BACKEND_ROOT, PiLogSettings
from .telemetry_engine import HardenedPiTelemetryEngine
from .wal_ledger import SqliteWalAuditLedger


@dataclass(frozen=True)
class StressSweepPoint:
    """Single step in the Cortex-A72 thermal/RAM telemetry burst sweep."""

    step: int
    cpu_temp_c: float
    ram_used_mb: float
    thermal_state: str
    upstream_unbounded_queue_depth: int
    upstream_buffer_bytes: int
    guard_ring_depth: int
    guard_ring_bytes: int
    guard_shed_count: int
    guard_dropped_oldest: int


@dataclass(frozen=True)
class StressSweepSummary:
    """Aggregate comparison of unbounded loguru queue vs bounded PiTelemetrySink."""

    points: tuple[StressSweepPoint, ...]
    total_events: int
    guard_accepted_events: int
    guard_shed_events: int
    guard_dropped_oldest: int
    upstream_peak_queue_depth: int
    guard_peak_ring_depth: int
    upstream_peak_bytes: int
    guard_peak_bytes: int
    memory_bounded_within_cap: bool


@dataclass(frozen=True)
class WalCrashRecoveryResult:
    """Real subprocess kill + SQLite WAL synchronous=FULL crash recovery & batch reduction."""

    committed_before_crash: int
    uncommitted_in_flight: int
    recovered_after_crash: int
    recovery_rate_pct: float
    chain_verified: bool
    head_hash: str
    unbatched_commits: int
    batched_commits: int
    commit_reduction_pct: float
    wal_mode: str
    synchronous_mode: str


def run_stress_sweep(
    *,
    events_per_step: int = 80,
    start_temp_c: float = 58.0,
    peak_temp_c: float = 83.0,
    start_ram_mb: float = 1750.0,
    peak_ram_mb: float = 3300.0,
    settings: PiLogSettings | None = None,
) -> StressSweepSummary:
    """Simulate a 6-step thermal + RAM burst across Pi 4B thresholds."""
    cfg = settings or PiLogSettings()
    engine = HardenedPiTelemetryEngine(cfg)
    steps = 6
    points: list[StressSweepPoint] = []
    upstream_depth = 0
    upstream_bytes = 0
    total_events = 0
    accepted = 0

    for idx in range(steps):
        frac = idx / max(1, steps - 1)
        temp_c = round(start_temp_c + (peak_temp_c - start_temp_c) * frac, 1)
        ram_mb = round(start_ram_mb + (peak_ram_mb - start_ram_mb) * frac, 1)
        for ev_idx in range(events_per_step):
            total_events += 1
            lvl = ("DEBUG", "INFO", "WARNING", "ERROR")[ev_idx % 4]
            msg = f"edge-vlm-step-{idx}-{ev_idx} latency_ms={18 + (ev_idx % 9)} temp={temp_c}"
            upstream_depth += 1
            upstream_bytes += len(msg.encode("utf-8")) + 220
            res = engine.process_event(
                level=lvl,
                message=msg,
                extra={"step": idx, "seq": ev_idx, "temp_c": temp_c},
                ram_used_mb=ram_mb,
                cpu_temp_c=temp_c,
                is_critical_safety_event=(lvl == "ERROR" and ev_idx % 16 == 3),
            )
            if res.accepted:
                accepted += 1
        points.append(
            StressSweepPoint(
                step=idx + 1,
                cpu_temp_c=temp_c,
                ram_used_mb=ram_mb,
                thermal_state=engine.classify_thermal_state(temp_c),
                upstream_unbounded_queue_depth=upstream_depth,
                upstream_buffer_bytes=upstream_bytes,
                guard_ring_depth=engine.ring_size,
                guard_ring_bytes=engine.ring_bytes,
                guard_shed_count=engine.shed_total,
                guard_dropped_oldest=engine.dropped_oldest_total,
            )
        )

    return StressSweepSummary(
        points=tuple(points),
        total_events=total_events,
        guard_accepted_events=accepted,
        guard_shed_events=engine.shed_total,
        guard_dropped_oldest=engine.dropped_oldest_total,
        upstream_peak_queue_depth=upstream_depth,
        guard_peak_ring_depth=max(p.guard_ring_depth for p in points),
        upstream_peak_bytes=upstream_bytes,
        guard_peak_bytes=engine.peak_ring_bytes,
        memory_bounded_within_cap=(
            engine.ring_size <= cfg.ring_capacity
            and engine.peak_ring_bytes <= min(cfg.ring_capacity * cfg.max_record_bytes, cfg.max_ai_ram_mb * 1024**2)
        ),
    )


_CRASH_WORKER_SCRIPT = """
import os
import sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from pi_telemetry_sink.wal_ledger import SqliteWalAuditLedger

db_path = Path(sys.argv[2])
committed_n = int(sys.argv[3])
batch_size = int(sys.argv[4])
uncommitted_n = int(sys.argv[5])

ledger = SqliteWalAuditLedger(db_path, busy_timeout_ms=int(sys.argv[6]))
items = [
    ("INFO", f"committed-event-{i}", f'{{"idx":{i}}}', "NOMINAL", 0)
    for i in range(committed_n)
]
for start in range(0, len(items), batch_size):
    ledger.append_batch(items[start : start + batch_size], commit=True)

if uncommitted_n > 0:
    pending = [
        ("INFO", f"uncommitted-event-{i}", f'{{"pending":{i}}}', "NOMINAL", 0)
        for i in range(uncommitted_n)
    ]
    if ledger.stage_uncommitted_tail(pending) != uncommitted_n:
        raise RuntimeError("Pending row count mismatch")
print(ledger.commit_count, flush=True)

# Simulate immediate power loss / SIGKILL before close or uncommitted commit
os._exit(9)
"""


def run_wal_crash_recovery(
    *,
    committed_records: int = 128,
    batch_size: int = 32,
    uncommitted_in_flight: int = 7,
    busy_timeout_ms: int = 5000,
) -> WalCrashRecoveryResult:
    """Spawn a real worker that writes committed WAL batches, stages uncommitted rows, and hard-exits (os._exit)."""
    if committed_records <= 0 or batch_size <= 0 or uncommitted_in_flight < 0:
        raise ValueError("Invalid recovery experiment sizes")
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        unbatched_db = tmp_dir / "unbatched.sqlite3"
        batched_db = tmp_dir / "batched.sqlite3"

        # 1. Measure unbatched 1-commit-per-record baseline
        unbatched_ledger = SqliteWalAuditLedger(unbatched_db, busy_timeout_ms=busy_timeout_ms)
        try:
            for i in range(committed_records):
                unbatched_ledger.append_single_committed(
                    level="INFO",
                    message=f"committed-event-{i}",
                    serialized_json=f'{{"idx":{i}}}',
                    thermal_state="NOMINAL",
                    redactions_count=0,
                )
            unbatched_commits = unbatched_ledger.commit_count
            reference = unbatched_ledger.verify_chain()
        finally:
            unbatched_ledger.close()

        # 2. Spawn subprocess that writes micro-batched WAL transactions and terminates abruptly via os._exit(9)
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(  # noqa: S603
            [
                sys.executable,
                "-B",
                "-c",
                _CRASH_WORKER_SCRIPT,
                str(BACKEND_ROOT),
                str(batched_db),
                str(committed_records),
                str(batch_size),
                str(uncommitted_in_flight),
                str(busy_timeout_ms),
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 9:
            raise RuntimeError(f"Expected abrupt os._exit(9), got {proc.returncode}")

        # 3. Re-open crashed WAL database and verify 100% committed recovery + intact SHA-256 chain
        recovered_ledger = SqliteWalAuditLedger(batched_db, busy_timeout_ms=busy_timeout_ms)
        try:
            chain = recovered_ledger.verify_chain()
            recovered_count = recovered_ledger.count_rows()
            wal_mode_row = recovered_ledger._conn.execute("PRAGMA journal_mode;").fetchone()
            sync_row = recovered_ledger._conn.execute("PRAGMA synchronous;").fetchone()
            wal_mode = str(wal_mode_row[0]) if wal_mode_row else "unknown"
            sync_mode = "FULL" if sync_row and int(sync_row[0]) == 2 else str(sync_row[0] if sync_row else "unknown")
        finally:
            recovered_ledger.close()

        batched_commits = int(proc.stdout.strip())
        recovery_pct = round((recovered_count / committed_records) * 100.0, 2) if committed_records > 0 else 0.0
        reduction_pct = (
            round(((unbatched_commits - batched_commits) / unbatched_commits) * 100.0, 2)
            if unbatched_commits > 0
            else 0.0
        )

        # Ensure temp WAL files settle cleanly on Windows before TemporaryDirectory cleanup
        time.sleep(0.02)

        return WalCrashRecoveryResult(
            committed_before_crash=committed_records,
            uncommitted_in_flight=uncommitted_in_flight,
            recovered_after_crash=recovered_count,
            recovery_rate_pct=recovery_pct,
            chain_verified=chain.valid and reference.valid and chain.head_hash == reference.head_hash,
            head_hash=chain.head_hash,
            unbatched_commits=unbatched_commits,
            batched_commits=batched_commits,
            commit_reduction_pct=reduction_pct,
            wal_mode=wal_mode,
            synchronous_mode=sync_mode,
        )
