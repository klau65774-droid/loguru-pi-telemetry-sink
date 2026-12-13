import { useEffect, useRef, useState } from "react";
import { Play } from "lucide-react";
import { simulateLab } from "../api/client";
import type { LabSimulateResponse } from "../types/api";

export function StressWalLab() {
  const [eventsPerStep, setEventsPerStep] = useState<number>(80);
  const [peakTempC, setPeakTempC] = useState<number>(83);
  const [peakRamMb, setPeakRamMb] = useState<number>(3300);
  const [committedRecords, setCommittedRecords] = useState<number>(128);
  const [batchSize, setBatchSize] = useState<number>(32);

  const [result, setResult] = useState<LabSimulateResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  async function runSimulation(
    evPerStep = eventsPerStep,
    pTemp = peakTempC,
    pRam = peakRamMb,
    committed = committedRecords,
    bSize = batchSize
  ) {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setResult(null);
    setLoading(true);
    setError(null);
    try {
      const res = await simulateLab(
        {
          stress: {
            events_per_step: evPerStep,
            start_temp_c: 58.0,
            peak_temp_c: pTemp,
            start_ram_mb: 1750.0,
            peak_ram_mb: pRam,
          },
          wal_ledger: {
            committed_records: committed,
            batch_size: bSize,
            uncommitted_in_flight: 7,
          },
        },
        ctrl.signal
      );
      if (!ctrl.signal.aborted) setResult(res);
    } catch (err) {
      if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
        setError((err as Error).message);
      }
    } finally {
      if (!ctrl.signal.aborted) setLoading(false);
    }
  }

  function clearResult() {
    abortRef.current?.abort();
    setResult(null);
    setError(null);
    setLoading(false);
  }

  useEffect(() => {
    void runSimulation();
    return () => abortRef.current?.abort();
  }, []);

  return (
    <section className="surface-card" aria-label="Stress and WAL Crash Lab">
      <div className="section-head">
        <div>
          <h2 className="section-title">Cortex-A72 Thermal Burst & SQLite WAL Crash Lab</h2>
          <p className="section-desc">
            Axis 1 tests bounded O(1) ring telemetry under thermal/RAM pressure; Axis 2 runs real subprocess os._exit(9) WAL recovery.
          </p>
        </div>
        <button
          type="button"
          className="action-btn"
          disabled={loading}
          onClick={() => void runSimulation()}
        >
          <Play size={14} />
          {loading ? "Simulating..." : "Run Dual-Axis Lab"}
        </button>
      </div>

      <div className="form-grid">
        <div className="field">
          <label htmlFor="lab-events">Events per Step</label>
          <input
            id="lab-events"
            type="number"
            min={10}
            max={300}
            value={eventsPerStep}
            onChange={(e) => { clearResult(); setEventsPerStep(Number(e.target.value)); }}
          />
        </div>
        <div className="field">
          <label htmlFor="lab-temp">Peak Cortex-A72 Temp (C)</label>
          <input
            id="lab-temp"
            type="number"
            min={50}
            max={105}
            value={peakTempC}
            onChange={(e) => { clearResult(); setPeakTempC(Number(e.target.value)); }}
          />
        </div>
        <div className="field">
          <label htmlFor="lab-ram">Peak AI RAM (MB)</label>
          <input
            id="lab-ram"
            type="number"
            min={1024}
            max={4096}
            value={peakRamMb}
            onChange={(e) => { clearResult(); setPeakRamMb(Number(e.target.value)); }}
          />
        </div>
        <div className="field">
          <label htmlFor="lab-wal-records">Committed WAL Records</label>
          <input
            id="lab-wal-records"
            type="number"
            min={16}
            max={512}
            value={committedRecords}
            onChange={(e) => { clearResult(); setCommittedRecords(Number(e.target.value)); }}
          />
        </div>
        <div className="field">
          <label htmlFor="lab-wal-batch">Micro-Batch Size</label>
          <input
            id="lab-wal-batch"
            type="number"
            min={2}
            max={128}
            value={batchSize}
            onChange={(e) => { clearResult(); setBatchSize(Number(e.target.value)); }}
          />
        </div>
      </div>

      {error && (
        <div className="inline-error" role="alert">
          {error}
        </div>
      )}

      {result && (
        <>
          <div className="split-2">
            <div className="verdict-box">
              <div className="section-head">
                <strong>Axis 1: Ring Memory & Thermal Governor</strong>
                <span className={`status-tag ${result.stress.memory_bounded_within_cap ? "status-pass" : "status-fail"}`}>
                  {result.stress.memory_bounded_within_cap ? "BOUNDED O(1)" : "EXCEEDED"}
                </span>
              </div>
              <p className="section-desc">
                Modeled unbounded depth: {result.stress.upstream_peak_queue_depth} ({result.stress.upstream_peak_bytes.toLocaleString()} B)
                {" vs "}
                Guard peak depth: {result.stress.guard_peak_ring_depth} ({result.stress.guard_peak_bytes.toLocaleString()} B),
                Shed: {result.stress.guard_shed_events}, Evicted oldest: {result.stress.guard_dropped_oldest}.
              </p>
            </div>

            <div className="verdict-box">
              <div className="section-head">
                <strong>Axis 2: Subprocess Crash WAL Recovery</strong>
                <span
                  className={`status-tag ${
                    result.wal_ledger.recovery_rate_pct === 100 && result.wal_ledger.chain_verified
                    && result.wal_ledger.wal_mode.toLowerCase() === "wal" && result.wal_ledger.synchronous_mode === "FULL"
                      ? "status-pass"
                      : "status-fail"
                  }`}
                >
                  {result.wal_ledger.recovery_rate_pct}% Recovered
                </span>
              </div>
              <p className="section-desc">
                Mode: {result.wal_ledger.wal_mode.toUpperCase()} synchronous={result.wal_ledger.synchronous_mode} |
                Commits: {result.wal_ledger.unbatched_commits} unbatched vs {result.wal_ledger.batched_commits} batched
                ({result.wal_ledger.commit_reduction_pct}% fewer commits).
              </p>
              <div className="hash-cell">Head SHA-256: {result.wal_ledger.head_hash}</div>
            </div>
          </div>

          <div className="scroll-region" role="region" aria-label="Thermal burst stress sweep table" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>Step</th>
                  <th>Temp (C)</th>
                  <th>RAM (MB)</th>
                  <th>Thermal State</th>
                  <th>Upstream Queue</th>
                  <th>Guard Ring</th>
                  <th>Shed</th>
                </tr>
              </thead>
              <tbody>
                {result.stress.points.map((pt, idx) => (
                  <tr key={`stress-pt-${idx}-${pt.step}`}>
                    <td>{pt.step}</td>
                    <td>{pt.cpu_temp_c.toFixed(1)}</td>
                    <td>{pt.ram_used_mb.toFixed(0)}</td>
                    <td>
                      <span
                        className={`status-tag ${
                          pt.thermal_state === "THERMAL_CRITICAL"
                            ? "status-fail"
                            : pt.thermal_state === "THERMAL_WARN"
                              ? "status-warn"
                              : "status-pass"
                        }`}
                      >
                        {pt.thermal_state}
                      </span>
                    </td>
                    <td>{pt.upstream_unbounded_queue_depth}</td>
                    <td>{pt.guard_ring_depth}</td>
                    <td>{pt.guard_shed_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </section>
  );
}
