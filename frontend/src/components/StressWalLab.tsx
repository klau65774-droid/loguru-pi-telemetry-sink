import { useEffect, useRef, useState } from "react";
import { Check, ChevronDown, ChevronUp, Copy, Play } from "lucide-react";
import { simulateLab } from "../api/client";
import { DICTIONARIES, type Lang } from "../i18n";
import type { LabSimulateResponse } from "../types/api";

const RING_SEGMENTS = 32;

export function StressWalLab({ lang }: { lang: Lang }) {
  const t = DICTIONARIES[lang].lab;
  const copyStrings = DICTIONARIES[lang].inspector;

  const [eventsPerStep, setEventsPerStep] = useState<number>(80);
  const [peakTempC, setPeakTempC] = useState<number>(83);
  const [peakRamMb, setPeakRamMb] = useState<number>(3300);
  const [committedRecords, setCommittedRecords] = useState<number>(128);
  const [batchSize, setBatchSize] = useState<number>(32);

  const [result, setResult] = useState<LabSimulateResponse | null>(null);
  const [stale, setStale] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [railOpen, setRailOpen] = useState<boolean>(true);
  const [hashCopied, setHashCopied] = useState<boolean>(false);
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
      if (!ctrl.signal.aborted) {
        setResult(res);
        setStale(false);
      }
    } catch (err) {
      if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
        setError((err as Error).message);
      }
    } finally {
      if (!ctrl.signal.aborted) setLoading(false);
    }
  }

  function markDirty() {
    setStale(true);
    setError(null);
  }

  useEffect(() => {
    void runSimulation();
    return () => abortRef.current?.abort();
  }, []);

  async function handleCopyHash(hash: string) {
    try {
      await navigator.clipboard.writeText(hash);
      setHashCopied(true);
      window.setTimeout(() => setHashCopied(false), 1600);
    } catch {
      // ignore clipboard restriction
    }
  }

  const peakMeasuredTemp = result
    ? Math.max(...result.stress.points.map((p) => p.cpu_temp_c))
    : peakTempC;
  const tempPinPct = Math.min(100, Math.max(0, ((peakMeasuredTemp - 50) / 40) * 100));
  const ringDepth = result?.stress.guard_peak_ring_depth ?? 0;
  const ringPct = Math.min(100, Math.round((ringDepth / 256) * 100));
  const filledSegments = Math.round((ringPct / 100) * RING_SEGMENTS);

  const walOk = Boolean(
    result &&
      result.wal_ledger.recovery_rate_pct === 100 &&
      result.wal_ledger.chain_verified &&
      result.wal_ledger.wal_mode.toLowerCase() === "wal" &&
      result.wal_ledger.synchronous_mode === "FULL"
  );

  return (
    <div className="workbench-grid">
      <aside className="master-rail lab-config-rail" aria-label={t.railHeader}>
        <div className="rail-header">
          <span className="rail-heading">{t.railHeader}</span>
          <button
            type="button"
            className="rail-toggle-btn mobile-only-toggle"
            aria-expanded={railOpen}
            onClick={() => setRailOpen((v) => !v)}
          >
            {railOpen ? <ChevronUp size={15} /> : <ChevronDown size={15} />}
          </button>
        </div>

        <div className={`lab-form-stack ${railOpen ? "is-open" : ""}`}>
          <div className="field">
            <label htmlFor="lab-events">{t.eventsPerStep}</label>
            <input
              id="lab-events"
              type="number"
              min={10}
              max={300}
              value={eventsPerStep}
              onChange={(e) => {
                markDirty();
                setEventsPerStep(Number(e.target.value));
              }}
            />
          </div>
          <div className="field">
            <label htmlFor="lab-temp">{t.peakTemp}</label>
            <input
              id="lab-temp"
              type="number"
              min={50}
              max={105}
              step={0.5}
              value={peakTempC}
              onChange={(e) => {
                markDirty();
                setPeakTempC(Number(e.target.value));
              }}
            />
          </div>
          <div className="field">
            <label htmlFor="lab-ram">{t.peakRam}</label>
            <input
              id="lab-ram"
              type="number"
              min={1024}
              max={4096}
              value={peakRamMb}
              onChange={(e) => {
                markDirty();
                setPeakRamMb(Number(e.target.value));
              }}
            />
          </div>
          <div className="field">
            <label htmlFor="lab-wal-records">{t.committedWal}</label>
            <input
              id="lab-wal-records"
              type="number"
              min={16}
              max={512}
              value={committedRecords}
              onChange={(e) => {
                markDirty();
                setCommittedRecords(Number(e.target.value));
              }}
            />
          </div>
          <div className="field">
            <label htmlFor="lab-wal-batch">{t.batchSize}</label>
            <input
              id="lab-wal-batch"
              type="number"
              min={2}
              max={128}
              value={batchSize}
              onChange={(e) => {
                markDirty();
                setBatchSize(Number(e.target.value));
              }}
            />
          </div>

          <p className="rail-note">{t.inFlightNote}</p>

          <div className="rail-footer rail-footer-flush">
            <button
              type="button"
              className="action-btn action-btn-full"
              disabled={loading}
              onClick={() => void runSimulation()}
            >
              <Play size={14} />
              {loading ? t.runningBtn : t.runBtn}
            </button>
          </div>
        </div>
      </aside>

      <section className="detail-pane" aria-label="Stress and WAL Crash Lab">
        <div className="context-header">
          <div className="context-header-copy">
            <h2 className="context-title">{t.title}</h2>
            <p className="context-desc">{t.subtitle}</p>
          </div>
          {stale && <span className="status-tag status-warn">{t.emptyPrompt}</span>}
        </div>

        {error && (
          <div className="inline-error" role="alert">
            {error}
          </div>
        )}

        {loading && !result && (
          <div className="skeleton-stack" aria-busy="true">
            <div className="bento-2">
              <div className="skeleton-block skeleton-diff" />
              <div className="skeleton-block skeleton-diff" />
            </div>
            <div className="skeleton-block skeleton-table" />
          </div>
        )}

        {result && (
          <>
            <div className="bento-2">
              <article className="surface-card">
                <div className="section-head">
                  <strong className="card-heading">{t.axis1Title}</strong>
                  <span
                    className={`status-tag ${
                      result.stress.memory_bounded_within_cap ? "status-pass" : "status-fail"
                    }`}
                  >
                    {result.stress.memory_bounded_within_cap ? t.boundedBadge : t.exceededBadge}
                  </span>
                </div>

                <div className="gauge-section">
                  <div className="gauge-label">{t.thermalGovernorTitle}</div>
                  <div className="thermal-gauge">
                    <div
                      className="thermal-pin"
                      style={{ left: `${tempPinPct}%` }}
                      aria-label={`Peak ${peakMeasuredTemp.toFixed(1)}°C`}
                    >
                      <span className="thermal-pin-value">{peakMeasuredTemp.toFixed(1)}°C</span>
                      <span className="thermal-pin-dot" />
                    </div>
                    <div className="thermal-track">
                      <div className="thermal-band thermal-band-nominal" />
                      <div className="thermal-band thermal-band-warn" />
                      <div className="thermal-band thermal-band-crit" />
                      <div className="thermal-band thermal-band-tail" />
                      <span className="thermal-tick tick-warn" />
                      <span className="thermal-tick tick-crit" />
                    </div>
                    <div className="thermal-scale">
                      <span>50°C</span>
                      <span>60°C</span>
                      <span>70°C</span>
                      <span className="scale-warn">{t.warnMarker}</span>
                      <span className="scale-crit">{t.critMarker}</span>
                      <span>90°C</span>
                    </div>
                  </div>
                </div>

                <div className="gauge-section">
                  <div className="gauge-label">{t.ringBufferTitle}</div>
                  <div className="ring-segments" role="img" aria-label={`${ringDepth} of 256 slots`}>
                    {Array.from({ length: RING_SEGMENTS }).map((_, idx) => (
                      <span
                        key={`seg-${idx}`}
                        className={`ring-seg ${idx < filledSegments ? "is-filled" : ""}`}
                      />
                    ))}
                  </div>
                  <div className="ring-summary-primary">
                    {t.guardRingPrefix} {ringDepth} / 256 ({ringPct}% {t.cappedSuffix} ·{" "}
                    {(result.stress.guard_peak_bytes / 1024).toFixed(1)} KB)
                  </div>
                  <div className="ring-summary-sub">
                    {t.upstreamQueuePrefix} {result.stress.upstream_peak_queue_depth} (
                    {t.unboundedLabel} · {(result.stress.upstream_peak_bytes / 1024).toFixed(1)} KB) ·{" "}
                    {t.shedLabel} {result.stress.guard_shed_events} · {t.evictedLabel}{" "}
                    {result.stress.guard_dropped_oldest}
                  </div>
                </div>
              </article>

              <article className="surface-card">
                <div className="section-head">
                  <strong className="card-heading">{t.axis2Title}</strong>
                  <span className={`status-tag ${walOk ? "status-pass" : "status-fail"}`}>
                    {result.wal_ledger.recovery_rate_pct}% {t.recoveredSuffix}
                  </span>
                </div>

                <div className="wal-stat-grid">
                  <div className="wal-stat-tile">
                    <span className="wal-stat-label">{t.walModeLabel}</span>
                    <span className="wal-stat-value">
                      {result.wal_ledger.wal_mode.toUpperCase()} · {result.wal_ledger.synchronous_mode}
                    </span>
                  </div>
                  <div className="wal-stat-tile">
                    <span className="wal-stat-label">{t.commitReductionLabel}</span>
                    <span className="wal-stat-value">
                      {result.wal_ledger.commit_reduction_pct.toFixed(1)}%
                    </span>
                    <span className="wal-stat-sub">
                      {t.unbatchedToBatched(
                        result.wal_ledger.unbatched_commits,
                        result.wal_ledger.batched_commits
                      )}
                    </span>
                  </div>
                  <div className="wal-stat-tile">
                    <span className="wal-stat-label">{t.crashSurvivalLabel}</span>
                    <span className="wal-stat-value">
                      {result.wal_ledger.recovered_after_crash} / {result.wal_ledger.committed_before_crash}
                    </span>
                    <span className="wal-stat-sub">
                      {t.inFlightRolledBack(result.wal_ledger.uncommitted_in_flight)}
                    </span>
                  </div>
                </div>

                <div className="hash-strip">
                  <div className="hash-strip-text">
                    <div>
                      {t.headShaLabel} {result.wal_ledger.head_hash}
                    </div>
                    <div className="hash-strip-meta">
                      {t.chainVerifiedLabel}
                      {String(result.wal_ledger.chain_verified)}
                    </div>
                  </div>
                  <button
                    type="button"
                    className="code-copy-inline"
                    aria-label={hashCopied ? copyStrings.copied : copyStrings.copy}
                    onClick={() => void handleCopyHash(result.wal_ledger.head_hash)}
                  >
                    {hashCopied ? <Check size={14} /> : <Copy size={14} />}
                  </button>
                </div>
              </article>
            </div>

            <div className="surface-card table-card">
              <div className="section-head">
                <strong className="card-heading">{t.sweepTitle}</strong>
                <span className="table-meta-summary">
                  {t.totalEventsLabel} {result.stress.total_events} · {t.memoryCapLabel}
                </span>
              </div>

              <div className="scroll-region" role="region" aria-label="Thermal burst stress sweep table" tabIndex={0}>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>{t.cols.step}</th>
                      <th className="num-col">{t.cols.temp}</th>
                      <th className="num-col">{t.cols.ram}</th>
                      <th>{t.cols.thermalState}</th>
                      <th className="num-col">{t.cols.upstreamQueue}</th>
                      <th className="num-col">{t.cols.guardRing}</th>
                      <th className="num-col">{t.cols.shed}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {result.stress.points.map((pt, idx) => (
                      <tr key={`stress-pt-${idx}-${pt.step}`}>
                        <td>{pt.step}</td>
                        <td className="num-col">{pt.cpu_temp_c.toFixed(1)}</td>
                        <td className="num-col">{Math.round(pt.ram_used_mb).toLocaleString()}</td>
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
                        <td className="num-col">{pt.upstream_unbounded_queue_depth}</td>
                        <td className="num-col">{pt.guard_ring_depth} / 256</td>
                        <td className="num-col">{pt.guard_shed_count}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
