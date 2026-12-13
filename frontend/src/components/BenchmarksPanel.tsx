import type { BenchmarksResponse } from "../types/api";

export function BenchmarksPanel({ benchmarks, error }: { benchmarks: BenchmarksResponse | null; error: string | null }) {
  if (!benchmarks) {
    return (
      <section className="surface-card" aria-label="Sealed External Benchmarks">
        {error ? <p role="alert" className="inline-error">Benchmark verification failed. {error}</p>
          : <p className="section-desc">Loading verified 3-tier benchmark provenance...</p>}
      </section>
    );
  }

  const gateEntries = Object.entries(benchmarks.ci_gates);
  const t1 = benchmarks.tier1;
  const t2 = benchmarks.tier2 as Record<string, unknown>;
  const t3 = benchmarks.tier3;

  return (
    <section className="surface-card" aria-label="Sealed External Benchmarks">
      <div className="section-head">
        <div>
          <h2 className="section-title">3-Tier Sealed External Blind Benchmarks</h2>
          <p className="section-desc">
            Provenance-verified against Delgan/loguru@{benchmarks.upstream_commit.slice(0, 8)} and outside-repo SHA-256 manifests.
          </p>
        </div>
        <span className={`status-tag ${benchmarks.all_ci_gates_passed ? "status-pass" : "status-fail"}`}>
          {gateEntries.filter(([, ok]) => ok).length}/{gateEntries.length} CI Gates Passed
        </span>
      </div>

      <div className="scroll-region" role="region" aria-label="Three-tier benchmark comparison table" tabIndex={0}>
        <table className="data-table">
          <thead>
            <tr>
              <th>Tier & Dataset</th>
              <th>Metric</th>
              <th>Delgan/loguru Baseline</th>
              <th>Hardened PiTelemetrySink</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Tier 1: HDFS Log Blocks (MIT)</td>
              <td>Peak Buffer Depth ({String(t1.hdfs_blocks_evaluated)} events)</td>
              <td>{String(t1.hdfs_upstream_unbounded_depth)} (unbounded)</td>
              <td>{String(t1.hdfs_guard_peak_depth)} / {String(t1.hdfs_ring_capacity)} cap</td>
            </tr>
            <tr>
              <td>Tier 1: Llama-4 Bilingual Eval (MIT)</td>
              <td>Strict RFC-8259 JSON Validity</td>
              <td>{String(t1.bilingual_eval_upstream_rfc8259_pct)}%</td>
              <td>{String(t1.bilingual_eval_rfc8259_pct)}%</td>
            </tr>
            <tr>
              <td>Tier 1: Hexcore vLLM Logs (Apache-2.0)</td>
              <td>ANSI / Control Clean Rate</td>
              <td>{String(t1.vllm_upstream_ansi_clean_pct)}%</td>
              <td>{String(t1.vllm_guard_ansi_clean_pct)}%</td>
            </tr>
            <tr>
              <td>Tier 2: Prompt Injections (Apache-2.0)</td>
              <td>Log Forge / ANSI Leaks ({String(t2.adversarial_cases_total)} cases)</td>
              <td>{String(t2.upstream_forge_or_leak_count)} leaks</td>
              <td>{String(t2.guard_forge_or_leak_count)} leaks</td>
            </tr>
            <tr>
              <td>Tier 3: Subprocess Crash WAL</td>
              <td>Committed Recovery / Commit Reduction</td>
              <td>{String(t3.wal_unbatched_commits)} individual SQLite commits</td>
              <td>{String(t3.wal_recovery_rate_pct)}% / {String(t3.wal_commit_reduction_pct)}% fewer commits</td>
            </tr>
            <tr>
              <td>Tier 3: 15-Class OOD Redaction</td>
              <td>Secret Recall / Benign Decoy FPR</td>
              <td>Not measured</td>
              <td>{String(t3.redaction_recall_pct)}% recall / {String(t3.redaction_benign_fpr_pct)}% FPR</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div className="scroll-region" role="region" aria-label="10 CI acceptance gates" tabIndex={0}>
        <table className="data-table">
          <thead>
            <tr>
              <th>CI Gate</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {gateEntries.map(([gate, passed], idx) => (
              <tr key={`gate-${idx}-${gate}`}>
                <td className="hash-cell">{gate}</td>
                <td>
                  <span className={`status-tag ${passed ? "status-pass" : "status-fail"}`}>
                    {passed ? "PASS" : "FAIL"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="hash-cell">Metrics SHA-256: {benchmarks.metrics_sha256}</div>
    </section>
  );
}
