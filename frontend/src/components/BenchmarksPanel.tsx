import { DICTIONARIES, type Lang } from "../i18n";
import type { BenchmarksResponse } from "../types/api";

export function BenchmarksPanel({
  lang,
  benchmarks,
  error,
}: {
  lang: Lang;
  benchmarks: BenchmarksResponse | null;
  error: string | null;
}) {
  const t = DICTIONARIES[lang].benchmarks;

  if (!benchmarks) {
    return (
      <div className="single-workspace">
        <section className="surface-card" aria-label="Sealed External Benchmarks">
          {error ? (
            <p role="alert" className="inline-error">
              {t.failedPrefix} {error}
            </p>
          ) : (
            <div className="skeleton-stack" aria-busy="true" aria-label={t.loading}>
              <p className="context-desc">{t.loading}</p>
              <div className="skeleton-block skeleton-table" />
            </div>
          )}
        </section>
      </div>
    );
  }

  const gateEntries = Object.entries(benchmarks.ci_gates);
  const t1 = benchmarks.tier1;
  const t2 = benchmarks.tier2 as Record<string, unknown>;
  const t3 = benchmarks.tier3;

  return (
    <div className="single-workspace">
      <div className="context-header">
        <div className="context-header-copy">
          <h2 className="context-title">{t.title}</h2>
          <p className="context-desc">
            {t.subtitlePrefix}
            {benchmarks.upstream_commit.slice(0, 8)} {t.subtitleSuffix}
          </p>
        </div>
        <span className={`status-tag ${benchmarks.all_ci_gates_passed ? "status-pass" : "status-fail"}`}>
          {gateEntries.filter(([, ok]) => ok).length}/{gateEntries.length} {t.gatesPassedSuffix}
        </span>
      </div>

      <section className="surface-card table-card" aria-label="Sealed External Benchmarks">
        <div className="scroll-region" role="region" aria-label="Three-tier benchmark comparison table" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th>{t.cols.tierDataset}</th>
                <th>{t.cols.metric}</th>
                <th>{t.cols.baseline}</th>
                <th>{t.cols.hardened}</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td>{t.rows.hdfs}</td>
                <td>{t.rows.hdfsMetric(String(t1.hdfs_blocks_evaluated))}</td>
                <td>
                  {String(t1.hdfs_upstream_unbounded_depth)} ({t.rows.unbounded})
                </td>
                <td>
                  {String(t1.hdfs_guard_peak_depth)} / {String(t1.hdfs_ring_capacity)} {t.rows.cap}
                </td>
              </tr>
              <tr>
                <td>{t.rows.bilingual}</td>
                <td>{t.rows.bilingualMetric}</td>
                <td>{String(t1.bilingual_eval_upstream_rfc8259_pct)}%</td>
                <td>{String(t1.bilingual_eval_rfc8259_pct)}%</td>
              </tr>
              <tr>
                <td>{t.rows.vllm}</td>
                <td>{t.rows.vllmMetric}</td>
                <td>{String(t1.vllm_upstream_ansi_clean_pct)}%</td>
                <td>{String(t1.vllm_guard_ansi_clean_pct)}%</td>
              </tr>
              <tr>
                <td>{t.rows.injections}</td>
                <td>{t.rows.injectionsMetric(String(t2.adversarial_cases_total))}</td>
                <td>
                  {String(t2.upstream_forge_or_leak_count)} {t.rows.leaks}
                </td>
                <td>
                  {String(t2.guard_forge_or_leak_count)} {t.rows.leaks}
                </td>
              </tr>
              <tr>
                <td>{t.rows.wal}</td>
                <td>{t.rows.walMetric}</td>
                <td>
                  {String(t3.wal_unbatched_commits)} {t.rows.individualCommits}
                </td>
                <td>
                  {String(t3.wal_recovery_rate_pct)}% / {String(t3.wal_commit_reduction_pct)}%{" "}
                  {t.rows.fewerCommits}
                </td>
              </tr>
              <tr>
                <td>{t.rows.redaction}</td>
                <td>{t.rows.redactionMetric}</td>
                <td>{t.rows.notMeasured}</td>
                <td>
                  {String(t3.redaction_recall_pct)}% {t.rows.recall} / {String(t3.redaction_benign_fpr_pct)}%{" "}
                  {t.rows.fpr}
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div className="scroll-region" role="region" aria-label="10 CI acceptance gates" tabIndex={0}>
          <table className="data-table">
            <thead>
              <tr>
                <th>{t.cols.ciGate}</th>
                <th className="num-col">{t.cols.status}</th>
              </tr>
            </thead>
            <tbody>
              {gateEntries.map(([gate, passed], idx) => (
                <tr key={`gate-${idx}-${gate}`}>
                  <td className="hash-cell">{gate}</td>
                  <td className="num-col">
                    <span className={`status-tag ${passed ? "status-pass" : "status-fail"}`}>
                      {passed ? t.pass : t.fail}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="hash-strip">
          <div className="hash-strip-text">
            {t.metricsShaLabel} {benchmarks.metrics_sha256}
          </div>
        </div>
      </section>
    </div>
  );
}
