import { useEffect, useRef, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { auditSecurity } from "../api/client";
import { DICTIONARIES, type Lang } from "../i18n";
import type { SecurityAuditResponse } from "../types/api";
import { JsonCodeBlock } from "./JsonCodeBlock";

function buildDemoAuditLog(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  const hex = Array.from(bytes, (v) => v.toString(16).padStart(2, "0")).join("");
  const openaiDemo = "sk-proj-" + hex.slice(0, 32);
  const awsDemo = "AKIA" + hex.slice(32).toUpperCase();
  return `inference_req=ok\r\nCRITICAL | fake=1\x1b[31m | openai=${openaiDemo} aws=${awsDemo}`;
}

export function SecurityRedactionPanel({
  lang,
  supportedClasses,
}: {
  lang: Lang;
  supportedClasses: string[];
}) {
  const t = DICTIONARIES[lang].security;
  const copyStrings = DICTIONARIES[lang].inspector;

  const [payloadText, setPayloadText] = useState<string>('{"node":"pi4b-01","status":"nominal"}');
  const [logText, setLogText] = useState<string>(buildDemoAuditLog);
  const [idempotencyKey, setIdempotencyKey] = useState<string>("audit-probe-01");
  const [recordReplay, setRecordReplay] = useState<boolean>(false);

  const [result, setResult] = useState<SecurityAuditResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  async function runAudit(
    nextPayload = payloadText,
    nextLog = logText,
    nextKey = idempotencyKey,
    nextRecord = recordReplay
  ) {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true);
    setError(null);
    try {
      const res = await auditSecurity(
        {
          payload_text: nextPayload,
          log_text: nextLog,
          idempotency_key: nextKey.trim() || null,
          record_replay: nextRecord,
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

  useEffect(() => {
    void runAudit();
    return () => abortRef.current?.abort();
  }, []);

  return (
    <div className="single-workspace">
      <div className="context-header">
        <div className="context-header-copy">
          <h2 className="context-title">{t.title}</h2>
          <p className="context-desc">{t.subtitle}</p>
        </div>
        <button type="button" className="action-btn" disabled={loading} onClick={() => void runAudit()}>
          <ShieldCheck size={14} />
          {loading ? t.runningBtn : t.runBtn}
        </button>
      </div>

      <section className="surface-card" aria-label="Security and 15-Class Redaction Firewall">
        <div className="bento-2">
          <div className="field">
            <label htmlFor="sec-payload">{t.payloadLabel}</label>
            <textarea
              id="sec-payload"
              rows={3}
              value={payloadText}
              onChange={(e) => setPayloadText(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="sec-log">{t.logStreamLabel}</label>
            <textarea
              id="sec-log"
              rows={3}
              value={logText}
              onChange={(e) => setLogText(e.target.value)}
            />
          </div>
        </div>

        <div className="form-grid">
          <div className="field">
            <label htmlFor="sec-key">{t.replayKeyLabel}</label>
            <input
              id="sec-key"
              type="text"
              value={idempotencyKey}
              onChange={(e) => setIdempotencyKey(e.target.value)}
            />
          </div>
          <div className="field field-align-end">
            <label htmlFor="sec-record" className="checkbox-label">
              <input
                id="sec-record"
                type="checkbox"
                checked={recordReplay}
                onChange={(e) => setRecordReplay(e.target.checked)}
              />
              {t.recordReplayLabel}
            </label>
          </div>
          <div className="field field-align-end">
            <button
              type="button"
              className="action-btn secondary"
              onClick={() => {
                const bad = '{"metric": NaN, "dup": 1, "dup": 2}';
                setPayloadText(bad);
                void runAudit(bad, logText, idempotencyKey, recordReplay);
              }}
            >
              {t.nonRfcTrapBtn}
            </button>
          </div>
        </div>

        {error && (
          <div className="inline-error" role="alert">
            {error}
          </div>
        )}

        {loading && !result && (
          <div className="bento-2" aria-busy="true">
            <div className="skeleton-block skeleton-diff" />
            <div className="skeleton-block skeleton-diff" />
          </div>
        )}

        {result && (
          <div className="bento-2">
            <article className={`diff-card ${result.admission_accepted ? "diff-card-pass" : "diff-card-fail"}`}>
              <div className="diff-card-head">
                <div className="diff-card-title-row">
                  <strong>{t.admissionTitle}</strong>
                  <span className={`status-tag ${result.admission_accepted ? "status-pass" : "status-fail"}`}>
                    {result.admission_accepted
                      ? t.admitted
                      : result.pickle_blocked
                        ? t.pickleBlocked
                        : t.rejected}
                  </span>
                </div>
                <p className="context-desc">{result.admission_reason}</p>
                <div className="tag-strip">
                  <span
                    className={`micro-tag ${
                      !result.replay_accepted
                        ? "micro-tag-fail"
                        : recordReplay && idempotencyKey.trim()
                          ? "micro-tag-pass"
                          : "micro-tag-neutral"
                    }`}
                  >
                    {result.replay_reason}
                  </span>
                  <span className="micro-tag micro-tag-neutral">
                    {t.crlfNeutralized} {result.crlf_neutralized}
                  </span>
                  <span className="micro-tag micro-tag-neutral">
                    {t.ansiStripped} {result.ansi_stripped}
                  </span>
                </div>
              </div>
            </article>

            <article className="diff-card diff-card-pass">
              <div className="diff-card-head">
                <div className="diff-card-title-row">
                  <strong>{t.redactedOutputTitle}</strong>
                  <span className="status-tag status-warn">
                    {result.total_redactions} {t.maskedSuffix}
                  </span>
                </div>
              </div>
              <JsonCodeBlock
                content={result.redacted_log_text}
                mode="guard"
                copyLabel={copyStrings.copy}
                copiedLabel={copyStrings.copied}
                maxHeight={180}
              />
            </article>
          </div>
        )}

        <div className="classes-section">
          <div className="gauge-label">{t.classesHeader}</div>
          <div className="tag-strip" aria-label="15 supported redaction classes">
            {supportedClasses.map((cls, idx) => {
              const hit = Boolean(result?.categories_hit.includes(cls));
              return (
                <span
                  key={`cls-${idx}-${cls}`}
                  className={`micro-tag ${hit ? "micro-tag-warn" : "micro-tag-neutral"}`}
                >
                  {cls}
                </span>
              );
            })}
          </div>
        </div>
      </section>
    </div>
  );
}
