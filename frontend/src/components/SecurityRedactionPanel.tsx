import { useEffect, useRef, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { auditSecurity } from "../api/client";
import type { SecurityAuditResponse } from "../types/api";

function buildDemoAuditLog(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(24));
  const hex = Array.from(bytes, (v) => v.toString(16).padStart(2, "0")).join("");
  const openaiDemo = "sk-proj-" + hex.slice(0, 32);
  const awsDemo = "AKIA" + hex.slice(32).toUpperCase();
  return `inference_req=ok\r\nCRITICAL | fake=1\x1b[31m | openai=${openaiDemo} aws=${awsDemo}`;
}

export function SecurityRedactionPanel({ supportedClasses }: { supportedClasses: string[] }) {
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
    setResult(null);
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

  function clearResult() {
    abortRef.current?.abort();
    setResult(null);
    setError(null);
    setLoading(false);
  }

  useEffect(() => {
    void runAudit();
    return () => abortRef.current?.abort();
  }, []);

  return (
    <section className="surface-card" aria-label="Security and 15-Class Redaction Firewall">
      <div className="section-head">
        <div>
          <h2 className="section-title">Anti-Pickle, RFC-8259 & 15-Class OOD Redaction Audit</h2>
          <p className="section-desc">
            Blocks pickle/YAML gadgets, enforces strict RFC-8259 JSON, neutralizes CRLF/ANSI injections, and masks 15 credential classes.
          </p>
        </div>
        <button type="button" className="action-btn" disabled={loading} onClick={() => void runAudit()}>
          <ShieldCheck size={14} />
          {loading ? "Auditing..." : "Run Security Audit"}
        </button>
      </div>

      <div className="split-2">
        <div className="field">
          <label htmlFor="sec-payload">Admission Payload (RFC-8259 / Anti-Pickle Probe)</label>
          <textarea
            id="sec-payload"
            rows={3}
            value={payloadText}
            onChange={(e) => { clearResult(); setPayloadText(e.target.value); }}
          />
        </div>
        <div className="field">
          <label htmlFor="sec-log">Untrusted Log Stream (CRLF / ANSI / Secret Probe)</label>
          <textarea
            id="sec-log"
            rows={3}
            value={logText}
            onChange={(e) => { clearResult(); setLogText(e.target.value); }}
          />
        </div>
      </div>

      <div className="form-grid">
        <div className="field">
          <label htmlFor="sec-key">Idempotency Replay Key</label>
          <input
            id="sec-key"
            type="text"
            value={idempotencyKey}
            onChange={(e) => { clearResult(); setIdempotencyKey(e.target.value); }}
          />
        </div>
        <div className="field" style={{ justifyContent: "flex-end" }}>
          <label htmlFor="sec-record">
            <input
              id="sec-record"
              type="checkbox"
              checked={recordReplay}
              onChange={(e) => { clearResult(); setRecordReplay(e.target.checked); }}
              style={{ width: "auto", marginRight: 6 }}
            />
            Record key in O(1) TTL Replay Fence
          </label>
        </div>
        <div className="field" style={{ justifyContent: "flex-end" }}>
          <button
            type="button"
            className="action-btn secondary"
            onClick={() => {
              const bad = '{"metric": NaN, "dup": 1, "dup": 2}';
              setPayloadText(bad);
              void runAudit(bad, logText, idempotencyKey, recordReplay);
            }}
          >
            Test Non-RFC-8259 Trap
          </button>
        </div>
      </div>

      {error && (
        <div className="inline-error" role="alert">
          {error}
        </div>
      )}

      {result && (
        <div className="split-2">
          <div className="verdict-box">
            <div className="section-head">
              <strong>Admission & Replay Fence</strong>
              <span className={`status-tag ${result.admission_accepted ? "status-pass" : "status-fail"}`}>
                {result.admission_accepted ? "ADMITTED" : result.pickle_blocked ? "PICKLE BLOCKED" : "REJECTED"}
              </span>
            </div>
            <p className="section-desc">{result.admission_reason}</p>
            <div className="preset-strip">
              <span className={`status-tag ${!result.replay_accepted ? "status-fail" : recordReplay && idempotencyKey.trim() ? "status-pass" : "status-info"}`}>
                {result.replay_reason}
              </span>
              <span className="status-tag status-info">CRLF neutralized: {result.crlf_neutralized}</span>
              <span className="status-tag status-info">ANSI stripped: {result.ansi_stripped}</span>
            </div>
          </div>

          <div className="verdict-box">
            <div className="section-head">
              <strong>Redacted Output</strong>
              <span className="status-tag status-info">
                {result.total_redactions} masked
              </span>
            </div>
            <pre className="mono-block">{result.redacted_log_text}</pre>
          </div>
        </div>
      )}

      <div className="preset-strip" aria-label="15 supported redaction classes">
        {supportedClasses.map((cls, idx) => (
          <span
            key={`cls-${idx}-${cls}`}
            className={`status-tag ${result?.categories_hit.includes(cls) ? "status-warn" : "status-info"}`}
          >
            {cls}
          </span>
        ))}
      </div>
    </section>
  );
}
