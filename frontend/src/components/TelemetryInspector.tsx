import { useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, ShieldAlert, ShieldCheck } from "lucide-react";
import { inspectCustom, inspectPreset } from "../api/client";
import type { InspectResponse, PresetSummary } from "../types/api";

const STAGE_LABELS: Record<string, string> = {
  thermal_and_ram_governor: "Thermal & RAM",
  dos_budget_guard: "DoS Budget",
  injection_firewall: "Log Firewall",
  redaction_15class: "15-Class Redact",
  strict_rfc8259_serialize: "RFC-8259 JSON",
};

interface TelemetryInspectorProps {
  presets: PresetSummary[];
  initialInspection: InspectResponse | null;
  selectedPresetId: string;
  onSelectPresetId: (presetId: string) => void;
  onInspectionChange: (inspection: InspectResponse | null) => void;
}

export function TelemetryInspector({
  presets,
  initialInspection,
  selectedPresetId,
  onSelectPresetId,
  onInspectionChange,
}: TelemetryInspectorProps) {
  const [inspection, setInspection] = useState<InspectResponse | null>(initialInspection);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [rawOpen, setRawOpen] = useState<boolean>(false);
  const [customOpen, setCustomOpen] = useState<boolean>(false);

  const [level, setLevel] = useState<string>("WARNING");
  const [message, setMessage] = useState<string>(
    "sensor_probe=imu_z\r\n2026-12-13 | CRITICAL | forged_entry=1\x1b[31m"
  );
  const [extraJson, setExtraJson] = useState<string>('{"imu_z": NaN, "node": "pi4b-01"}');
  const [ramUsedMb, setRamUsedMb] = useState<number>(1820);
  const [cpuTempC, setCpuTempC] = useState<number>(62.0);
  const [isCriticalSafety, setIsCriticalSafety] = useState<boolean>(false);

  const abortRef = useRef<AbortController | null>(null);
  const customTimerRef = useRef<number | null>(null);

  useEffect(() => {
    // A tab switch can cancel the initial probe. Restart only the selected, missing result.
    if (presets.length && selectedPresetId !== "custom" && !initialInspection && !abortRef.current) {
      void handlePresetSelect(selectedPresetId);
    }
  }, [presets, selectedPresetId, initialInspection]);

  useEffect(() => {
    return () => {
      abortRef.current?.abort();
      abortRef.current = null;
      if (customTimerRef.current !== null) {
        window.clearTimeout(customTimerRef.current);
      }
    };
  }, []);

  async function handlePresetSelect(presetId: string) {
    if (customTimerRef.current !== null) window.clearTimeout(customTimerRef.current);
    setInspection(null);
    onInspectionChange(null);
    onSelectPresetId(presetId);
    setError(null);
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setLoading(true);
    try {
      const res = await inspectPreset(presetId, ctrl.signal);
      if (ctrl.signal.aborted) return;
      setInspection(res);
      onInspectionChange(res);
    } catch (err) {
      if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
        setError((err as Error).message);
      }
    } finally {
      if (!ctrl.signal.aborted) setLoading(false);
    }
  }

  function scheduleCustomInspect(
    nextLevel: string,
    nextMessage: string,
    nextExtra: string,
    nextRam: number,
    nextTemp: number,
    nextSafety: boolean
  ) {
    if (customTimerRef.current !== null) {
      window.clearTimeout(customTimerRef.current);
    }
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    setError(null);
    setLoading(true);
    setInspection(null);
    onInspectionChange(null);
    onSelectPresetId("custom");
    customTimerRef.current = window.setTimeout(async () => {
      try {
        const res = await inspectCustom(
          {
            level: nextLevel,
            message: nextMessage,
            extra_json: nextExtra,
            ram_used_mb: nextRam,
            cpu_temp_c: nextTemp,
            is_critical_safety_event: nextSafety,
          },
          ctrl.signal
        );
        if (ctrl.signal.aborted) return;
        setInspection(res);
        onInspectionChange(res);
      } catch (err) {
        if (!ctrl.signal.aborted && (err as Error).name !== "AbortError") {
          setError((err as Error).message);
        }
      } finally {
        if (!ctrl.signal.aborted) setLoading(false);
      }
    }, 260);
  }

  const upstream = inspection?.upstream;
  const guard = inspection?.guard;
  const upstreamLabel = upstream && (upstream.logged_output ? upstream.status : "FAILED");
  const missing = !upstream?.logged_output.trim() || Boolean(upstream.error);
  const flagged = upstream?.contains_raw_newline_injection || upstream?.contains_raw_ansi_escape
    || upstream?.emitted_non_rfc8259_nan || upstream?.plaintext_secret_leaked;
  const baselineStatus = missing ? "FAILED" : flagged ? "VULNERABLE" : upstreamLabel;
  const outputOnly = baselineStatus === "PASSED" && upstream?.unbounded_queue_risk;
  const upstreamIsSafe = baselineStatus === "PASSED" && !outputOnly;
  const guardIsSafe = Boolean(guard && !guard.error && (guard.status === "PASSED" || guard.status === "SHED_PROTECTED"));

  return (
    <section className="surface-card" aria-label="Telemetry Inspector">
      <div className="section-head">
        <div>
          <h2 className="section-title">Side-by-Side Edge Telemetry Inspector</h2>
          <p className="section-desc">
            Compare unmodified Delgan/loguru against Hardened PiTelemetrySink across Pi 4B presets.
          </p>
        </div>
        {loading && <span className="status-tag status-info">Evaluating...</span>}
      </div>

      <div className="preset-strip" role="group" aria-label="Pi 4B telemetry presets">
        {presets.map((preset, idx) => (
          <button
            key={`preset-${idx}-${preset.preset_id}`}
            type="button"
            className="preset-pill"
            aria-pressed={selectedPresetId === preset.preset_id}
            onClick={() => handlePresetSelect(preset.preset_id)}
          >
            {preset.title}
          </button>
        ))}
      </div>

      {error && (
        <div className="inline-error" role="alert">
          {error}
        </div>
      )}

      {inspection && upstream && guard && (
        <>
          <div className="pipeline-strip" aria-label="Hardened sink pipeline stages">
            {guard.stages.map((stage, idx) => (
              <div key={`stage-${idx}-${stage.stage}`} className="pipeline-step">
                <div className="pipeline-step-head">
                  <span>{STAGE_LABELS[stage.stage] ?? stage.stage.replace(/_/g, " ")}</span>
                  <span
                    className={`status-tag ${
                      stage.status === "BLOCKED"
                        ? "status-fail"
                        : stage.status === "SHED" || stage.status === "REDACTED" || stage.status === "SANITIZED"
                          ? "status-warn"
                          : "status-pass"
                    }`}
                  >
                    {stage.status}
                  </span>
                </div>
                <span className="pipeline-step-detail">{stage.detail}</span>
              </div>
            ))}
          </div>

          <div className="split-2">
            <article className={`verdict-box ${outputOnly ? "" : upstreamIsSafe ? "verdict-pass" : "verdict-fail"}`}>
              <div className="section-head">
                <strong>Unmodified Delgan/loguru</strong>
                <span className={`status-tag ${outputOnly ? "status-info" : upstreamIsSafe ? "status-pass" : "status-fail"}`}>
                  {upstreamIsSafe ? <CheckCircle2 size={14} /> : <ShieldAlert size={14} />}
                  {outputOnly ? "OUTPUT ONLY" : baselineStatus}
                </span>
              </div>
              <div className="preset-strip">
                {upstream.contains_raw_newline_injection && (
                  <span className="status-tag status-fail">CRLF Injection</span>
                )}
                {upstream.contains_raw_ansi_escape && (
                  <span className="status-tag status-fail">Raw ANSI Escape</span>
                )}
                {upstream.emitted_non_rfc8259_nan && (
                  <span className="status-tag status-fail">Non-RFC-8259 NaN/Inf</span>
                )}
                {upstream.plaintext_secret_leaked && (
                  <span className="status-tag status-fail">Plaintext Secret Leak</span>
                )}
                {upstream.unbounded_queue_risk && (
                  <span className="status-tag status-warn">Unbounded SimpleQueue</span>
                )}
              </div>
              <pre className="mono-block">
                {upstream.logged_output || upstream.error || "No serialized output emitted"}
              </pre>
            </article>

            <article className={`verdict-box ${guardIsSafe ? "verdict-pass" : "verdict-fail"}`}>
              <div className="section-head">
                <strong>Hardened PiTelemetrySink</strong>
                <span className={`status-tag ${guardIsSafe ? "status-pass" : "status-fail"}`}>
                  {guardIsSafe ? <ShieldCheck size={14} /> : <AlertTriangle size={14} />}
                  {guard.status}
                </span>
              </div>
              <div className="preset-strip">
                <span className="status-tag status-info">{guard.thermal_state}</span>
                <span className="status-tag status-info">{guard.ram_pressure_state}</span>
                <span className="status-tag status-info">
                  Ring {guard.ring_size}/{guard.ring_capacity}
                </span>
                {guard.total_redactions > 0 && (
                  <span className="status-tag status-warn">
                    Redacted {guard.total_redactions} ({guard.redaction_classes_hit.join(", ")})
                  </span>
                )}
              </div>
              <pre className="mono-block">
                {guard.error ?? (guard.shed_reason ? `${guard.shed_reason}\n\n${guard.serialized_json}` : guard.serialized_json)}
              </pre>
            </article>
          </div>

          <button
            type="button"
            className="disclosure-btn"
            aria-expanded={rawOpen}
            onClick={() => setRawOpen((v) => !v)}
          >
            {rawOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
            Raw Forensic Metadata & SHA-256 Digest
          </button>
          <div className={`disclosure-body ${rawOpen ? "open" : ""}`} inert={!rawOpen}>
            <div className="disclosure-inner">
              <pre className="mono-block">
                {JSON.stringify(
                  {
                    preset_id: inspection.preset_id,
                    record_sha256: guard.record_sha256,
                    record_bytes: guard.record_bytes,
                    crlf_neutralized: guard.crlf_neutralized,
                    ansi_stripped: guard.ansi_stripped,
                    non_finite_floats_sanitized: guard.non_finite_floats_sanitized,
                  },
                  null,
                  2
                )}
              </pre>
            </div>
          </div>
        </>
      )}

      <button
        type="button"
        className="disclosure-btn"
        aria-expanded={customOpen}
        onClick={() => setCustomOpen((v) => !v)}
      >
        {customOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
        Custom Event Probe
      </button>
      <div className={`disclosure-body ${customOpen ? "open" : ""}`} inert={!customOpen}>
        <div className="disclosure-inner">
          <div className="form-grid" style={{ paddingTop: 6 }}>
            <div className="field">
              <label htmlFor="custom-level">Level</label>
              <select
                id="custom-level"
                value={level}
                onChange={(e) => {
                  const val = e.target.value;
                  setLevel(val);
                  scheduleCustomInspect(val, message, extraJson, ramUsedMb, cpuTempC, isCriticalSafety);
                }}
              >
                <option value="TRACE">TRACE</option>
                <option value="DEBUG">DEBUG</option>
                <option value="INFO">INFO</option>
                <option value="WARNING">WARNING</option>
                <option value="ERROR">ERROR</option>
                <option value="CRITICAL">CRITICAL</option>
              </select>
            </div>
            <div className="field">
              <label htmlFor="custom-ram">AI RAM Used (MB)</label>
              <input
                id="custom-ram"
                type="number"
                min={256}
                max={4096}
                value={ramUsedMb}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  setRamUsedMb(val);
                  scheduleCustomInspect(level, message, extraJson, val, cpuTempC, isCriticalSafety);
                }}
              />
            </div>
            <div className="field">
              <label htmlFor="custom-temp">Cortex-A72 Temp (C)</label>
              <input
                id="custom-temp"
                type="number"
                min={30}
                max={105}
                step={0.5}
                value={cpuTempC}
                onChange={(e) => {
                  const val = Number(e.target.value);
                  setCpuTempC(val);
                  scheduleCustomInspect(level, message, extraJson, ramUsedMb, val, isCriticalSafety);
                }}
              />
            </div>
            <div className="field" style={{ gridColumn: "1 / -1" }}>
              <label htmlFor="custom-msg">Telemetry Message</label>
              <textarea
                id="custom-msg"
                rows={2}
                value={message}
                onChange={(e) => {
                  const val = e.target.value;
                  setMessage(val);
                  scheduleCustomInspect(level, val, extraJson, ramUsedMb, cpuTempC, isCriticalSafety);
                }}
              />
            </div>
            <div className="field" style={{ gridColumn: "1 / -1" }}>
              <label htmlFor="custom-extra">Extra JSON Payload</label>
              <textarea
                id="custom-extra"
                rows={2}
                value={extraJson}
                onChange={(e) => {
                  const val = e.target.value;
                  setExtraJson(val);
                  scheduleCustomInspect(level, message, val, ramUsedMb, cpuTempC, isCriticalSafety);
                }}
              />
            </div>
            <div className="field">
              <label htmlFor="custom-safety">
                <input
                  id="custom-safety"
                  type="checkbox"
                  checked={isCriticalSafety}
                  onChange={(e) => {
                    const checked = e.target.checked;
                    setIsCriticalSafety(checked);
                    scheduleCustomInspect(level, message, extraJson, ramUsedMb, cpuTempC, checked);
                  }}
                  style={{ width: "auto", marginRight: 6 }}
                />
                Critical Safety Event Bypass
              </label>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
