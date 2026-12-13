import { useEffect, useMemo, useRef, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Plus,
  Search,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { inspectCustom, inspectPreset } from "../api/client";
import { DICTIONARIES, localizePreset, type Lang } from "../i18n";
import type { InspectResponse, PresetSummary } from "../types/api";
import { JsonCodeBlock } from "./JsonCodeBlock";

interface TelemetryInspectorProps {
  lang: Lang;
  presets: PresetSummary[];
  initialInspection: InspectResponse | null;
  selectedPresetId: string;
  onSelectPresetId: (presetId: string) => void;
  onInspectionChange: (inspection: InspectResponse | null) => void;
}

export function TelemetryInspector({
  lang,
  presets,
  initialInspection,
  selectedPresetId,
  onSelectPresetId,
  onInspectionChange,
}: TelemetryInspectorProps) {
  const t = DICTIONARIES[lang].inspector;

  const [inspection, setInspection] = useState<InspectResponse | null>(initialInspection);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [rawOpen, setRawOpen] = useState<boolean>(false);
  const [customOpen, setCustomOpen] = useState<boolean>(false);
  const [railCollapsed, setRailCollapsed] = useState<boolean>(false);
  const [filterText, setFilterText] = useState<string>("");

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

  const filteredPresets = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return presets;
    return presets.filter((p) => {
      const loc = localizePreset(lang, p.preset_id, p);
      return (
        p.title.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        loc.title.toLowerCase().includes(q) ||
        loc.category.toLowerCase().includes(q)
      );
    });
  }, [presets, filterText, lang]);

  const activePreset = presets.find((p) => p.preset_id === selectedPresetId) ?? null;
  const activeCopy = activePreset
    ? localizePreset(lang, activePreset.preset_id, activePreset)
    : inspection
      ? { title: inspection.title, category: "Custom", description: inspection.description }
      : null;

  const upstream = inspection?.upstream;
  const guard = inspection?.guard;
  const upstreamLabel = upstream && (upstream.logged_output ? upstream.status : "FAILED");
  const missing = !upstream?.logged_output.trim() || Boolean(upstream.error);
  const flagged =
    upstream?.contains_raw_newline_injection ||
    upstream?.contains_raw_ansi_escape ||
    upstream?.emitted_non_rfc8259_nan ||
    upstream?.plaintext_secret_leaked;
  const baselineStatus = missing ? "FAILED" : flagged ? "VULNERABLE" : upstreamLabel;
  const outputOnly = baselineStatus === "PASSED" && upstream?.unbounded_queue_risk;
  const upstreamIsSafe = baselineStatus === "PASSED" && !outputOnly;
  const guardIsSafe = Boolean(
    guard && !guard.error && (guard.status === "PASSED" || guard.status === "SHED_PROTECTED")
  );

  const totalDurationMs = guard
    ? (guard.stages.reduce((acc, s) => acc + s.duration_us, 0) / 1000).toFixed(2)
    : "0.00";

  return (
    <div className={`workbench-grid ${railCollapsed ? "rail-collapsed" : ""}`}>
      <aside className="master-rail" aria-label={t.railHeader}>
        <div className="rail-header">
          {!railCollapsed && (
            <span className="rail-heading">
              {t.railHeader} ({presets.length})
            </span>
          )}
          <button
            type="button"
            className="rail-toggle-btn"
            aria-label={railCollapsed ? t.expandRail : t.collapseRail}
            onClick={() => setRailCollapsed((c) => !c)}
          >
            {railCollapsed ? <ChevronRight size={15} /> : <ChevronLeft size={15} />}
          </button>
        </div>

        {!railCollapsed && (
          <>
            <div className="rail-search">
              <Search size={13} className="rail-search-icon" aria-hidden="true" />
              <input
                type="search"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder={t.filterPlaceholder}
                aria-label={t.filterPlaceholder}
              />
            </div>

            <div className="preset-list" role="group" aria-label="Pi 4B telemetry presets">
              {filteredPresets.length === 0 ? (
                <div className="empty-state-compact">
                  <p>{t.emptyFilterTitle}</p>
                  <button
                    type="button"
                    className="action-btn secondary"
                    onClick={() => setFilterText("")}
                  >
                    {t.emptyFilterReset}
                  </button>
                </div>
              ) : (
                filteredPresets.map((preset, idx) => {
                  const copy = localizePreset(lang, preset.preset_id, preset);
                  const active = selectedPresetId === preset.preset_id;
                  return (
                    <button
                      key={`preset-${idx}-${preset.preset_id}`}
                      type="button"
                      className={`preset-item ${active ? "is-active" : ""}`}
                      aria-pressed={active}
                      onClick={() => void handlePresetSelect(preset.preset_id)}
                    >
                      <span className="preset-item-title">{copy.title}</span>
                      <span className="preset-item-meta">
                        <span>{copy.category}</span>
                        <span>·</span>
                        <span>{preset.cpu_temp_c.toFixed(1)}°C</span>
                        <span>·</span>
                        <span>{Math.round(preset.ram_used_mb)} MB</span>
                      </span>
                    </button>
                  );
                })
              )}
            </div>

            <div className="rail-footer">
              <button
                type="button"
                className="rail-cta-btn"
                aria-expanded={customOpen}
                onClick={() => setCustomOpen((v) => !v)}
              >
                <Plus size={14} />
                {t.customProbeBtn}
              </button>
            </div>
          </>
        )}
      </aside>

      <section className="detail-pane" aria-label="Telemetry Inspector">
        <div className="context-header">
          <div className="context-header-copy">
            <h2 className="context-title">
              {activeCopy?.title ?? t.loadingSkeleton}
            </h2>
            <p className="context-desc">{activeCopy?.description ?? ""}</p>
          </div>
          <div className="context-meta-chips">
            {loading && <span className="status-tag status-warn">{t.evaluating}</span>}
            {activePreset && (
              <span className="meta-pill">
                {activePreset.level} · {activePreset.cpu_temp_c.toFixed(1)}°C ·{" "}
                {Math.round(activePreset.ram_used_mb)} MB
              </span>
            )}
          </div>
        </div>

        {error && (
          <div className="inline-error inline-error-row" role="alert">
            <span>{error}</span>
            <button
              type="button"
              className="action-btn secondary"
              onClick={() => void handlePresetSelect(selectedPresetId === "custom" ? "crlf-ansi-log-forging" : selectedPresetId)}
            >
              {t.retry}
            </button>
          </div>
        )}

        {loading && !inspection && (
          <div className="skeleton-stack" aria-busy="true" aria-label={t.loadingSkeleton}>
            <div className="pipeline-strip">
              {Array.from({ length: 5 }).map((_, i) => (
                <div key={`sk-p-${i}`} className="skeleton-block skeleton-stage" />
              ))}
            </div>
            <div className="diff-grid">
              <div className="skeleton-block skeleton-diff" />
              <div className="skeleton-block skeleton-diff" />
            </div>
          </div>
        )}

        {inspection && upstream && guard && (
          <>
            <div className="pipeline-strip" aria-label="Hardened sink pipeline stages">
              {guard.stages.map((stage, idx) => (
                <div key={`stage-${idx}-${stage.stage}`} className="pipeline-step">
                  <div className="pipeline-step-head">
                    <span className="pipeline-stage-name">
                      {t.stages[stage.stage] ?? stage.stage.replace(/_/g, " ")}
                    </span>
                    <span
                      className={`status-tag ${
                        stage.status === "BLOCKED"
                          ? "status-fail"
                          : stage.status === "SHED" ||
                              stage.status === "REDACTED" ||
                              stage.status === "SANITIZED"
                            ? "status-warn"
                            : "status-pass"
                      }`}
                    >
                      {t.stageStatus[stage.status] ?? stage.status}
                    </span>
                  </div>
                  <span className="pipeline-step-detail">{stage.detail}</span>
                </div>
              ))}
            </div>

            <div className="diff-grid">
              <article
                className={`diff-card ${
                  outputOnly ? "diff-card-neutral" : upstreamIsSafe ? "diff-card-pass" : "diff-card-fail"
                }`}
              >
                <div className="diff-card-head">
                  <div className="diff-card-title-row">
                    <strong>{t.upstreamTitle}</strong>
                    <span
                      className={`status-tag ${
                        outputOnly ? "status-neutral" : upstreamIsSafe ? "status-pass" : "status-fail"
                      }`}
                    >
                      {upstreamIsSafe ? <CheckCircle2 size={13} /> : <ShieldAlert size={13} />}
                      {outputOnly
                        ? t.verdictStatus["OUTPUT ONLY"]
                        : t.verdictStatus[baselineStatus ?? "FAILED"] ?? baselineStatus}
                    </span>
                  </div>
                  <div className="tag-strip">
                    {upstream.contains_raw_newline_injection && (
                      <span className="micro-tag micro-tag-fail">{t.tags.crlfInjection}</span>
                    )}
                    {upstream.contains_raw_ansi_escape && (
                      <span className="micro-tag micro-tag-fail">{t.tags.rawAnsiEscape}</span>
                    )}
                    {upstream.emitted_non_rfc8259_nan && (
                      <span className="micro-tag micro-tag-fail">{t.tags.nonRfc8259Nan}</span>
                    )}
                    {upstream.plaintext_secret_leaked && (
                      <span className="micro-tag micro-tag-fail">{t.tags.plaintextSecretLeak}</span>
                    )}
                    {upstream.unbounded_queue_risk && (
                      <span className="micro-tag micro-tag-neutral">{t.tags.unboundedQueue}</span>
                    )}
                  </div>
                </div>
                <JsonCodeBlock
                  content={upstream.logged_output || upstream.error || t.noOutputEmitted}
                  mode={upstreamIsSafe ? "plain" : "upstream"}
                  copyLabel={t.copy}
                  copiedLabel={t.copied}
                />
              </article>

              <article className={`diff-card ${guardIsSafe ? "diff-card-pass" : "diff-card-fail"}`}>
                <div className="diff-card-head">
                  <div className="diff-card-title-row">
                    <strong>{t.guardTitle}</strong>
                    <span className={`status-tag ${guardIsSafe ? "status-pass" : "status-fail"}`}>
                      {guardIsSafe ? <ShieldCheck size={13} /> : <AlertTriangle size={13} />}
                      {t.verdictStatus[guard.status] ?? guard.status}
                    </span>
                  </div>
                  <div className="tag-strip">
                    <span className="micro-tag micro-tag-neutral">{guard.thermal_state}</span>
                    <span className="micro-tag micro-tag-neutral">{guard.ram_pressure_state}</span>
                    <span className="micro-tag micro-tag-neutral">
                      {t.tags.ringPrefix} {guard.ring_size}/{guard.ring_capacity}
                    </span>
                    {guard.total_redactions > 0 && (
                      <span className="micro-tag micro-tag-warn">
                        {t.tags.redactedPrefix} {guard.total_redactions} ({guard.redaction_classes_hit.join(", ")})
                      </span>
                    )}
                  </div>
                </div>
                <JsonCodeBlock
                  content={
                    guard.error ??
                    (guard.shed_reason
                      ? `${guard.shed_reason}\n\n${guard.serialized_json}`
                      : guard.serialized_json)
                  }
                  mode="guard"
                  copyLabel={t.copy}
                  copiedLabel={t.copied}
                />
              </article>
            </div>

            <div className="forensic-bar">
              <button
                type="button"
                className="forensic-trigger"
                aria-expanded={rawOpen}
                onClick={() => setRawOpen((v) => !v)}
              >
                <span className="forensic-trigger-left">
                  {rawOpen ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                  <span>{t.forensicDrawerTitle}</span>
                </span>
                <span className="forensic-digest-preview">
                  sha256: {guard.record_sha256.slice(0, 12)}…{guard.record_sha256.slice(-4)} ·{" "}
                  {guard.record_bytes} {t.bytesUnit} · {totalDurationMs} ms
                </span>
              </button>
              <div className={`disclosure-body ${rawOpen ? "open" : ""}`} inert={!rawOpen}>
                <div className="disclosure-inner forensic-inner">
                  <JsonCodeBlock
                    content={JSON.stringify(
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
                    mode="plain"
                    copyLabel={t.copy}
                    copiedLabel={t.copied}
                    maxHeight={200}
                  />
                </div>
              </div>
            </div>
          </>
        )}

        <div className={`disclosure-body ${customOpen ? "open" : ""}`} inert={!customOpen}>
          <div className="disclosure-inner">
            <div className="surface-card custom-probe-card">
              <div className="section-head">
                <strong>{t.customProbeBtn}</strong>
              </div>
              <div className="form-grid">
                <div className="field">
                  <label htmlFor="custom-level">{t.customForm.level}</label>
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
                  <label htmlFor="custom-ram">{t.customForm.ramUsed}</label>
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
                  <label htmlFor="custom-temp">{t.customForm.cpuTemp}</label>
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
                <div className="field field-span-all">
                  <label htmlFor="custom-msg">{t.customForm.message}</label>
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
                <div className="field field-span-all">
                  <label htmlFor="custom-extra">{t.customForm.extraJson}</label>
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
                <div className="field field-span-all">
                  <label htmlFor="custom-safety" className="checkbox-label">
                    <input
                      id="custom-safety"
                      type="checkbox"
                      checked={isCriticalSafety}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        setIsCriticalSafety(checked);
                        scheduleCustomInspect(level, message, extraJson, ramUsedMb, cpuTempC, checked);
                      }}
                    />
                    {t.customForm.safetyBypass}
                  </label>
                </div>
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
