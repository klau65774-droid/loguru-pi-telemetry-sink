import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Activity, Moon, Sun } from "lucide-react";
import { fetchBenchmarks, fetchMeta, fetchPresets } from "./api/client";
import { BenchmarksPanel } from "./components/BenchmarksPanel";
import { SecurityRedactionPanel } from "./components/SecurityRedactionPanel";
import { StressWalLab } from "./components/StressWalLab";
import { TelemetryInspector } from "./components/TelemetryInspector";
import { useAnimatedNumber } from "./hooks/useAnimatedNumber";
import type { BenchmarksResponse, InspectResponse, MetaResponse, PresetSummary } from "./types/api";

type TabKey = "inspector" | "lab" | "security" | "benchmarks";

const TABS: readonly { key: TabKey; label: string }[] = [
  { key: "inspector", label: "Inspector" },
  { key: "lab", label: "Stress & WAL" },
  { key: "security", label: "Security" },
  { key: "benchmarks", label: "Benchmarks" },
];

export function App() {
  const [activeTab, setActiveTab] = useState<TabKey>("inspector");
  const [theme, setTheme] = useState<"light" | "dark">(() => {
    if (typeof document !== "undefined" && document.documentElement.dataset.theme === "light") {
      return "light";
    }
    return "dark";
  });

  const [meta, setMeta] = useState<MetaResponse | null>(null);
  const [presets, setPresets] = useState<PresetSummary[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>("nominal-edge-vlm-inference");
  const [initialInspect, setInitialInspect] = useState<InspectResponse | null>(null);
  const [benchmarks, setBenchmarks] = useState<BenchmarksResponse | null>(null);
  const [benchmarkError, setBenchmarkError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const tablistRef = useRef<HTMLDivElement | null>(null);
  const tabRefs = useRef<Record<TabKey, HTMLButtonElement | null>>({
    inspector: null,
    lab: null,
    security: null,
    benchmarks: null,
  });
  const [gliderStyle, setGliderStyle] = useState<{ x: number; y: number; w: number; h: number }>({
    x: 3,
    y: 3,
    w: 96,
    h: 28,
  });

  const updateGlider = useCallback(() => {
    const activeEl = tabRefs.current[activeTab];
    const containerEl = tablistRef.current;
    if (!activeEl || !containerEl) {
      return;
    }
    const left = activeEl.offsetLeft;
    const top = activeEl.offsetTop;
    const width = activeEl.offsetWidth;
    const height = activeEl.offsetHeight;
    setGliderStyle({ x: left, y: top, w: width, h: height });
  }, [activeTab]);

  useLayoutEffect(() => {
    updateGlider();
  }, [updateGlider]);

  useEffect(() => {
    const container = tablistRef.current;
    if (!container || typeof ResizeObserver === "undefined") {
      window.addEventListener("resize", updateGlider);
      return () => window.removeEventListener("resize", updateGlider);
    }
    const ro = new ResizeObserver(() => updateGlider());
    ro.observe(container);
    window.addEventListener("resize", updateGlider);
    return () => {
      ro.disconnect();
      window.removeEventListener("resize", updateGlider);
    };
  }, [updateGlider]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.documentElement.style.colorScheme = theme;
    try {
      localStorage.setItem("pi-log-theme", theme);
    } catch {
      // ignore storage failure
    }
  }, [theme]);

  useEffect(() => {
    const ctrl = new AbortController();
    async function bootstrap() {
      try {
        const [metaRes, presetsRes] = await Promise.all([
          fetchMeta(ctrl.signal),
          fetchPresets(ctrl.signal),
        ]);
        if (ctrl.signal.aborted) return;
        setMeta(metaRes);
        setPresets(presetsRes.presets);
      } catch (err) {
        if ((err as Error).name !== "AbortError") {
          setLoadError((err as Error).message);
        }
      }
    }
    void bootstrap();
    void fetchBenchmarks(ctrl.signal)
      .then((data) => {
        if (!ctrl.signal.aborted) setBenchmarks(data);
      })
      .catch((err: Error) => {
        if (!ctrl.signal.aborted) setBenchmarkError(err.message);
      });
    return () => ctrl.abort();
  }, []);

  function handleTabKeyDown(event: React.KeyboardEvent<HTMLButtonElement>, index: number) {
    let nextIdx = index;
    if (event.key === "ArrowRight") {
      nextIdx = (index + 1) % TABS.length;
    } else if (event.key === "ArrowLeft") {
      nextIdx = (index - 1 + TABS.length) % TABS.length;
    } else if (event.key === "Home") {
      nextIdx = 0;
    } else if (event.key === "End") {
      nextIdx = TABS.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    const nextTab = TABS[nextIdx];
    setActiveTab(nextTab.key);
    tabRefs.current[nextTab.key]?.focus();
  }

  const aiRamCap = useAnimatedNumber(meta?.pi4b_defaults.max_ai_ram_mb ?? 3072);
  const thermalWarn = useAnimatedNumber(meta?.pi4b_defaults.thermal_warn_c ?? 75);
  const ringCap = useAnimatedNumber(meta?.pi4b_defaults.ring_capacity ?? 256);
  const ciGatesPassed = useAnimatedNumber(
    benchmarks ? Object.values(benchmarks.ci_gates).filter(Boolean).length : 0
  );

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand-group">
            <div className="brand-mark" aria-hidden="true">
              <Activity size={17} />
            </div>
            <div>
              <h1 className="brand-title">Loguru Pi Telemetry Sink</h1>
              <div className="brand-sub">
                Raspberry Pi 4B 4 GB · Delgan/loguru@{meta?.upstream_commit.slice(0, 8) ?? "13c14660"}
              </div>
            </div>
          </div>

          <div className="header-controls">
            <div
              ref={tablistRef}
              className="segmented-control"
              role="tablist"
              aria-label="Telemetry console views"
            >
              <div
                className="tab-glider"
                aria-hidden="true"
                style={{
                  transform: `translate3d(${gliderStyle.x}px, ${gliderStyle.y}px, 0)`,
                  width: `${gliderStyle.w}px`,
                  height: `${gliderStyle.h}px`,
                }}
              />
              {TABS.map((tab, idx) => (
                <button
                  key={`tab-${idx}-${tab.key}`}
                  ref={(el) => {
                    tabRefs.current[tab.key] = el;
                  }}
                  type="button"
                  id={`tab-${tab.key}`}
                  role="tab"
                  className="seg-tab"
                  aria-selected={activeTab === tab.key}
                  tabIndex={activeTab === tab.key ? 0 : -1}
                  onClick={() => setActiveTab(tab.key)}
                  onKeyDown={(e) => handleTabKeyDown(e, idx)}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              className="icon-btn"
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
            >
              {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
            </button>
          </div>
        </div>
      </header>

      <main className="main-content">
        <section className="kpi-grid" aria-label="Raspberry Pi 4B Telemetry Key Metrics">
          <div className="kpi-card">
            <span className="kpi-label">AI RAM Cap (4 GB Total)</span>
            <span className="kpi-value">{Math.round(aiRamCap)} MB</span>
            <span className="kpi-sub">{meta?.pi4b_defaults.os_reserve_mb ?? 1024} MB OS reserve</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Thermal Shed Threshold</span>
            <span className="kpi-value">
              {Math.round(thermalWarn)} C / {meta?.pi4b_defaults.thermal_critical_c ?? 80} C
            </span>
            <span className="kpi-sub">Cortex-A72 governor</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">O(1) Ring Capacity</span>
            <span className="kpi-value">{Math.round(ringCap)} slots</span>
            <span className="kpi-sub">WAL batch {meta?.pi4b_defaults.wal_batch_size ?? 32}</span>
          </div>
          <div className="kpi-card">
            <span className="kpi-label">Sealed CI Gates</span>
            <span className="kpi-value">{benchmarks ? Math.round(ciGatesPassed) : "–"} / 10</span>
            <span className="kpi-sub">
              {benchmarkError ? "Evidence unavailable" : !benchmarks ? "Verifying provenance"
                : benchmarks.all_ci_gates_passed
                  ? `${benchmarks.tier3.redaction_recall_pct}% recall · ${benchmarks.tier3.redaction_benign_fpr_pct}% FPR`
                  : "Gates failed"}
            </span>
          </div>
        </section>

        {loadError && (
          <div className="inline-error" role="alert">
            {loadError}
          </div>
        )}

        <div role="tabpanel" aria-labelledby={`tab-${activeTab}`} tabIndex={0}>
          {activeTab === "inspector" && (
            <TelemetryInspector
              presets={presets}
              initialInspection={initialInspect}
              selectedPresetId={selectedPresetId}
              onSelectPresetId={setSelectedPresetId}
              onInspectionChange={setInitialInspect}
            />
          )}
          {activeTab === "lab" && <StressWalLab />}
          {activeTab === "security" && (
            <SecurityRedactionPanel supportedClasses={meta?.redaction_classes ?? []} />
          )}
          {activeTab === "benchmarks" && <BenchmarksPanel benchmarks={benchmarks} error={benchmarkError} />}
        </div>
      </main>
    </div>
  );
}
export default App;
