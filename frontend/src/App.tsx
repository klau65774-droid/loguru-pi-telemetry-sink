import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Activity, Moon, Sun } from "lucide-react";
import { fetchBenchmarks, fetchMeta, fetchPresets } from "./api/client";
import { BenchmarksPanel } from "./components/BenchmarksPanel";
import { SecurityRedactionPanel } from "./components/SecurityRedactionPanel";
import { StressWalLab } from "./components/StressWalLab";
import { TelemetryInspector } from "./components/TelemetryInspector";
import { useAnimatedNumber } from "./hooks/useAnimatedNumber";
import { DICTIONARIES, type Lang } from "./i18n";
import type { BenchmarksResponse, InspectResponse, MetaResponse, PresetSummary } from "./types/api";

type TabKey = "inspector" | "lab" | "security" | "benchmarks";

const TAB_KEYS: readonly TabKey[] = ["inspector", "lab", "security", "benchmarks"];

function readInitialTab(): TabKey {
  if (typeof window === "undefined") return "inspector";
  const raw = new URLSearchParams(window.location.search).get("tab")?.toLowerCase();
  if (raw === "stress" || raw === "lab" || raw === "wal") return "lab";
  if (raw === "security") return "security";
  if (raw === "benchmarks") return "benchmarks";
  return "inspector";
}

function readInitialLang(): Lang {
  if (typeof window === "undefined") return "en";
  const q = new URLSearchParams(window.location.search).get("lang")?.toLowerCase();
  if (q === "zh" || q === "en") return q;
  try {
    const saved = localStorage.getItem("pi-log-lang");
    if (saved === "zh" || saved === "en") return saved;
  } catch {
    // ignore storage failure
  }
  return "en";
}

function readInitialTheme(): "light" | "dark" {
  if (typeof window !== "undefined") {
    const q = new URLSearchParams(window.location.search).get("theme")?.toLowerCase();
    if (q === "light" || q === "dark") return q;
  }
  if (typeof document !== "undefined" && document.documentElement.dataset.theme === "light") {
    return "light";
  }
  return "dark";
}

export function App() {
  const [activeTab, setActiveTab] = useState<TabKey>(readInitialTab);
  const [theme, setTheme] = useState<"light" | "dark">(readInitialTheme);
  const [lang, setLang] = useState<Lang>(readInitialLang);

  const [meta, setMeta] = useState<MetaResponse | null>(null);
  const [presets, setPresets] = useState<PresetSummary[]>([]);
  const [selectedPresetId, setSelectedPresetId] = useState<string>("crlf-ansi-log-forging");
  const [initialInspect, setInitialInspect] = useState<InspectResponse | null>(null);
  const [benchmarks, setBenchmarks] = useState<BenchmarksResponse | null>(null);
  const [benchmarkError, setBenchmarkError] = useState<string | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);

  const t = DICTIONARIES[lang];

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
    setGliderStyle({
      x: activeEl.offsetLeft,
      y: activeEl.offsetTop,
      w: activeEl.offsetWidth,
      h: activeEl.offsetHeight,
    });
  }, [activeTab, lang]);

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
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    try {
      localStorage.setItem("pi-log-lang", lang);
    } catch {
      // ignore storage failure
    }
  }, [lang]);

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
      nextIdx = (index + 1) % TAB_KEYS.length;
    } else if (event.key === "ArrowLeft") {
      nextIdx = (index - 1 + TAB_KEYS.length) % TAB_KEYS.length;
    } else if (event.key === "Home") {
      nextIdx = 0;
    } else if (event.key === "End") {
      nextIdx = TAB_KEYS.length - 1;
    } else {
      return;
    }
    event.preventDefault();
    const nextTab = TAB_KEYS[nextIdx];
    setActiveTab(nextTab);
    tabRefs.current[nextTab]?.focus();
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
              <Activity size={16} />
            </div>
            <div className="brand-copy">
              <h1 className="brand-title">{t.brandTitle}</h1>
              <div className="brand-sub">
                {t.brandSubPrefix}
                {meta?.upstream_commit.slice(0, 8) ?? "13c14660"}
              </div>
            </div>
          </div>

          <div
            ref={tablistRef}
            className="segmented-control"
            role="tablist"
            aria-label={t.nav.ariaTablist}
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
            {TAB_KEYS.map((tabKey, idx) => (
              <button
                key={`tab-${idx}-${tabKey}`}
                ref={(el) => {
                  tabRefs.current[tabKey] = el;
                }}
                type="button"
                id={`tab-${tabKey}`}
                role="tab"
                className="seg-tab"
                aria-selected={activeTab === tabKey}
                tabIndex={activeTab === tabKey ? 0 : -1}
                onClick={() => setActiveTab(tabKey)}
                onKeyDown={(e) => handleTabKeyDown(e, idx)}
              >
                {t.tabs[tabKey]}
              </button>
            ))}
          </div>

          <div className="header-right">
            <div className="telemetry-chips" aria-label="Raspberry Pi 4B Hardware Telemetry">
              <div className="hw-chip">
                <span className="hw-chip-label">{t.chips.ramLabel}</span>
                <span className="hw-chip-val">
                  {Math.round(aiRamCap)} {t.chips.ramCapSuffix}
                </span>
              </div>
              <div className="hw-chip">
                <span className="hw-chip-label">{t.chips.thermalLabel}</span>
                <span className="hw-chip-val">
                  {Math.round(thermalWarn)}°C / {meta?.pi4b_defaults.thermal_critical_c ?? 80}°C
                </span>
              </div>
              <div className="hw-chip">
                <span className="hw-chip-label">{t.chips.ringLabel}</span>
                <span className="hw-chip-val">
                  {Math.round(ringCap)} {t.chips.slotsSuffix}
                </span>
              </div>
              <div className="hw-chip">
                <span className="hw-chip-label">{t.chips.ciGatesLabel}</span>
                <span className="hw-chip-val">
                  {benchmarks ? `${Math.round(ciGatesPassed)}/10` : "–/10"}
                </span>
              </div>
            </div>

            <div className="header-actions">
              <button
                type="button"
                className="lang-btn"
                aria-label={t.nav.switchLangAria}
                onClick={() => setLang((prev) => (prev === "en" ? "zh" : "en"))}
              >
                <span className={lang === "en" ? "lang-active" : "lang-muted"}>EN</span>
                <span className="lang-sep">/</span>
                <span className={lang === "zh" ? "lang-active" : "lang-muted"}>中文</span>
              </button>

              <button
                type="button"
                className="icon-btn"
                aria-label={theme === "dark" ? t.nav.switchToLight : t.nav.switchToDark}
                onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
              >
                {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
              </button>
            </div>
          </div>
        </div>
      </header>

      <main className="deck-main">
        {loadError && (
          <div className="inline-error deck-banner-error" role="alert">
            {loadError}
          </div>
        )}

        <div className="deck-tabpanel" role="tabpanel" aria-labelledby={`tab-${activeTab}`} tabIndex={0}>
          {activeTab === "inspector" && (
            <TelemetryInspector
              lang={lang}
              presets={presets}
              initialInspection={initialInspect}
              selectedPresetId={selectedPresetId}
              onSelectPresetId={setSelectedPresetId}
              onInspectionChange={setInitialInspect}
            />
          )}
          {activeTab === "lab" && <StressWalLab lang={lang} />}
          {activeTab === "security" && (
            <SecurityRedactionPanel lang={lang} supportedClasses={meta?.redaction_classes ?? []} />
          )}
          {activeTab === "benchmarks" && (
            <BenchmarksPanel lang={lang} benchmarks={benchmarks} error={benchmarkError} />
          )}
        </div>
      </main>
    </div>
  );
}
export default App;
