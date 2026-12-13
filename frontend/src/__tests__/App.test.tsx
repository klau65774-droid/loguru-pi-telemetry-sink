import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { DICTIONARIES, PRESET_ZH_MAP, localizePreset } from "../i18n";

describe("Apple HIG console structure & invariants", () => {
  it("uses FOUC-free pre-React theme init and light-dark meta in index.html", () => {
    const html = readFileSync(resolve(process.cwd(), "index.html"), "utf-8");
    expect(html).toContain('<meta name="color-scheme" content="light dark" />');
    expect(html).toContain("document.documentElement.dataset.theme");
  });

  it("omits aria-controls on segmented tabs and preserves .tab-glider", () => {
    const appSrc = readFileSync(resolve(process.cwd(), "src/App.tsx"), "utf-8");
    expect(appSrc).toContain('className="tab-glider"');
    expect(appSrc).not.toContain("aria-controls");
    expect(appSrc).toContain("ArrowRight");
    expect(appSrc).toContain("ArrowLeft");
  });

  it("gates motion and rAF numbers behind prefers-reduced-motion", () => {
    const tokensCss = readFileSync(resolve(process.cwd(), "src/styles/tokens.css"), "utf-8");
    const hookSrc = readFileSync(resolve(process.cwd(), "src/hooks/useAnimatedNumber.ts"), "utf-8");
    expect(tokensCss).toContain("prefers-reduced-motion: reduce");
    expect(tokensCss).toContain("light-dark(");
    expect(hookSrc).toContain("prefers-reduced-motion: reduce");
  });

  it("wraps data tables in keyboard-focusable scroll regions and avoids false greens", () => {
    const inspectorSrc = readFileSync(resolve(process.cwd(), "src/components/TelemetryInspector.tsx"), "utf-8");
    const benchSrc = readFileSync(resolve(process.cwd(), "src/components/BenchmarksPanel.tsx"), "utf-8");
    expect(inspectorSrc).toContain('upstream.logged_output ? upstream.status : "FAILED"');
    expect(benchSrc).toContain('role="region"');
    expect(benchSrc).toContain("tabIndex={0}");
  });
});


describe("Console accessibility and motion regressions", () => {
  it("limits the glider transition to transform and makes both hidden drawers inert", () => {
    const css = readFileSync(resolve(process.cwd(), "src/styles/console.css"), "utf-8");
    const rule = css.match(/\.tab-glider\s*\{([^}]+)\}/)?.[1];
    expect(rule).toContain("transition: transform");
    expect(rule).not.toMatch(/transition:[^;]*(width|height|all)/);
    const src = readFileSync(resolve(process.cwd(), "src/components/TelemetryInspector.tsx"), "utf-8");
    expect(src).toContain("inert={!rawOpen}");
    expect(src).toContain("inert={!customOpen}");
  });

  it("exposes a labelled, keyboard-focusable region for each table", () => {
    for (const name of ["StressWalLab", "BenchmarksPanel"]) {
      const src = readFileSync(resolve(process.cwd(), `src/components/${name}.tsx`), "utf-8");
      const tables = src.match(/<table /g) ?? [];
      expect(tables.length).toBeGreaterThan(0);
      expect(src.match(/role="region" aria-label="[^"]+" tabIndex=\{0\}/g)).toHaveLength(tables.length);
    }
  });

  it("supports EN / 中文 bilingual toggle with complete Chinese UI dictionaries", () => {
    const appSrc = readFileSync(resolve(process.cwd(), "src/App.tsx"), "utf-8");
    const html = readFileSync(resolve(process.cwd(), "index.html"), "utf-8");
    expect(appSrc).toContain('setLang((prev) => (prev === "en" ? "zh" : "en"))');
    expect(appSrc).toContain('document.documentElement.lang = lang === "zh" ? "zh-CN" : "en"');
    expect(html).toContain('params.get("lang")');
    expect(DICTIONARIES.en.tabs.inspector).toBe("Inspector");
    expect(DICTIONARIES.zh.tabs.inspector).toBe("遥测审查");
    expect(DICTIONARIES.zh.tabs.lab).toBe("压测与 WAL");
    expect(DICTIONARIES.zh.lab.runBtn).toBe("运行双轴实验");
    expect(Object.keys(PRESET_ZH_MAP)).toHaveLength(8);
    const localized = localizePreset("zh", "crlf-ansi-log-forging", {
      title: "fallback",
      category: "fallback",
      description: "fallback",
    });
    expect(localized.title).toContain("CRLF + ANSI");
    expect(/[\u4e00-\u9fff]/.test(localized.title)).toBe(true);
  });
});
