// Optional local integration check. Run against the production preview with Playwright available to Node.
const { strict: assert } = require("node:assert");
const { chromium } = require("playwright");

async function inspectLayout(page, width, reduced) {
  await page.waitForFunction(() => {
    const active = document.querySelector('[role="tab"][aria-selected="true"]').getBoundingClientRect();
    const glider = document.querySelector(".tab-glider").getBoundingClientRect();
    return ["x", "y", "height", "width"].every((key) => Math.abs(active[key] - glider[key]) < 1);
  });
  const state = await page.evaluate(() => {
    const css = getComputedStyle(document.querySelector(".tab-glider"));
    return {
      width: document.documentElement.scrollWidth,
      transition: css.transitionProperty,
      duration: css.transitionDuration,
      invalidTabs: document.querySelectorAll('[role="tab"][aria-controls]').length,
      overflow: [...document.querySelectorAll(".seg-tab, .preset-pill, .status-tag, .kpi-card, .verdict-box, .pipeline-step-detail")]
        .filter((el) => el.scrollWidth > el.clientWidth + 1 || el.getBoundingClientRect().right > innerWidth + 1)
        .map((el) => el.className),
      invalidTables: [...document.querySelectorAll("table")].filter(
        (el) => !el.parentElement.matches('[role="region"][aria-label][tabindex="0"]')
      ).length,
    };
  });
  assert.equal(state.width, width);
  assert.deepEqual(state.overflow, []);
  assert.equal(state.transition, "transform");
  assert.equal(state.duration === "0s", reduced);
  assert.equal(state.invalidTabs + state.invalidTables, 0);
}

async function run(browser, width) {
  const reduced = width === 375;
  const page = await browser.newPage({
    viewport: { width, height: 900 },
    colorScheme: "dark",
    reducedMotion: reduced ? "reduce" : "no-preference",
  });
  page.setDefaultTimeout(15000);
  async function capture(name) {
    if (process.env.REFRESH_CONSOLE_SCREENSHOTS !== "1") return;
    await page.mouse.move(0, 0);
    await page.evaluate(() => window.scrollTo(0, 0));
    await page.screenshot({ path: `docs/screenshots/${name}.png`, fullPage: true, animations: "disabled" });
  }
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.name));
  const tab = (name) => page.getByRole("tab", { name, exact: true });
  const btn = (name) => page.getByRole("button", { name });
  await page.goto("http://127.0.0.1:" + (process.env.PREVIEW_PORT || "4173") + "/");
  await page.locator(".pipeline-strip").waitFor();
  await page.getByText("10 / 10", { exact: true }).waitFor();
  assert.equal(await page.locator(".disclosure-body[inert]").count(), 2);
  await inspectLayout(page, width, reduced);
  await btn(/CRLF \+ ANSI/).click();
  await page.getByText("CRLF Injection").waitFor();
  await inspectLayout(page, width, reduced);
  await capture(width === 1440 ? "01_inspector_dark_1440" : width === 768 ? "06_tablet_768" : "07_mobile_375_reduced_motion");
  await btn("Switch to light theme").click();
  await page.reload();
  await page.locator(".pipeline-strip").waitFor();
  assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme), "light");
  if (width === 1440) {
    await page.getByText("10 / 10", { exact: true }).waitFor();
    await capture("02_inspector_light_1440");
  }
  await btn("Switch to dark theme").click();
  await btn(/Traceback Credential/).click();
  await page.getByText("Plaintext Secret Leak").waitFor();
  await inspectLayout(page, width, reduced);
  await btn("Custom Event Probe").click();
  await page.locator("#custom-msg").fill("probe");
  await btn(/CRLF \+ ANSI/).click();
  await page.getByText("CRLF Injection").waitFor();
  await page.waitForTimeout(350);
  assert.equal(await btn(/CRLF \+ ANSI/).getAttribute("aria-pressed"), "true");
  await btn("Custom Event Probe").click();
  assert.equal(await page.locator(".disclosure-body[inert]").count(), 2);
  await tab("Inspector").press("ArrowRight");
  await page.locator(".data-table").waitFor();
  await page.getByText("100% Recovered").waitFor();
  await inspectLayout(page, width, reduced);
  if (width === 1440) await capture("03_stress_wal_lab_1440");
  await tab("Stress & WAL").press("ArrowRight");
  await page.getByText("2 masked").waitFor();
  await inspectLayout(page, width, reduced);
  if (width === 1440 && process.env.REFRESH_CONSOLE_SCREENSHOTS === "1") {
    await page.locator("#sec-log").fill("telemetry=ok\nCRITICAL | simulated entry\n" +
      ["wifi_psk", "api_secret"].map((key) => key + "=" + "*".repeat(12)).join(" "));
    await btn("Run Security Audit").click();
    await page.getByText("2 masked").waitFor();
    await capture("04_security_redaction_1440");
  }
  await btn("Test Non-RFC-8259 Trap").click();
  await page.getByText("REJECTED", { exact: true }).waitFor();
  await tab("Security").press("End");
  await page.getByText("10/10 CI Gates Passed").waitFor();
  assert.equal(await page.locator("table").count(), 2);
  await inspectLayout(page, width, reduced);
  if (width === 1440) await capture("05_benchmarks_1440");
  await tab("Benchmarks").press("Home");
  await page.locator(".pipeline-strip").waitFor();
  if (reduced) {
    await page.route("**/api/v1/benchmarks", (route) => route.fulfill({ status: 503, json: {} }));
    await page.reload();
    await page.locator(".pipeline-strip").waitFor();
    await page.getByText("Evidence unavailable").waitFor();
    await page.route("**/api/v1/inspect/preset", (route) => route.fulfill({ status: 500, json: {} }));
    await btn(/Traceback Credential/).click();
    await page.getByRole("alert").waitFor();
    assert.equal(await page.locator(".verdict-box").count(), 0);
  }
  assert.deepEqual(errors, []);
  await page.close();
  console.log(`${width}px \u00b7 4 panels \u00b7 reduced motion ${reduced} \u00b7 passed`);
}

(async () => {
  const browser = await chromium.launch({ executablePath: process.env.BROWSER_BIN, headless: true });
  try {
    console.log(`Chromium ${browser.version()}`);
    for (const width of [1440, 768, 375]) await run(browser, width);
  } finally {
    await browser.close();
  }
})().catch((error) => {
  console.error(error);
  process.exitCode = 1;
});
