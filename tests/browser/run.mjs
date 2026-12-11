import { chromium, firefox, webkit } from "playwright";
import { startServer } from "./server.mjs";

const EXPECTED_KEY = "15b2aaf906ebec6309d40f91289127b8";
const name = process.env.BROWSER || "chromium";
const channel = process.env.BROWSER_CHANNEL || undefined;
const budgetMs = Number(process.env.VINE_BROWSER_TIMEOUT_MS || 20 * 60_000);
// Default scenarios test BOTH:
//   1. Cross-origin isolated page (COOP/COEP + pthreads blink-web.wasm + direct CORS)
//   2. Standard plain web page (NO COOP/COEP + single-thread blink-st.wasm in plain Web Worker + /license-proxy + .gz guest)
const scenarios = (process.env.VINE_BROWSER_SCENARIOS || "isolated-pthread,plain-st-worker")
  .split(",")
  .filter(Boolean);

const server = await startServer();
const port = server.address().port;
const browser = await { chromium, firefox, webkit }[name].launch({ channel, headless: true });
let failed = false;

try {
  console.log(`browser: ${name}${channel ? ` (${channel})` : ""} ${browser.version()}`);
  for (const scenario of scenarios) {
    const isPlain = scenario.startsWith("plain");
    const opts =
      scenario === "plain-st-worker"
        ? { plain: true, mode: "auto", useWorker: true, licenseProxy: true, gzip: true }
        : scenario === "plain-st-main"
          ? { plain: true, mode: "single-thread", useWorker: false, licenseProxy: true, gzip: false }
          : { plain: false, mode: "pthread", useWorker: false, licenseProxy: process.env.VINE_BROWSER_LICENSE === "proxy" };

    const page = await browser.newPage();
    page.on("console", (m) => console.log(`[${scenario}] ${m.text()}`));
    page.on("pageerror", (e) => console.log(`[pageerror:${scenario}] ${e.message}`));
    page.on("requestfailed", (r) => console.log(`[requestfailed:${scenario}] ${r.url()} ${r.failure()?.errorText}`));
    try {
      const url = `http://127.0.0.1:${port}${isPlain ? "/plain" : ""}/tests/browser/index.html`;
      await page.goto(url);
      await page.waitForFunction(() => window.vineReady === true);
      const isolated = await page.evaluate(() => Boolean(globalThis.crossOriginIsolated));
      if (isPlain && isolated) throw new Error("expected crossOriginIsolated === false on /plain page");
      if (!isPlain && !isolated) throw new Error("expected crossOriginIsolated === true on isolated page");

      const started = Date.now();
      const result = await Promise.race([
        page.evaluate((o) => window.runE2E(o), opts),
        new Promise((_, rej) => setTimeout(() => rej(new Error(`timed out after ${budgetMs}ms`)), budgetMs)),
      ]);
      const wallSec = Math.round((Date.now() - started) / 1000);
      console.log(`result[${scenario}]: ${JSON.stringify(result)} wall=${wallSec}s`);
      console.log(
        `::notice title=vine-browser-${scenario}::${name}${channel ? `/${channel}` : ""} backend=${result.backend} totalMs=${result.totalMs} phases=${JSON.stringify(result.phasesMs)}`
      );
      if (result.keyHex !== EXPECTED_KEY || result.verifyBad !== 0 || result.aes !== true) {
        throw new Error(`unexpected result: ${JSON.stringify(result)}`);
      }
      if (isPlain && result.backend !== "wasm-st") {
        throw new Error(`expected wasm-st backend on plain page, got ${result.backend}`);
      }
      console.log(`browser e2e OK (${scenario})`);
    } finally {
      await page.close().catch(() => {});
    }
  }
} catch (err) {
  failed = true;
  console.error(`browser e2e FAILED: ${err.stack || err}`);
} finally {
  await browser.close().catch(() => {});
  server.close();
}
process.exit(failed ? 1 : 0);
