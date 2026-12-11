// Loads tests/extension as an unpacked MV3 extension in Playwright's Chromium and runs the live CDM flow
// in an extension page (pthreads), an offscreen document (pthreads), and directly in the MV3 service worker (blink-st).
import { chromium } from "playwright";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const EXPECTED_KEY = "15b2aaf906ebec6309d40f91289127b8";
const modes = (process.env.EXT_MODES || "page,offscreen,sw").split(",").filter(Boolean);
const budgetMs = Number(process.env.VINE_BROWSER_TIMEOUT_MS || 20 * 60_000);

const extDir = path.join(ROOT, "build", "extension");
fs.rmSync(extDir, { recursive: true, force: true });
fs.mkdirSync(path.join(extDir, "bindings/web/src"), { recursive: true });
fs.mkdirSync(path.join(extDir, "tests/browser"), { recursive: true });
for (const f of fs.readdirSync(path.join(ROOT, "tests/extension"))) {
  fs.copyFileSync(path.join(ROOT, "tests/extension", f), path.join(extDir, f));
}
fs.copyFileSync(path.join(ROOT, "bindings/web/src/index.mjs"), path.join(extDir, "bindings/web/src/index.mjs"));
fs.copyFileSync(path.join(ROOT, "tests/browser/e2e.mjs"), path.join(extDir, "tests/browser/e2e.mjs"));
fs.copyFileSync(
  path.join(ROOT, "tests/vectors/axinom-cmaf-h264-singlekey/vector.json"),
  path.join(extDir, "vector.json")
);
for (const f of ["blink-web.js", "blink-web.wasm", "blink-st.js", "blink-st.wasm", "vine-x86_64-musl"]) {
  fs.copyFileSync(path.join(ROOT, "build/wasm", f), path.join(extDir, f));
}

let failed = false;
for (const mode of modes) {
  const userData = fs.mkdtempSync(path.join(os.tmpdir(), "vine-ext-"));
  const ctx = await chromium.launchPersistentContext(userData, {
    channel: "chromium",
    headless: true,
    args: [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`],
  });
  try {
    let [sw] = ctx.serviceWorkers();
    if (!sw) sw = await ctx.waitForEvent("serviceworker", { timeout: 60_000 });
    const extId = new URL(sw.url()).host;
    console.log(`extension id ${extId}, mode=${mode}, chromium ${ctx.browser()?.version?.() ?? ""}`);
    const page = await ctx.newPage();
    page.on("console", (m) => console.log(`[page:${mode}] ${m.text()}`));
    page.on("pageerror", (e) => console.log(`[pageerror:${mode}] ${e.message}`));
    await page.goto(`chrome-extension://${extId}/runner.html?mode=${mode}`);
    await page.waitForFunction(() => window.vineReady === true);
    console.log(`crossOriginIsolated in runner page: ${await page.evaluate(() => crossOriginIsolated)}`);
    const started = Date.now();
    const result = await Promise.race([
      page.evaluate(() => window.runE2E()),
      new Promise((_, rej) => setTimeout(() => rej(new Error(`timed out after ${budgetMs}ms`)), budgetMs)),
    ]);
    console.log(`result[${mode}]: ${JSON.stringify(result)} wall=${Math.round((Date.now() - started) / 1000)}s`);
    console.log(
      `::notice title=vine-extension-${mode}::backend=${result.backend} totalMs=${result.totalMs} phases=${JSON.stringify(result.phasesMs)}`
    );
    if (result.keyHex !== EXPECTED_KEY || result.verifyBad !== 0 || result.aes !== true) {
      throw new Error(`unexpected result: ${JSON.stringify(result)}`);
    }
    if (mode === "sw" && result.backend !== "wasm-st") {
      throw new Error(`expected wasm-st in SW mode, got ${result.backend}`);
    }
    console.log(`extension e2e OK (${mode})`);
  } catch (err) {
    failed = true;
    console.error(`extension e2e FAILED (${mode}): ${err.stack || err}`);
  } finally {
    await ctx.close().catch(() => {});
  }
}
process.exit(failed ? 1 : 0);
