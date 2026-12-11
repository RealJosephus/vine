// Loads tests/extension-firefox as a temporary WebExtension in headless Firefox via Selenium/geckodriver
// and collects results over a loopback HTTP callback (avoiding privileged-scope executeScript restrictions).
import { Builder } from "selenium-webdriver";
import firefox from "selenium-webdriver/firefox.js";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const EXPECTED_KEY = "15b2aaf906ebec6309d40f91289127b8";
const modes = (process.env.FF_EXT_MODES || "worker,page").split(",").filter(Boolean);
const budgetMs = Number(process.env.VINE_BROWSER_TIMEOUT_MS || 20 * 60_000);

let resolveReport;
const reportPromise = new Promise((r) => {
  resolveReport = r;
});
const server = http.createServer(async (req, res) => {
  if (req.method === "POST" && req.url === "/report") {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    try {
      const msg = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (msg.type === "status") {
        console.log(`[ff-ext] ${msg.message}`);
      } else if (msg.type === "mode-done") {
        const r = msg.result;
        for (const line of r.logs || []) console.log(`[ff:${msg.mode}] ${line}`);
        const summary = {
          backend: r.backend,
          crossOriginIsolated: r.crossOriginIsolated,
          keyHex: r.keyHex,
          verifyOk: r.verifyOk,
          verifyBad: r.verifyBad,
          wasmHeapBytes: r.wasmHeapBytes,
          totalMs: r.totalMs,
          phasesMs: r.phasesMs,
        };
        console.log(`result[ff:${msg.mode}]: ${JSON.stringify(summary)}`);
        console.log(`::notice title=vine-firefox-ext-${msg.mode}::${JSON.stringify(summary)}`);
      } else if (msg.type === "done") {
        resolveReport(msg);
      }
    } catch (e) {
      console.error("[ff-ext] bad report payload:", e);
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
    return;
  }
  res.writeHead(404);
  res.end("not found");
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const reportUrl = `http://127.0.0.1:${server.address().port}/report`;

const extDir = path.join(ROOT, "build", "extension-firefox");
fs.rmSync(extDir, { recursive: true, force: true });
fs.mkdirSync(path.join(extDir, "bindings/web/src"), { recursive: true });
fs.mkdirSync(path.join(extDir, "tests/browser"), { recursive: true });
for (const f of fs.readdirSync(path.join(ROOT, "tests/extension-firefox"))) {
  fs.copyFileSync(path.join(ROOT, "tests/extension-firefox", f), path.join(extDir, f));
}
fs.copyFileSync(path.join(ROOT, "bindings/web/src/index.mjs"), path.join(extDir, "bindings/web/src/index.mjs"));
fs.copyFileSync(path.join(ROOT, "tests/browser/e2e.mjs"), path.join(extDir, "tests/browser/e2e.mjs"));
fs.copyFileSync(
  path.join(ROOT, "tests/vectors/axinom-cmaf-h264-singlekey/vector.json"),
  path.join(extDir, "vector.json")
);
fs.writeFileSync(path.join(extDir, "config.json"), JSON.stringify({ reportUrl, modes }));
for (const f of ["blink-st.js", "blink-st.wasm", "vine-x86_64-musl"]) {
  fs.copyFileSync(path.join(ROOT, "build/wasm", f), path.join(extDir, f));
}

const options = new firefox.Options();
options.addArguments("-headless");
if (process.env.FIREFOX_BIN) {
  options.setBinary(process.env.FIREFOX_BIN);
}

const driver = await new Builder().forBrowser("firefox").setFirefoxOptions(options).build();
let failed = false;
try {
  const caps = await driver.getCapabilities();
  console.log(`firefox extension test: ${caps.getBrowserName()} ${caps.getBrowserVersion()}`);
  await driver.installAddon(extDir, true);

  const report = await Promise.race([
    reportPromise,
    new Promise((_, rej) => setTimeout(() => rej(new Error(`timed out after ${budgetMs}ms`)), budgetMs)),
  ]);
  if (!report.ok) {
    throw new Error(`firefox extension runner reported error: ${report.error}`);
  }
  if ((report.results || []).length !== modes.length) {
    throw new Error(`expected ${modes.length} mode results, got ${(report.results || []).length}`);
  }
  for (const r of report.results) {
    if (r.keyHex !== EXPECTED_KEY || r.verifyBad !== 0 || r.aes !== true) {
      throw new Error(`unexpected result (${r.mode}): ${JSON.stringify(r)}`);
    }
    if (r.backend !== "wasm-st") {
      throw new Error(`expected wasm-st backend in Firefox extension (${r.mode}), got ${r.backend}`);
    }
    if (r.crossOriginIsolated !== false) {
      throw new Error(`expected crossOriginIsolated === false in Firefox extension (${r.mode})`);
    }
    console.log(`firefox extension e2e OK (${r.mode})`);
  }
} catch (err) {
  failed = true;
  console.error(`firefox extension e2e FAILED: ${err.stack || err}`);
} finally {
  await driver.quit().catch(() => {});
  server.close();
}
process.exit(failed ? 1 : 0);
