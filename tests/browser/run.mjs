import { chromium, firefox, webkit } from "playwright";
import { startServer } from "./server.mjs";

const EXPECTED_KEY = "15b2aaf906ebec6309d40f91289127b8";
const name = process.env.BROWSER || "chromium";
const channel = process.env.BROWSER_CHANNEL || undefined;
const licenseProxy = process.env.VINE_BROWSER_LICENSE === "proxy";
const budgetMs = Number(process.env.VINE_BROWSER_TIMEOUT_MS || 20 * 60_000);

const server = await startServer();
const port = server.address().port;
const browser = await { chromium, firefox, webkit }[name].launch({ channel, headless: true });
let failed = false;
try {
  const page = await browser.newPage();
  page.on("console", (m) => console.log(`[page] ${m.text()}`));
  page.on("pageerror", (e) => console.log(`[pageerror] ${e.message}`));
  page.on("requestfailed", (r) => console.log(`[requestfailed] ${r.url()} ${r.failure()?.errorText}`));
  await page.goto(`http://127.0.0.1:${port}/tests/browser/index.html`);
  await page.waitForFunction(() => window.vineReady === true);
  console.log(`browser: ${name}${channel ? ` (${channel})` : ""} ${browser.version()}`);
  const started = Date.now();
  const result = await Promise.race([
    page.evaluate((o) => window.runE2E(o), { licenseProxy }),
    new Promise((_, rej) => setTimeout(() => rej(new Error(`timed out after ${budgetMs}ms`)), budgetMs)),
  ]);
  console.log(`result: ${JSON.stringify(result)} wall=${Math.round((Date.now() - started) / 1000)}s`);
  console.log(`::notice title=vine-browser-result::${name}${channel ? `/${channel}` : ""} ${JSON.stringify(result)}`);
  if (result.keyHex !== EXPECTED_KEY || result.verifyBad !== 0 || result.aes !== true) {
    throw new Error(`unexpected result: ${JSON.stringify(result)}`);
  }
  console.log("browser e2e OK");
} catch (err) {
  failed = true;
  console.error(`browser e2e FAILED: ${err.stack || err}`);
} finally {
  await browser.close().catch(() => {});
  server.close();
}
process.exit(failed ? 1 : 0);
