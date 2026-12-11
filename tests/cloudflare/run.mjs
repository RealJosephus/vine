// Runs tests/cloudflare/worker.mjs inside Cloudflare's real workerd runtime (via Miniflare)
// and verifies live CDM key extraction, dynamic-Wasm fallback, memory footprint, and timing.
import { Miniflare } from "miniflare";
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const EXPECTED_KEY = "15b2aaf906ebec6309d40f91289127b8";

const stageDir = path.join(ROOT, "build", "cloudflare");
fs.rmSync(stageDir, { recursive: true, force: true });
fs.mkdirSync(stageDir, { recursive: true });
fs.copyFileSync(path.join(ROOT, "tests/cloudflare/worker.mjs"), path.join(stageDir, "worker.mjs"));
fs.copyFileSync(path.join(ROOT, "bindings/web/src/index.mjs"), path.join(stageDir, "vine-web.mjs"));
fs.copyFileSync(path.join(ROOT, "build/wasm/blink-st.js"), path.join(stageDir, "blink-st.mjs"));
fs.copyFileSync(path.join(ROOT, "build/wasm/blink-st.wasm"), path.join(stageDir, "blink-st.wasm"));

const guestRaw = fs.readFileSync(path.join(ROOT, "build/wasm/vine-x86_64-musl"));
const guestGz = zlib.gzipSync(guestRaw, { level: 1 });
const vec = JSON.parse(
  fs.readFileSync(path.join(ROOT, "tests/vectors/axinom-cmaf-h264-singlekey/vector.json"), "utf8")
);

// Local HTTP origin serving the gzipped guest binary (models fetching from R2 / CDN in Cloudflare Workers).
const guestServer = http.createServer((req, res) => {
  if (req.url === "/vine-x86_64-musl.gz") {
    res.writeHead(200, { "Content-Type": "application/gzip" });
    res.end(guestGz);
    return;
  }
  res.writeHead(404);
  res.end("not found");
});
await new Promise((r) => guestServer.listen(0, "127.0.0.1", r));
const guestUrl = `http://127.0.0.1:${guestServer.address().port}/vine-x86_64-musl.gz`;

const mf = new Miniflare({
  compatibilityDate: "2025-01-01",
  modulesRoot: stageDir,
  modules: [
    { type: "ESModule", path: path.join(stageDir, "worker.mjs") },
    { type: "ESModule", path: path.join(stageDir, "blink-st.mjs") },
    { type: "CompiledWasm", path: path.join(stageDir, "blink-st.wasm") },
    { type: "ESModule", path: path.join(stageDir, "vine-web.mjs") },
  ],
});

let failed = false;
try {
  // 1. Quick AES + capability smoke test
  const tAes = Date.now();
  const aesRes = await mf.dispatchFetch("http://worker.local/aes", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ guestUrl }),
  });
  const aesJson = await aesRes.json();
  console.log(`workerd /aes (status=${aesRes.status}, wall=${Date.now() - tAes}ms):`, JSON.stringify(aesJson));
  if (!aesRes.ok || !aesJson.ok || aesJson.aes !== true) {
    throw new Error(`workerd /aes failed: ${JSON.stringify(aesJson)}`);
  }

  // 2. Full live E2E Widevine key extraction inside workerd
  const tExt = Date.now();
  const extRes = await mf.dispatchFetch("http://worker.local/extract", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      guestUrl,
      pssh: vec.pssh,
      licenseUrl: vec.licenseUrl,
      token: vec.token,
    }),
  });
  const extJson = await extRes.json();
  const wallMs = Date.now() - tExt;
  const heapMB = ((extJson.wasmHeapBytes || 0) / (1024 * 1024)).toFixed(1);
  console.log(`workerd /extract (status=${extRes.status}, wall=${wallMs}ms, wasmHeap=${heapMB}MB):`, JSON.stringify(extJson));
  console.log(
    `::notice title=vine-cloudflare-workerd::backend=${extJson.backend} wasmDynamicCompile=${extJson.env?.wasmDynamicCompile} wasmHeapMB=${heapMB} wallMs=${wallMs} verify=${extJson.verifyOk}/${extJson.verifyBad} key=${extJson.keyHex}`
  );
  if (!extRes.ok || !extJson.ok || extJson.keyHex !== EXPECTED_KEY || extJson.verifyBad !== 0) {
    throw new Error(`workerd /extract failed: ${JSON.stringify(extJson)}`);
  }
  console.log("cloudflare workerd e2e OK");
} catch (err) {
  failed = true;
  console.error(`cloudflare workerd e2e FAILED: ${err.stack || err}`);
} finally {
  await mf.dispose().catch(() => {});
  guestServer.close();
}
process.exit(failed ? 1 : 0);
