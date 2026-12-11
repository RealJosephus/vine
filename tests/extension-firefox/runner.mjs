import { runVectorE2E } from "./tests/browser/e2e.mjs";

const api = globalThis.browser || globalThis.chrome;

window.runE2E = async (modeArg) => {
  const logs = [];
  const log = (...a) => {
    const line = a.join(" ");
    logs.push(line);
    console.log(line);
  };
  const cfg = {
    mode: "auto", // Firefox extensions are not crossOriginIsolated -> auto-selects single-thread blink-st.wasm
    blinkStUrl: api.runtime.getURL("blink-st.js"),
    guestUrl: api.runtime.getURL("vine-x86_64-musl"),
    vectorUrl: api.runtime.getURL("vector.json"),
  };
  const mode = modeArg || new URLSearchParams(location.search).get("mode") || "worker";
  if (mode === "worker") {
    return new Promise((resolve, reject) => {
      const w = new Worker(api.runtime.getURL("worker.mjs"), { type: "module" });
      w.onmessage = (ev) => {
        if (ev.data?.type === "log") log("[worker]", ev.data.line);
        else if (ev.data?.type === "result") {
          w.terminate();
          resolve({ ...ev.data.result, mode, crossOriginIsolated: Boolean(globalThis.crossOriginIsolated), logs: logs.slice(-20) });
        } else if (ev.data?.type === "error") {
          w.terminate();
          reject(new Error(ev.data.error));
        }
      };
      w.onerror = (e) => {
        w.terminate();
        reject(new Error(e.message || "worker error"));
      };
      w.postMessage(cfg);
    });
  }
  const res = await runVectorE2E({ ...cfg, log });
  return { ...res, mode, crossOriginIsolated: Boolean(globalThis.crossOriginIsolated), logs: logs.slice(-20) };
};

window.vineReady = true;

// Self-driving CI harness mode: when config.json is present, run all requested modes and POST results back
// so geckodriver never needs to invoke executeScript inside Firefox's privileged moz-extension:// scope.
(async () => {
  let conf;
  try {
    const r = await fetch(api.runtime.getURL("config.json"));
    if (!r.ok) return;
    conf = await r.json();
  } catch {
    return;
  }
  const post = (payload) =>
    fetch(conf.reportUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }).catch(() => {});

  const results = [];
  try {
    for (const mode of conf.modes || ["worker", "page"]) {
      await post({ type: "status", message: `starting mode=${mode} crossOriginIsolated=${Boolean(globalThis.crossOriginIsolated)} url=${location.href}` });
      const res = await window.runE2E(mode);
      results.push(res);
      await post({ type: "mode-done", mode, result: res });
    }
    await post({ type: "done", ok: true, results });
  } catch (err) {
    await post({ type: "done", ok: false, error: err?.stack || String(err), results });
  }
})();
