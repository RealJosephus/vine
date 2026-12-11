// Plain ES module Web Worker (requires ZERO COOP/COEP and ZERO SharedArrayBuffer).
import { runVectorE2E } from "./e2e.mjs";

self.onmessage = async (ev) => {
  try {
    const result = await runVectorE2E({
      ...ev.data,
      log: (...a) => self.postMessage({ type: "log", line: a.join(" ") }),
    });
    self.postMessage({ type: "result", result });
  } catch (err) {
    self.postMessage({ type: "error", error: err?.stack || String(err) });
  }
};
