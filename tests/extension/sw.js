// MV3 service worker:
//   - "start-offscreen": hosts pthreads blink-web.wasm in an offscreen document (since SW cannot spawn Workers).
//   - "start-sw": runs single-threaded cooperative blink-st.wasm DIRECTLY inside the MV3 service worker!
import createBlinkSt from "./blink-st.js";
import { runVectorE2E } from "./tests/browser/e2e.mjs";

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === "start-offscreen") {
    (async () => {
      await chrome.storage.session.remove("result");
      const existing = await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] });
      if (!existing.length) {
        await chrome.offscreen.createDocument({
          url: "offscreen.html",
          reasons: ["WORKERS"],
          justification: "Run the WebAssembly CDM runtime, which needs Web Workers (pthreads)",
        });
      }
      sendResponse({ started: true });
    })().catch((e) => sendResponse({ started: false, error: String(e) }));
    return true;
  }
  if (msg?.type === "start-sw") {
    (async () => {
      await chrome.storage.session.remove("result");
      sendResponse({ started: true });
      const keepAlive = setInterval(() => {
        chrome.runtime.getPlatformInfo().catch(() => {});
      }, 15_000);
      try {
        const result = await runVectorE2E({
          mode: "single-thread",
          blinkFactory: createBlinkSt,
          guestUrl: chrome.runtime.getURL("vine-x86_64-musl"),
          vectorUrl: chrome.runtime.getURL("vector.json"),
          log: (...a) => console.log("[sw]", ...a),
        });
        await chrome.storage.session.set({ result });
      } catch (e) {
        await chrome.storage.session.set({ result: { error: e?.stack || String(e) } });
      } finally {
        clearInterval(keepAlive);
      }
    })();
    return true;
  }
  if (msg?.type === "offscreen-result") {
    chrome.storage.session.set({ result: msg.result });
  }
  return false;
});
