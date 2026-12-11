import { runVectorE2E } from "./tests/browser/e2e.mjs";

const mode = new URLSearchParams(location.search).get("mode") || "page";

// mode=page: run directly in this extension page (tab / popup / options page, pthreads).
// mode=offscreen: ask the service worker to host pthreads in an offscreen document.
// mode=sw: ask the service worker to run single-threaded blink-st.wasm directly inside sw.js.
window.runE2E = async () => {
  if (mode === "page") {
    return runVectorE2E({
      mode: "pthread",
      blinkUrl: chrome.runtime.getURL("blink-web.js"),
      guestUrl: chrome.runtime.getURL("vine-x86_64-musl"),
      vectorUrl: chrome.runtime.getURL("vector.json"),
      log: (...a) => console.log(...a),
    });
  }
  const msgType = mode === "sw" ? "start-sw" : "start-offscreen";
  const started = await chrome.runtime.sendMessage({ type: msgType });
  if (!started?.started) throw new Error(`${mode} start failed: ${started?.error}`);
  for (;;) {
    const { result } = await chrome.storage.session.get("result");
    if (result) {
      if (result.error) throw new Error(result.error);
      return result;
    }
    await new Promise((r) => setTimeout(r, 500));
  }
};
window.vineReady = true;
