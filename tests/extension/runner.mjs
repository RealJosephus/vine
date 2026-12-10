import { runVectorE2E } from "./tests/browser/e2e.mjs";

const mode = new URLSearchParams(location.search).get("mode") || "page";

// mode=page: the CDM runs directly in this extension page (tab / popup / options page).
// mode=offscreen: ask the service worker to host it in an offscreen document and poll for the result.
window.runE2E = async () => {
  if (mode === "page") {
    return runVectorE2E({
      blinkUrl: chrome.runtime.getURL("blink-web.js"),
      guestUrl: chrome.runtime.getURL("vine-x86_64-musl"),
      vectorUrl: chrome.runtime.getURL("vector.json"),
      log: (...a) => console.log(...a),
    });
  }
  const started = await chrome.runtime.sendMessage({ type: "start-offscreen" });
  if (!started?.started) throw new Error(`offscreen start failed: ${started?.error}`);
  for (;;) {
    const { result } = await chrome.storage.session.get("result");
    if (result) {
      if (result.error) throw new Error(result.error);
      return result;
    }
    await new Promise((r) => setTimeout(r, 2000));
  }
};
window.vineReady = true;
