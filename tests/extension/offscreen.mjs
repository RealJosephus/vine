import { runVectorE2E } from "./tests/browser/e2e.mjs";

// Offscreen documents only get chrome.runtime, so the result goes back to the service worker by message.
(async () => {
  let result;
  try {
    result = await runVectorE2E({
      blinkUrl: chrome.runtime.getURL("blink-web.js"),
      guestUrl: chrome.runtime.getURL("vine-x86_64-musl"),
      vectorUrl: chrome.runtime.getURL("vector.json"),
      log: (...a) => console.log(...a),
    });
  } catch (e) {
    result = { error: String(e && e.stack ? e.stack : e) };
  }
  chrome.runtime.sendMessage({ type: "offscreen-result", result });
})();
