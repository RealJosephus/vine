// MV3 service worker: cannot spawn Workers itself (no pthreads), so it hosts the CDM in an offscreen document.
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
  if (msg?.type === "offscreen-result") {
    chrome.storage.session.set({ result: msg.result });
  }
  return false;
});
