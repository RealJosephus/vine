// Best-effort Cloudflare Workers handler running single-threaded cooperative blink-st.wasm.
// Dynamic WebAssembly.Module compilation is disallowed in workerd, so blink-st.wasm runs on
// its non-atomic -DDISABLE_THREADS interpreter and pauses cleanly across async fetch() calls.
import createBlinkSt from "./blink-st.mjs";
import blinkStWasm from "./blink-st.wasm";
import { Cdm, detectEnvironment, postLicense, fromBase64 } from "./vine-web.mjs";

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method !== "POST" || (url.pathname !== "/extract" && url.pathname !== "/aes")) {
      return Response.json({ env: detectEnvironment() });
    }
    const body = await request.json();
    const t0 = Date.now();
    const phases = {};
    const mark = (k) => {
      phases[k] = Date.now() - t0;
    };
    const logs = [];
    const envInfo = detectEnvironment();

    const guestRes = await fetch(body.guestUrl);
    if (!guestRes.ok) {
      return Response.json({ ok: false, error: `guest fetch HTTP ${guestRes.status}` }, { status: 502 });
    }
    let guestBytes = new Uint8Array(await guestRes.arrayBuffer());
    mark("fetchGuest");

    const cdm = await Cdm.open({
      mode: "single-thread",
      blinkFactory: createBlinkSt,
      wasmModule: blinkStWasm,
      guestBytes,
      stepQuanta: 250_000,
      onLog: (l) => logs.push(l),
    });
    guestBytes = null;
    mark("open");

    try {
      const aes = await cdm.aesSelfTest();
      mark("aes");
      if (url.pathname === "/aes") {
        return Response.json({
          ok: true,
          backend: cdm.backend,
          env: envInfo,
          aes,
          wasmHeapBytes: cdm.wasmHeapBytes,
          phasesMs: phases,
          totalMs: Date.now() - t0,
        });
      }

      const sess = await cdm.openSession();
      const chal = await sess.challenge(fromBase64(body.pssh));
      mark("challenge");
      const lic = await postLicense(body.licenseUrl, chal, { token: body.token });
      mark("license");
      const keys = await sess.update(lic);
      mark("update");
      const res = await sess.extractKey();
      mark("extract");
      const peakHeap = cdm.wasmHeapBytes;
      await sess.close();
      return Response.json({
        ok: true,
        backend: cdm.backend,
        env: envInfo,
        aes,
        keys,
        ...res,
        wasmHeapBytes: peakHeap,
        phasesMs: phases,
        totalMs: Date.now() - t0,
      });
    } catch (err) {
      return Response.json(
        { ok: false, error: err?.stack || String(err), phasesMs: phases, logs: logs.slice(-15) },
        { status: 500 }
      );
    } finally {
      await cdm.close();
    }
  },
};
