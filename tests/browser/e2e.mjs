// Shared end-to-end flow used by the web-page test and the extension test.
import { Cdm, postLicense, fromBase64 } from "../../bindings/web/src/index.mjs";

export async function runVectorE2E({ blinkUrl, guestUrl, vectorUrl, licenseUrl, log = console.log }) {
  const t0 = performance.now();
  const phases = {};
  const mark = (name) => {
    phases[name] = Math.round(performance.now() - t0);
  };
  const stamp = (...a) => log(`[+${((performance.now() - t0) / 1000).toFixed(1)}s]`, ...a);
  const vec = await (await fetch(vectorUrl)).json();
  stamp("crossOriginIsolated =", globalThis.crossOriginIsolated, "cores =", navigator.hardwareConcurrency);
  const cdm = await Cdm.open({ blinkUrl, guestUrl, onLog: (l) => stamp("guest:", l) });
  mark("open");
  stamp("cdm open", cdm.version, cdm.base);
  try {
    const aes = await cdm.aesSelfTest();
    const sess = await cdm.openSession();
    const chal = await sess.challenge(fromBase64(vec.pssh));
    mark("challenge");
    stamp("challenge bytes", chal.length);
    const lic = await postLicense(licenseUrl || vec.licenseUrl, chal, { token: vec.token });
    mark("license");
    stamp("license bytes", lic.length);
    const keys = await sess.update(lic);
    mark("update");
    stamp("update keys", JSON.stringify(keys));
    const res = await sess.extractKey();
    mark("extract");
    stamp("extract", JSON.stringify(res));
    await sess.close();
    return { aes, ...res, phasesMs: phases, totalMs: Math.round(performance.now() - t0) };
  } finally {
    await cdm.close();
  }
}
