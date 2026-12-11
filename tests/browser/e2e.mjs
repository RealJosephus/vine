// Shared end-to-end flow used by web-page, Web Worker, extension, and serverless tests.
import { Cdm, detectEnvironment, postLicense, fromBase64 } from "../../bindings/web/src/index.mjs";

export async function runVectorE2E({
  mode = "auto",
  blinkUrl,
  blinkStUrl,
  blinkFactory,
  guestUrl,
  guestBytes,
  wasmModule,
  vectorUrl,
  vector,
  licenseUrl,
  noJit = false,
  stepQuanta,
  log = console.log,
}) {
  const t0 = performance.now();
  const phases = {};
  const mark = (name) => {
    phases[name] = Math.round(performance.now() - t0);
  };
  const stamp = (...a) => log(`[+${((performance.now() - t0) / 1000).toFixed(1)}s]`, ...a);
  const vec = vector || (await (await fetch(vectorUrl)).json());
  const envInfo = detectEnvironment();
  stamp("env =", JSON.stringify(envInfo));
  const cdm = await Cdm.open({
    mode,
    blinkUrl,
    blinkStUrl,
    blinkFactory,
    guestUrl,
    guestBytes,
    wasmModule,
    noJit,
    stepQuanta,
    onLog: (l) => stamp("guest:", l),
  });
  mark("open");
  stamp("cdm open", cdm.backend, cdm.version, cdm.base);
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
    return {
      backend: cdm.backend,
      env: envInfo,
      aes,
      ...res,
      wasmHeapBytes: cdm.wasmHeapBytes,
      phasesMs: phases,
      totalMs: Math.round(performance.now() - t0),
    };
  } finally {
    await cdm.close();
  }
}
