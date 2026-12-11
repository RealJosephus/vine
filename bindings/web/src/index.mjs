// Browser, browser-extension, and serverless binding for Vine's WebAssembly runtime.
// Supports:
//   - Single-threaded cooperative mode (blink-st.wasm): ZERO COOP/COEP or SharedArrayBuffer
//     needed — works in plain web pages, Web Workers, Firefox extensions, Chrome MV3 Service
//     Workers / extension pages, Node.js, and Cloudflare Workers.
//   - Multi-threaded pthreads mode (blink-web.wasm): cross-origin isolated pages (COOP/COEP).

const RPC_DIR = "/rpc";
const GUEST_PATH = "/vine";

export function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function fromBase64(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Inspect browser / extension / serverless capabilities relevant to running Vine Wasm
 * and issuing Widevine license requests (CORS classification).
 */
export function detectEnvironment() {
  const isExtension = Boolean(
    (typeof globalThis.chrome !== "undefined" && globalThis.chrome?.runtime?.id) ||
    (typeof globalThis.browser !== "undefined" && globalThis.browser?.runtime?.id)
  );
  const isServiceWorker =
    typeof globalThis.ServiceWorkerGlobalScope !== "undefined" &&
    globalThis instanceof globalThis.ServiceWorkerGlobalScope;
  const isWebWorker =
    typeof globalThis.WorkerGlobalScope !== "undefined" &&
    globalThis instanceof globalThis.WorkerGlobalScope;
  const isCloudflareWorker =
    typeof globalThis.navigator !== "undefined" &&
    globalThis.navigator?.userAgent === "Cloudflare-Workers";
  const crossOriginIsolated = Boolean(globalThis.crossOriginIsolated);
  const sharedArrayBuffer = typeof SharedArrayBuffer !== "undefined";
  const pthreadsSupported =
    crossOriginIsolated && sharedArrayBuffer && typeof Worker !== "undefined" && !isServiceWorker && !isCloudflareWorker;
  let wasmDynamicCompile = false;
  try {
    // Minimal valid empty Wasm module (magic + version 1)
    new WebAssembly.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
    wasmDynamicCompile = true;
  } catch {
    wasmDynamicCompile = false;
  }
  const corsMode = isCloudflareWorker
    ? "serverless-server-side"
    : isExtension
      ? "extension-host-permissions"
      : "web-cors-or-proxy";
  return {
    isExtension,
    isServiceWorker,
    isWebWorker,
    isCloudflareWorker,
    crossOriginIsolated,
    sharedArrayBuffer,
    pthreadsSupported,
    wasmDynamicCompile,
    recommendedMode: pthreadsSupported ? "pthread" : "single-thread",
    corsMode,
  };
}

/**
 * POST a Widevine challenge to a license server (or same-origin proxy in non-CORS web apps).
 */
export async function postLicense(
  url,
  challenge,
  { token, headers = {}, timeoutMs = 90_000, credentials, mode, fetchImpl = fetch } = {}
) {
  const reqHeaders = { "Content-Type": "application/octet-stream", ...headers };
  if (token) reqHeaders["X-AxDRM-Message"] = token;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const init = { method: "POST", headers: reqHeaders, body: challenge, signal: ac.signal };
    if (credentials !== undefined) init.credentials = credentials;
    if (mode !== undefined) init.mode = mode;
    const res = await fetchImpl(url, init);
    if (!res.ok) throw new Error(`license server returned HTTP ${res.status}`);
    return new Uint8Array(await res.arrayBuffer());
  } finally {
    clearTimeout(timer);
  }
}

async function maybeGunzip(bytes) {
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    if (typeof DecompressionStream !== "function") {
      throw new Error("guest binary is gzip-compressed but DecompressionStream is unavailable");
    }
    const ds = new DecompressionStream("gzip");
    const src =
      typeof ReadableStream === "function"
        ? new ReadableStream({
            start(controller) {
              controller.enqueue(bytes);
              controller.close();
            },
          })
        : new Blob([bytes]).stream();
    const stream = src.pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }
  return bytes;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class MemfsRpc {
  constructor(mod) {
    this.mod = mod;
    this.seq = 0;
    this.exited = false;
    this.exitCode = null;
    this.logs = [];
  }

  _tryRead(path) {
    const { FS } = this.mod;
    try {
      const st = FS.stat(path);
      if (!st.size) return null;
      const text = new TextDecoder().decode(FS.readFile(path));
      try { FS.unlink(path); } catch {}
      return JSON.parse(text);
    } catch {
      return null;
    }
  }

  async _wait(path, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const msg = this._tryRead(path);
      if (msg) return msg;
      if (this.exited) throw new Error(`vine runtime exited (code=${this.exitCode}): ${this.logs.slice(-5).join(" | ")}`);
      if (Date.now() > deadline) throw new Error(`timed out waiting for ${path} (${timeoutMs}ms)`);
      await sleep(2);
    }
  }

  waitReady(timeoutMs) {
    return this._wait(`${RPC_DIR}/ready.json`, timeoutMs);
  }

  async call(cmd, params = {}, timeoutMs = 300_000) {
    const { FS } = this.mod;
    const id = ++this.seq;
    const tmp = `${RPC_DIR}/req-${id}.tmp`;
    FS.writeFile(tmp, new TextEncoder().encode(JSON.stringify({ id, cmd, ...params })));
    FS.rename(tmp, `${RPC_DIR}/req-${id}.json`);
    const msg = await this._wait(`${RPC_DIR}/res-${id}.json`, timeoutMs);
    if (!msg.ok) {
      const err = new Error(`${cmd}: ${msg.error || `error code ${msg.code}`}`);
      err.code = msg.code;
      throw err;
    }
    return msg;
  }
}

class SteppedMemfsRpc extends MemfsRpc {
  constructor(mod, { stepQuanta } = {}) {
    super(mod);
    const hasDom = typeof globalThis.document !== "undefined";
    // On a DOM main thread, yield via MessageChannel (avoids HTML 4 ms setTimeout clamping)
    // once every ~12 ms frame budget so UI stays responsive without stalling execution.
    this.stepQuanta = stepQuanta ?? (hasDom ? 32_000 : 250_000);
    this.yieldToEventLoop = hasDom;
    this._yieldSliceMs = 12;
  }

  _yieldMacrotask() {
    if (typeof MessageChannel === "function") {
      return new Promise((resolve) => {
        const ch = new MessageChannel();
        ch.port1.onmessage = () => {
          ch.port1.close();
          ch.port2.close();
          resolve();
        };
        ch.port2.postMessage(null);
      });
    }
    return sleep(0);
  }

  async _wait(path, timeoutMs, { allowExit = false } = {}) {
    const nowFn = typeof performance !== "undefined" && typeof performance.now === "function"
      ? () => performance.now()
      : () => Date.now();
    const deadline = Date.now() + timeoutMs;
    let lastYield = nowFn();
    let wake = 1;
    for (;;) {
      const msg = this._tryRead(path);
      if (msg) return msg;
      if (this.exited) {
        if (allowExit) return { ok: true };
        throw new Error(`vine runtime exited (code=${this.exitCode}): ${this.logs.slice(-5).join(" | ")}`);
      }
      const rc = this.mod._vine_st_step(this.stepQuanta, wake);
      wake = 0;
      const after = this._tryRead(path);
      if (after) {
        if (rc >= 2) {
          this.exited = true;
          this.exitCode = rc - 2;
        }
        return after;
      }
      if (rc >= 2) {
        this.exited = true;
        this.exitCode = rc - 2;
        if (allowExit) return { ok: true };
        throw new Error(`vine runtime exited (code=${this.exitCode}): ${this.logs.slice(-5).join(" | ")}`);
      }
      if (rc < 0) {
        throw new Error(`vine cooperative scheduler halted (rc=${rc}): ${this.logs.slice(-5).join(" | ")}`);
      }
      if (Date.now() > deadline) {
        throw new Error(`timed out waiting for ${path} (${timeoutMs}ms)`);
      }
      if (rc === 0) {
        // Guest slept internally before writing output; advance clock slightly and wake.
        if (typeof setTimeout === "function") await sleep(1);
        lastYield = nowFn();
        wake = 1;
      } else if (this.yieldToEventLoop && nowFn() - lastYield >= this._yieldSliceMs) {
        await this._yieldMacrotask();
        lastYield = nowFn();
      }
    }
  }

  waitReady(timeoutMs) {
    return this._wait(`${RPC_DIR}/ready.json`, timeoutMs);
  }

  async call(cmd, params = {}, timeoutMs = 300_000) {
    const { FS } = this.mod;
    const id = ++this.seq;
    const tmp = `${RPC_DIR}/req-${id}.tmp`;
    FS.writeFile(tmp, new TextEncoder().encode(JSON.stringify({ id, cmd, ...params })));
    FS.rename(tmp, `${RPC_DIR}/req-${id}.json`);
    const isClose = cmd === "close";
    const msg = await this._wait(`${RPC_DIR}/res-${id}.json`, timeoutMs, { allowExit: isClose });
    if (isClose && !this.exited) {
      // Pump briefly so the guest finishes exit_group and releases guest memory.
      for (let i = 0; i < 64 && !this.exited; i++) {
        const rc = this.mod._vine_st_step(50_000, 1);
        if (rc >= 2) {
          this.exited = true;
          this.exitCode = rc - 2;
          break;
        }
        if (rc <= 0) break;
      }
    }
    if (!msg.ok) {
      const err = new Error(`${cmd}: ${msg.error || `error code ${msg.code}`}`);
      err.code = msg.code;
      throw err;
    }
    return msg;
  }
}

export class Session {
  constructor(cdm, handle) {
    this._cdm = cdm;
    this._handle = handle;
  }

  async challenge(psshBytes, { timeoutMs = 240_000 } = {}) {
    const res = await this._cdm._rpc.call(
      "challenge",
      { session: this._handle, pssh: toHex(psshBytes), timeout: timeoutMs },
      timeoutMs + 15_000
    );
    return fromHex(res.challenge);
  }

  async update(licenseBytes, { timeoutMs = 300_000 } = {}) {
    const res = await this._cdm._rpc.call(
      "update",
      { session: this._handle, license: toHex(licenseBytes), timeout: timeoutMs },
      timeoutMs + 15_000
    );
    return (res.keys || []).map((k) => ({ kidHex: k.kid, status: k.status, systemCode: k.systemCode }));
  }

  async extractKey({ timeoutMs = 300_000, ...rest } = {}) {
    const res = await this._cdm._rpc.call("extract", { session: this._handle, ...rest }, timeoutMs);
    return {
      kidHex: res.kid,
      keyHex: res.key,
      k10Hex: res.k10,
      verifyOk: res.verifyOk,
      verifyBad: res.verifyBad,
      coreCalls: res.coreCalls,
      stepsUsed: res.stepsUsed,
      extractMs: res.extractMs,
    };
  }

  async close() {
    try {
      await this._cdm._rpc.call("session_close", { session: this._handle }, 10_000);
    } catch {}
  }

  async [Symbol.asyncDispose]() {
    await this.close();
  }
}

export class Cdm {
  constructor(rpc, info, backend = "wasm-web") {
    this._rpc = rpc;
    this.backend = backend;
    this.host = info.host;
    this.version = info.version;
    this.base = info.base;
  }

  static async open({
    mode = "auto",
    blinkUrl,
    blinkStUrl,
    blinkFactory,
    guestUrl,
    guestBytes,
    wasmBinary,
    wasmModule,
    locateFile,
    env = {},
    noJit = false,
    stepQuanta,
    onLog = () => {},
    startupTimeoutMs = 300_000,
  }) {
    if (!guestBytes && !guestUrl) {
      throw new Error("Cdm.open requires either guestUrl or guestBytes");
    }

    const caps = detectEnvironment();
    let useSingleThread;
    if (mode === "single-thread") {
      useSingleThread = true;
    } else if (mode === "pthread") {
      useSingleThread = false;
    } else {
      // auto: prefer single-thread whenever pthreads are unavailable, or only blinkStUrl/wasmModule was passed
      if (wasmModule || (blinkStUrl && !blinkUrl) || !caps.pthreadsSupported) {
        useSingleThread = true;
      } else {
        useSingleThread = false;
      }
    }

    if (!useSingleThread && !caps.pthreadsSupported) {
      throw new Error(
        "pthreads mode requires cross-origin isolation (COOP: same-origin, COEP: require-corp) and Web Workers; " +
        "use mode: 'single-thread' with blinkStUrl (blink-st.js) instead"
      );
    }

    const factoryPromise = blinkFactory
      ? Promise.resolve({ default: blinkFactory })
      : (() => {
          if (caps.isServiceWorker) {
            throw new Error(
              "Service Workers disallow dynamic import(); statically import blink-st.js and pass blinkFactory"
            );
          }
          const url = useSingleThread ? (blinkStUrl || blinkUrl) : blinkUrl;
          if (!url) {
            throw new Error(
              useSingleThread
                ? "single-thread mode requires blinkStUrl, blinkUrl, or blinkFactory"
                : "pthread mode requires blinkUrl or blinkFactory"
            );
          }
          return import(/* @vite-ignore */ url);
        })();

    const guestPromise = guestBytes
      ? Promise.resolve(guestBytes instanceof Uint8Array ? guestBytes : new Uint8Array(guestBytes))
      : fetch(guestUrl).then(async (r) => {
          if (!r.ok) throw new Error(`failed to fetch guest binary: HTTP ${r.status}`);
          return new Uint8Array(await r.arrayBuffer());
        });
    guestBytes = null;

    let [factoryModule, rawGuest] = await Promise.all([factoryPromise, guestPromise]);
    let elfBytes = await maybeGunzip(rawGuest);
    rawGuest = null;
    const rpcBox = { rpc: null };
    const logs = [];
    const note = (s) => {
      logs.push(s);
      onLog(s);
    };

    const modOpts = {
      arguments: ["-m", GUEST_PATH, "serve", "--rpc-dir", RPC_DIR],
      print: note,
      printErr: note,
      preRun: [
        (m) => {
          m.FS.writeFile(GUEST_PATH, elfBytes, { canOwn: true });
          elfBytes = null;
          m.FS.chmod(GUEST_PATH, 0o755);
          m.FS.mkdir(RPC_DIR);
          m.ENV.VINE_NATIVE_FAULT = "1";
          if (useSingleThread) m.ENV.VINE_COOP_STEP = "1";
          if (noJit) m.ENV.BLINK_NO_WASM_JIT = "1";
          for (const [k, v] of Object.entries(env)) m.ENV[k] = String(v);
        },
      ],
      onExit: (code) => {
        if (rpcBox.rpc) {
          rpcBox.rpc.exited = true;
          rpcBox.rpc.exitCode = code;
        }
      },
    };

    if (wasmModule) {
      // Static precompiled WebAssembly.Module (e.g. Cloudflare Workers `import wasm from './blink-st.wasm'`).
      modOpts.instantiateWasm = (imports, receiveInstance) => {
        WebAssembly.instantiate(wasmModule, imports).then((inst) => receiveInstance(inst, wasmModule));
        return {};
      };
      if (!locateFile) modOpts.locateFile = (p) => p;
    } else if (wasmBinary) {
      modOpts.instantiateWasm = (imports, receiveInstance) => {
        WebAssembly.instantiate(wasmBinary, imports).then((res) => receiveInstance(res.instance, res.module));
        return {};
      };
      if (!locateFile) modOpts.locateFile = (p) => p;
    }
    if (locateFile) modOpts.locateFile = locateFile;

    const createFn = typeof factoryModule === "function" ? factoryModule : factoryModule.default;
    const mod = await createFn(modOpts);

    if (useSingleThread) {
      // Guest ELF is already loaded into Blink's virtual memory; unlink MEMFS copy to reclaim ~24 MB RAM.
      try { mod.FS.unlink(GUEST_PATH); } catch {}
    }

    const rpc = useSingleThread
      ? new SteppedMemfsRpc(mod, { stepQuanta })
      : new MemfsRpc(mod);
    rpc.logs = logs;
    rpcBox.rpc = rpc;

    const ready = await rpc.waitReady(startupTimeoutMs);
    if (!useSingleThread) {
      // In pthread mode main() runs on a worker; once ready, the ELF is mapped and /vine can be unlinked.
      try { mod.FS.unlink(GUEST_PATH); } catch {}
    }
    if (ready.event === "error") throw new Error(`vine_open failed: ${ready.error || "unknown error"}`);
    return new Cdm(rpc, ready, useSingleThread ? "wasm-st" : "wasm-web");
  }

  async aesSelfTest() {
    return Boolean((await this._rpc.call("aes_self_test")).passed);
  }

  get wasmHeapBytes() {
    return this._rpc?.mod?.HEAPU8?.byteLength ?? 0;
  }

  async openSession() {
    const res = await this._rpc.call("session_open");
    return new Session(this, res.session);
  }

  async close() {
    try {
      await this._rpc.call("close", {}, 5_000);
    } catch {}
    if (this._rpc) {
      this._rpc.mod = null;
    }
  }

  async [Symbol.asyncDispose]() {
    await this.close();
  }
}
