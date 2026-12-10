// Browser & browser-extension binding: runs the static embedded-CDM guest binary under blink-web.wasm.
// Supports both cross-origin isolated pages (COOP/COEP) and MV3 extensions (extension pages & offscreen docs).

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
 * Inspect browser / extension / serverless capabilities relevant to running blink-web.wasm
 * and issuing Widevine license requests (CORS classification).
 */
export function detectEnvironment() {
  const isExtension =
    typeof globalThis.chrome !== "undefined" &&
    Boolean(globalThis.chrome?.runtime?.id);
  const crossOriginIsolated = Boolean(globalThis.crossOriginIsolated);
  const sharedArrayBuffer = typeof SharedArrayBuffer !== "undefined";
  let wasmDynamicCompile = false;
  try {
    // Minimal valid empty Wasm module (magic + version 1)
    new WebAssembly.Module(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00]));
    wasmDynamicCompile = true;
  } catch {
    wasmDynamicCompile = false;
  }
  return {
    isExtension,
    crossOriginIsolated,
    sharedArrayBuffer,
    pthreadsSupported: crossOriginIsolated && sharedArrayBuffer && typeof Worker !== "undefined",
    wasmDynamicCompile,
    // Extension pages with host_permissions bypass server CORS; regular web pages need server CORS or a proxy.
    corsMode: isExtension ? "extension-host-permissions" : "web-cors-or-proxy",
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
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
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
      await sleep(10);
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
  constructor(rpc, info) {
    this._rpc = rpc;
    this.backend = "wasm-web";
    this.host = info.host;
    this.version = info.version;
    this.base = info.base;
  }

  static async open({
    blinkUrl,
    guestUrl,
    guestBytes,
    wasmBinary,
    locateFile,
    env = {},
    noJit = false,
    onLog = () => {},
    startupTimeoutMs = 300_000,
  }) {
    if (!globalThis.crossOriginIsolated) {
      throw new Error("page is not cross-origin isolated (need COOP: same-origin and COEP: require-corp) for pthreads");
    }
    if (!guestBytes && !guestUrl) {
      throw new Error("Cdm.open requires either guestUrl or guestBytes");
    }
    const [factoryModule, rawGuest] = await Promise.all([
      import(/* @vite-ignore */ blinkUrl),
      guestBytes
        ? Promise.resolve(guestBytes instanceof Uint8Array ? guestBytes : new Uint8Array(guestBytes))
        : fetch(guestUrl).then(async (r) => {
            if (!r.ok) throw new Error(`failed to fetch guest binary: HTTP ${r.status}`);
            return new Uint8Array(await r.arrayBuffer());
          }),
    ]);
    const elfBytes = await maybeGunzip(rawGuest);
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
          m.FS.writeFile(GUEST_PATH, elfBytes);
          m.FS.chmod(GUEST_PATH, 0o755);
          m.FS.mkdir(RPC_DIR);
          m.ENV.VINE_NATIVE_FAULT = "1";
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
    if (wasmBinary) modOpts.wasmBinary = wasmBinary;
    if (locateFile) modOpts.locateFile = locateFile;
    const mod = await factoryModule.default(modOpts);
    const rpc = new MemfsRpc(mod);
    rpc.logs = logs;
    rpcBox.rpc = rpc;
    const ready = await rpc.waitReady(startupTimeoutMs);
    if (ready.event === "error") throw new Error(`vine_open failed: ${ready.error || "unknown error"}`);
    return new Cdm(rpc, ready);
  }

  async aesSelfTest() {
    return Boolean((await this._rpc.call("aes_self_test")).passed);
  }

  async openSession() {
    const res = await this._rpc.call("session_open");
    return new Session(this, res.session);
  }

  async close() {
    try {
      await this._rpc.call("close", {}, 5_000);
    } catch {}
  }

  async [Symbol.asyncDispose]() {
    await this.close();
  }
}
