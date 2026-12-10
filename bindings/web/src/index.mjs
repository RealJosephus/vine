// Browser binding: runs the static embedded-CDM guest binary under blink.wasm (pthreads, so the page must be
// cross-origin isolated: COOP same-origin + COEP require-corp). Requests/responses go through a MEMFS RPC dir.

const RPC_DIR = "/rpc";
const GUEST_PATH = "/vine";

export function toHex(bytes) {
  let s = "";
  for (const b of bytes) s += b.toString(16).padStart(2, "0");
  return s;
}

export function fromHex(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

export function fromBase64(b64) {
  const bin = atob(b64.replace(/\s+/g, ""));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export async function postLicense(url, challenge, { token, headers = {}, timeoutMs = 90_000 } = {}) {
  const reqHeaders = { "Content-Type": "application/octet-stream", ...headers };
  if (token) reqHeaders["X-AxDRM-Message"] = token;
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const res = await fetch(url, { method: "POST", headers: reqHeaders, body: challenge, signal: ac.signal });
    if (!res.ok) throw new Error(`license server returned HTTP ${res.status}`);
    return new Uint8Array(await res.arrayBuffer());
  } finally {
    clearTimeout(timer);
  }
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
      await sleep(15);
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
}

export class Cdm {
  constructor(rpc, info) {
    this._rpc = rpc;
    this.backend = "wasm-web";
    this.host = info.host;
    this.version = info.version;
    this.base = info.base;
  }

  /**
   * @param {object} opts
   * @param {string} opts.blinkUrl  URL of blink-web.js (ES module factory, sibling blink-web.wasm)
   * @param {string} opts.guestUrl  URL of the static vine ELF (vine-x86_64-musl)
   * @param {(line:string)=>void} [opts.onLog]
   */
  static async open({ blinkUrl, guestUrl, onLog = () => {}, startupTimeoutMs = 300_000 }) {
    if (!globalThis.crossOriginIsolated) {
      throw new Error("page is not cross-origin isolated (need COOP: same-origin and COEP: require-corp) for pthreads");
    }
    const [factoryModule, guestBytes] = await Promise.all([
      import(/* @vite-ignore */ blinkUrl),
      fetch(guestUrl).then(async (r) => {
        if (!r.ok) throw new Error(`failed to fetch guest binary: HTTP ${r.status}`);
        return new Uint8Array(await r.arrayBuffer());
      }),
    ]);
    const rpcBox = { rpc: null };
    const logs = [];
    const note = (s) => {
      logs.push(s);
      onLog(s);
    };
    const mod = await factoryModule.default({
      arguments: ["-m", GUEST_PATH, "serve", "--rpc-dir", RPC_DIR],
      print: note,
      printErr: note,
      preRun: [
        (m) => {
          m.FS.writeFile(GUEST_PATH, guestBytes);
          m.FS.chmod(GUEST_PATH, 0o755);
          m.FS.mkdir(RPC_DIR);
          m.ENV.VINE_NATIVE_FAULT = "1";
        },
      ],
      onExit: (code) => {
        if (rpcBox.rpc) {
          rpcBox.rpc.exited = true;
          rpcBox.rpc.exitCode = code;
        }
      },
    });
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
}
