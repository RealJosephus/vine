import * as aes from "./aes.mjs";
import * as license from "./license.mjs";
import * as pssh from "./pssh.mjs";
import { RpcClient, detectBackends } from "./transport.mjs";
import * as vector from "./vector.mjs";

export { aes, detectBackends, license, pssh, vector };

function toHex(data) {
  return Buffer.from(data).toString("hex");
}

function fromHex(hex) {
  return new Uint8Array(Buffer.from(hex, "hex"));
}

export class Session {
  constructor(cdm, handle) {
    this._cdm = cdm;
    this._handle = handle;
    this._closed = false;
    this._keys = [];
  }

  get keys() {
    return this._keys;
  }

  async challenge(psshBytes, options = {}) {
    const defaultTimeout = this._cdm.backend === "wasm" ? 240_000 : 30_000;
    const timeout = options.timeoutMs ?? defaultTimeout;
    const res = await this._cdm._rpc.call(
      "challenge",
      { session: this._handle, pssh: toHex(psshBytes), timeout },
      timeout + 15_000
    );
    return fromHex(res.challenge);
  }

  async update(licenseBytes, options = {}) {
    const defaultTimeout = this._cdm.backend === "wasm" ? 300_000 : 30_000;
    const timeout = options.timeoutMs ?? defaultTimeout;
    const res = await this._cdm._rpc.call(
      "update",
      { session: this._handle, license: toHex(licenseBytes), timeout },
      timeout + 15_000
    );
    this._keys = (res.keys || []).map((k) => ({
      kid: fromHex(k.kid),
      kidHex: k.kid,
      status: k.status,
      systemCode: k.systemCode,
    }));
    return this._keys;
  }

  async extractKey(options = {}) {
    const defaultTimeout = this._cdm.backend === "wasm" ? 120_000 : 30_000;
    const params = { session: this._handle };
    if (options.kid) params.kid = typeof options.kid === "string" ? options.kid : toHex(options.kid);
    if (options.sample) params.sample = toHex(options.sample);
    if (options.blocks) params.blocks = options.blocks;
    if (options.minVotes) params.minVotes = options.minVotes;

    const res = await this._cdm._rpc.call(
      "extract",
      params,
      options.timeoutMs ?? defaultTimeout
    );
    return {
      kid: fromHex(res.kid),
      kidHex: res.kid,
      key: fromHex(res.key),
      keyHex: res.key,
      k10: fromHex(res.k10),
      k10Hex: res.k10,
      keyStatus: res.keyStatus,
      verifyOk: res.verifyOk,
      verifyBad: res.verifyBad,
      coreCalls: res.coreCalls,
      stepsUsed: res.stepsUsed,
      blocksUsed: res.blocksUsed,
      votes: res.votes,
      extractMs: res.extractMs,
    };
  }

  async close() {
    if (this._closed) return;
    this._closed = true;
    if (!this._cdm._rpc.closed) {
      try {
        await this._cdm._rpc.call("session_close", { session: this._handle }, 5_000);
      } catch {}
    }
  }

  async [Symbol.asyncDispose]() {
    await this.close();
  }
}

export class Cdm {
  constructor(rpc, info) {
    this._rpc = rpc;
    this.backend = rpc.backend;
    this.host = info.host;
    this.version = info.version;
    this.base = info.base;
  }

  static async open(dllPathOrOptions = {}, maybeOptions = undefined) {
    let dllPath = null;
    let options = {};
    if (typeof dllPathOrOptions === "string") {
      dllPath = dllPathOrOptions;
      options = maybeOptions || {};
    } else if (dllPathOrOptions && typeof dllPathOrOptions === "object") {
      options = dllPathOrOptions;
      dllPath = options.dllPath ?? null;
    }
    const { client, ready } = await RpcClient.spawn(dllPath, options);
    return new Cdm(client, ready);
  }

  async info() {
    return this._rpc.call("info");
  }

  async aesSelfTest() {
    const res = await this._rpc.call("aes_self_test");
    return Boolean(res.passed);
  }

  async openSession() {
    const res = await this._rpc.call("session_open");
    return new Session(this, res.session);
  }

  async close() {
    await this._rpc.close();
  }

  async [Symbol.asyncDispose]() {
    await this.close();
  }
}
