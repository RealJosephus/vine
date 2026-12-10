import { spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(HERE, "..");
const REPO_ROOT = path.resolve(PKG_ROOT, "..", "..");

function firstExisting(candidates) {
  for (const p of candidates) {
    if (p && fs.existsSync(p) && fs.statSync(p).isFile()) return p;
  }
  return null;
}

export function findWasmBundle(wasmDir) {
  const dirs = [
    wasmDir,
    process.env.VINE_WASM_DIR,
    path.join(PKG_ROOT, "runtime"),
    path.join(REPO_ROOT, "build", "wasm"),
    path.resolve("build", "wasm"),
  ].filter(Boolean);

  for (const d of dirs) {
    const blinkJs = path.join(d, "blink.js");
    const blinkWasm = path.join(d, "blink.wasm");
    const vineBin = firstExisting([
      path.join(d, "vine-x86_64-musl"),
      path.join(d, "vine"),
    ]);
    if (fs.existsSync(blinkJs) && fs.existsSync(blinkWasm) && vineBin) {
      return { dir: d, blinkJs, blinkWasm, vineBin };
    }
  }
  return null;
}

export function findNativeBin(nativeBin) {
  const exe = process.platform === "win32" ? "vine.exe" : "vine";
  return firstExisting([
    nativeBin,
    process.env.VINE_BIN,
    path.join(PKG_ROOT, "runtime", exe),
    path.join(REPO_ROOT, "build", "Release", exe),
    path.join(REPO_ROOT, "build", exe),
    path.resolve("build", "Release", exe),
    path.resolve("build", exe),
  ]);
}

export function detectBackends(options = {}) {
  return {
    wasm: findWasmBundle(options.wasmDir),
    native: findNativeBin(options.nativeBin),
  };
}

function toBlinkPath(targetPath, cwd) {
  const abs = path.resolve(targetPath);
  if (process.platform !== "win32") return abs;
  const rel = path.relative(cwd, abs);
  if (!rel.startsWith("..") && !path.isAbsolute(rel)) {
    return rel.replaceAll("\\", "/") || ".";
  }
  if (/^[a-zA-Z]:/.test(abs)) {
    return abs.replaceAll("\\", "/");
  }
  return abs.replaceAll("\\", "/");
}

function writeAtomic(filePath, content) {
  const tmp = `${filePath}.tmp`;
  fs.writeFileSync(tmp, content, "utf8");
  fs.renameSync(tmp, filePath);
}

export class RpcClient {
  constructor({ backend, child, rpcDir, cwd }) {
    this.backend = backend;
    this.child = child;
    this.rpcDir = rpcDir;
    this.cwd = cwd;
    this.seq = 0;
    this.closed = false;
    this.stderrChunks = [];
    this._lineBuf = "";
    this._pending = new Map();
    this._exited = false;
    this._exitCode = null;
    this._exitError = null;
    this._onExitCbs = [];

    child.stderr.on("data", (chunk) => {
      if (this.stderrChunks.length < 64) this.stderrChunks.push(chunk.toString("utf8"));
    });
    child.on("error", (err) => {
      this._failAll(err);
    });
    child.on("exit", (code, signal) => {
      this._exited = true;
      this._exitCode = code;
      const err = new Error(
        `vine runtime exited unexpectedly (code=${code}, signal=${signal})${this._stderrTail()}`
      );
      this._failAll(err);
    });

    if (!rpcDir) {
      child.stdout.on("data", (chunk) => {
        this._lineBuf += chunk.toString("utf8");
        let idx;
        while ((idx = this._lineBuf.indexOf("\n")) !== -1) {
          const line = this._lineBuf.slice(0, idx).trim();
          this._lineBuf = this._lineBuf.slice(idx + 1);
          if (!line || !line.startsWith("{")) continue;
          let msg;
          try {
            msg = JSON.parse(line);
          } catch {
            continue;
          }
          const key = msg.event ? "__ready__" : msg.id;
          const waiter = this._pending.get(key);
          if (waiter) {
            this._pending.delete(key);
            waiter.resolve(msg);
          }
        }
      });
    }
  }

  _stderrTail() {
    const s = this.stderrChunks.join("").trim();
    return s ? `: ${s.slice(-400)}` : "";
  }

  _failAll(err) {
    this._exitError = err;
    for (const { reject } of this._pending.values()) reject(err);
    this._pending.clear();
    for (const cb of this._onExitCbs) cb(err);
    this._onExitCbs = [];
  }

  _cleanupRpcDir() {
    if (this.rpcDir) {
      try {
        fs.rmSync(this.rpcDir, { recursive: true, force: true });
      } catch {}
      this.rpcDir = null;
    }
  }

  async _waitFile(filePath, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (this._exited) {
        if (fs.existsSync(filePath) && fs.statSync(filePath).size > 0) {
          const data = fs.readFileSync(filePath, "utf8");
          try { fs.unlinkSync(filePath); } catch {}
          return JSON.parse(data);
        }
        throw this._exitError || new Error(`vine runtime exited${this._stderrTail()}`);
      }
      if (fs.existsSync(filePath)) {
        try {
          const st = fs.statSync(filePath);
          if (st.size > 0) {
            const data = fs.readFileSync(filePath, "utf8");
            try { fs.unlinkSync(filePath); } catch {}
            return JSON.parse(data);
          }
        } catch {}
      }
      await new Promise((r) => setTimeout(r, 10));
    }
    throw new Error(`timed out waiting for vine runtime response (${timeoutMs}ms)${this._stderrTail()}`);
  }

  async waitReady(timeoutMs) {
    let msg;
    if (this.rpcDir) {
      msg = await this._waitFile(path.join(this.rpcDir, "ready.json"), timeoutMs);
    } else {
      msg = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._pending.delete("__ready__");
          reject(new Error(`timed out waiting for vine runtime startup (${timeoutMs}ms)${this._stderrTail()}`));
        }, timeoutMs);
        this._pending.set("__ready__", {
          resolve: (m) => { clearTimeout(timer); resolve(m); },
          reject: (e) => { clearTimeout(timer); reject(e); },
        });
      });
    }
    if (msg.event === "error") {
      throw new Error(`vine_open failed: ${msg.error || "unknown error"}`);
    }
    return msg;
  }

  async call(cmd, params = {}, timeoutMs = 120_000) {
    if (this.closed) throw new Error("Cdm is already closed");
    if (this._exited) throw this._exitError || new Error("vine runtime exited");

    const id = ++this.seq;
    const payload = JSON.stringify({ id, cmd, ...params });

    let msg;
    if (this.rpcDir) {
      const reqPath = path.join(this.rpcDir, `req-${id}.json`);
      const resPath = path.join(this.rpcDir, `res-${id}.json`);
      writeAtomic(reqPath, payload);
      msg = await this._waitFile(resPath, timeoutMs);
    } else {
      msg = await new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          this._pending.delete(id);
          reject(new Error(`vine RPC '${cmd}' timed out after ${timeoutMs}ms${this._stderrTail()}`));
        }, timeoutMs);
        this._pending.set(id, {
          resolve: (m) => { clearTimeout(timer); resolve(m); },
          reject: (e) => { clearTimeout(timer); reject(e); },
        });
        this.child.stdin.write(`${payload}\n`);
      });
    }

    if (!msg.ok) {
      const err = new Error(`${cmd}: ${msg.error || `error code ${msg.code}`}`);
      err.code = msg.code;
      throw err;
    }
    return msg;
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    try {
      if (!this._exited) {
        const id = ++this.seq;
        const payload = JSON.stringify({ id, cmd: "close" });
        if (this.rpcDir) {
          writeAtomic(path.join(this.rpcDir, `req-${id}.json`), payload);
        } else {
          this.child.stdin.end(`${payload}\n`);
        }
        await new Promise((resolve) => {
          if (this._exited) return resolve();
          const t = setTimeout(resolve, 2000);
          this.child.once("exit", () => { clearTimeout(t); resolve(); });
        });
      }
    } catch {}
    if (!this._exited) {
      try { this.child.kill("SIGKILL"); } catch {}
    }
    this._cleanupRpcDir();
  }

  static async spawn(dllPath, options = {}) {
    const requested = options.backend || "auto";
    const found = detectBackends(options);
    let backend;

    if (requested === "wasm") {
      if (!found.wasm) {
        throw new Error(
          "WebAssembly runtime bundle (blink.js + blink.wasm + vine-x86_64-musl) not found; " +
          "build via scripts/build-wasm-runtime.sh or set VINE_WASM_DIR"
        );
      }
      backend = "wasm";
    } else if (requested === "native") {
      if (!found.native) {
        throw new Error("native vine binary not found; build via make/cmake or set VINE_BIN");
      }
      backend = "native";
    } else if (requested === "auto") {
      // Prefer universal Wasm if explicitly present and native isn't, or native when built for this host
      if (found.native) backend = "native";
      else if (found.wasm) backend = "wasm";
      else {
        throw new Error(
          "neither native vine binary nor WebAssembly runtime bundle found; " +
          "set VINE_WASM_DIR or VINE_BIN"
        );
      }
    } else {
      throw new Error(`unknown backend '${requested}' (expected 'auto', 'wasm', or 'native')`);
    }

    const cwd = process.cwd();
    const env = { ...process.env };
    if (options.nativeFault !== false) env.VINE_NATIVE_FAULT = "1";

    let child;
    let rpcDir = null;

    if (backend === "wasm") {
      const bundle = found.wasm;
      if (process.platform !== "win32") {
        try { fs.chmodSync(bundle.vineBin, 0o755); } catch {}
      }
      const tag = `vine-rpc-${process.pid}-${crypto.randomBytes(4).toString("hex")}`;
      if (process.platform === "win32") {
        // Keep rpcDir under cwd on Windows so Blink's POSIX VFS can open it with a clean relative path
        rpcDir = path.join(cwd, `.${tag}`);
        fs.mkdirSync(rpcDir, { recursive: true });
      } else {
        rpcDir = fs.mkdtempSync(path.join(os.tmpdir(), "vine-rpc-"));
      }
      if (options.alpineOverlay || process.env.BLINK_OVERLAYS) {
        env.BLINK_OVERLAYS = options.alpineOverlay || process.env.BLINK_OVERLAYS;
      }
      const args = [
        bundle.blinkJs,
        "-m",
        toBlinkPath(bundle.vineBin, cwd),
        "serve",
        "--rpc-dir",
        toBlinkPath(rpcDir, cwd),
      ];
      if (dllPath) {
        args.push("--dll", toBlinkPath(dllPath, cwd));
      }
      child = spawn(process.execPath, args, {
        cwd,
        env,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } else {
      const args = ["serve"];
      if (dllPath) args.push("--dll", path.resolve(dllPath));
      child = spawn(found.native, args, {
        cwd,
        env,
        stdio: ["pipe", "pipe", "pipe"],
      });
    }

    const client = new RpcClient({ backend, child, rpcDir, cwd });
    const startupTimeout = options.timeoutMs ?? (backend === "wasm" ? 240_000 : 30_000);
    try {
      const ready = await client.waitReady(startupTimeout);
      return { client, ready };
    } catch (err) {
      await client.close();
      throw err;
    }
  }
}
