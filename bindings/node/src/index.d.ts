export type BackendKind = "auto" | "wasm" | "native";

export interface OpenOptions {
  dllPath?: string;
  backend?: BackendKind;
  wasmDir?: string;
  nativeBin?: string;
  alpineOverlay?: string;
  timeoutMs?: number;
  nativeFault?: boolean;
}

export interface KeyInfo {
  kid: Uint8Array;
  kidHex: string;
  status: number;
  systemCode: number;
}

export interface ExtractOptions {
  kid?: Uint8Array | string;
  sample?: Uint8Array;
  blocks?: number;
  minVotes?: number;
  timeoutMs?: number;
}

export interface KeyResult {
  kid: Uint8Array;
  kidHex: string;
  key: Uint8Array;
  keyHex: string;
  k10: Uint8Array;
  k10Hex: string;
  keyStatus: number;
  verifyOk: number;
  verifyBad: number;
  coreCalls: number;
  stepsUsed: number;
  blocksUsed: number;
  votes: number;
  extractMs: number;
}

export class Session {
  readonly keys: KeyInfo[];
  challenge(psshBytes: Uint8Array, options?: { timeoutMs?: number }): Promise<Uint8Array>;
  update(licenseBytes: Uint8Array, options?: { timeoutMs?: number }): Promise<KeyInfo[]>;
  extractKey(options?: ExtractOptions): Promise<KeyResult>;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export class Cdm {
  readonly backend: "wasm" | "native";
  readonly host: string;
  readonly version: string;
  readonly base: string;
  static open(options?: OpenOptions): Promise<Cdm>;
  static open(dllPath: string, options?: OpenOptions): Promise<Cdm>;
  info(): Promise<{ host: string; version: string; base: string }>;
  aesSelfTest(): Promise<boolean>;
  openSession(): Promise<Session>;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export function detectBackends(options?: { wasmDir?: string; nativeBin?: string }): {
  wasm: { dir: string; blinkJs: string; blinkWasm: string; vineBin: string } | null;
  native: string | null;
};

export namespace aes {
  function expand(key: Uint8Array): Uint8Array;
  function encryptBlock(key: Uint8Array, block: Uint8Array): Uint8Array;
  function k10(key: Uint8Array): Uint8Array;
  function invertSchedule(lastRoundKey: Uint8Array): Uint8Array;
  function selfTest(): boolean;
}

export namespace pssh {
  const WIDEVINE_SYSTEM_ID: Uint8Array;
  function build(kid: Uint8Array, extra?: Uint8Array): Uint8Array;
  function parseKids(blob: Uint8Array): Uint8Array[];
}

export namespace license {
  function post(
    url: string,
    challenge: Uint8Array,
    options?: { token?: string; headers?: Record<string, string>; timeoutMs?: number }
  ): Promise<Uint8Array>;
}

export namespace vector {
  function load(vectorPath: string): {
    dir: string;
    kidHex: string;
    kid: Uint8Array;
    psshBytes: Uint8Array;
    keyHex?: string;
    licenseUrl?: string;
    token?: string;
    sample?: string | string[];
  };
  function sampleBytes(descriptor: { dir?: string; sample?: string | string[] }): Uint8Array | undefined;
}
