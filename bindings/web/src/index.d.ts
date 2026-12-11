export function toHex(bytes: Uint8Array): string;
export function fromHex(hex: string): Uint8Array;
export function fromBase64(b64: string): Uint8Array;

export interface EnvironmentInfo {
  isExtension: boolean;
  isServiceWorker: boolean;
  isWebWorker: boolean;
  isCloudflareWorker: boolean;
  crossOriginIsolated: boolean;
  sharedArrayBuffer: boolean;
  pthreadsSupported: boolean;
  wasmDynamicCompile: boolean;
  recommendedMode: "pthread" | "single-thread";
  corsMode: "extension-host-permissions" | "serverless-server-side" | "web-cors-or-proxy";
}

export function detectEnvironment(): EnvironmentInfo;

export interface PostLicenseOptions {
  token?: string;
  headers?: Record<string, string>;
  timeoutMs?: number;
  credentials?: RequestCredentials;
  mode?: RequestMode;
  fetchImpl?: typeof fetch;
}

export function postLicense(
  url: string,
  challenge: Uint8Array,
  options?: PostLicenseOptions
): Promise<Uint8Array>;

export interface CdmOpenOptions {
  mode?: "auto" | "single-thread" | "pthread";
  blinkUrl?: string;
  blinkStUrl?: string;
  blinkFactory?: (opts: Record<string, unknown>) => Promise<unknown>;
  guestUrl?: string;
  guestBytes?: Uint8Array | ArrayBuffer;
  wasmBinary?: Uint8Array | ArrayBuffer;
  wasmModule?: WebAssembly.Module;
  locateFile?: (path: string, prefix: string) => string;
  env?: Record<string, string>;
  noJit?: boolean;
  stepQuanta?: number;
  onLog?: (line: string) => void;
  startupTimeoutMs?: number;
}

export interface KeyStatusEntry {
  kidHex: string;
  status: string;
  systemCode: number;
}

export interface ExtractKeyResult {
  kidHex: string;
  keyHex: string;
  k10Hex: string;
  verifyOk: number;
  verifyBad: number;
  coreCalls: number;
  stepsUsed: number;
  extractMs: number;
}

export class Session {
  challenge(psshBytes: Uint8Array, options?: { timeoutMs?: number }): Promise<Uint8Array>;
  update(licenseBytes: Uint8Array, options?: { timeoutMs?: number }): Promise<KeyStatusEntry[]>;
  extractKey(options?: {
    kid?: string;
    sample?: string;
    blocks?: number;
    minVotes?: number;
    timeoutMs?: number;
  }): Promise<ExtractKeyResult>;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}

export class Cdm {
  readonly backend: "wasm-web" | "wasm-st";
  readonly host: string;
  readonly version: string;
  readonly base: string;
  readonly wasmHeapBytes: number;

  static open(options: CdmOpenOptions): Promise<Cdm>;
  aesSelfTest(): Promise<boolean>;
  openSession(): Promise<Session>;
  close(): Promise<void>;
  [Symbol.asyncDispose](): Promise<void>;
}
