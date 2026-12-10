import fs from "node:fs";
import path from "node:path";
import * as pssh from "./pssh.mjs";

function decodeInitData(text) {
  const compact = text.replace(/\s+/g, "");
  if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) {
    return new Uint8Array(Buffer.from(compact, "hex"));
  }
  return new Uint8Array(Buffer.from(compact, "base64"));
}

export function load(vectorPath) {
  const stat = fs.statSync(vectorPath);
  const filePath = stat.isDirectory() ? path.join(vectorPath, "vector.json") : vectorPath;
  const raw = JSON.parse(fs.readFileSync(filePath, "utf8"));
  const dir = path.dirname(path.resolve(filePath));
  const kidHex = (raw.kidHex || (raw.kid || "").replace(/-/g, "")).toLowerCase();
  if (!kidHex) throw new Error("vector has no kid");
  const kid = new Uint8Array(Buffer.from(kidHex, "hex"));
  const psshBytes = raw.pssh ? decodeInitData(raw.pssh) : pssh.build(kid);
  return {
    ...raw,
    dir,
    kidHex,
    kid,
    psshBytes,
    keyHex: raw.keyHex ? raw.keyHex.toLowerCase() : undefined,
  };
}

export function sampleBytes(descriptor) {
  const names = Array.isArray(descriptor.sample)
    ? descriptor.sample
    : descriptor.sample
      ? [descriptor.sample]
      : [];
  const chunks = [];
  for (const name of names) {
    const p = path.join(descriptor.dir || ".", name);
    if (fs.existsSync(p)) chunks.push(fs.readFileSync(p));
  }
  return chunks.length ? new Uint8Array(Buffer.concat(chunks)) : undefined;
}
