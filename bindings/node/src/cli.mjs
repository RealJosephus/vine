#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { Cdm, aes, detectBackends, license, vector } from "./index.mjs";

function parseArgs(argv) {
  const opts = {
    cmd: "run",
    dll: null,
    backend: "auto",
    out: "out",
    blocks: 0,
  };
  let i = 0;
  if (argv[0] && !argv[0].startsWith("-")) {
    opts.cmd = argv[0];
    i = 1;
  }
  for (; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dll") opts.dll = argv[++i];
    else if (a === "--vector") opts.vector = argv[++i];
    else if (a === "--backend") opts.backend = argv[++i];
    else if (a === "--wasm-dir") opts.wasmDir = argv[++i];
    else if (a === "--native-bin") opts.nativeBin = argv[++i];
    else if (a === "--out") opts.out = argv[++i];
    else if (a === "--expect") opts.expect = argv[++i];
    else if (a === "--license-url") opts.licenseUrl = argv[++i];
    else if (a === "--token") opts.token = argv[++i];
    else if (a === "--blocks") opts.blocks = Number(argv[++i]);
  }
  return opts;
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));

  if (opts.cmd === "aes") {
    const ok = aes.selfTest();
    console.log(`aes self-test: ${ok ? "ok" : "FAILED"}`);
    process.exit(ok ? 0 : 1);
  }

  if (opts.cmd === "info") {
    const found = detectBackends(opts);
    console.log(`backends    : wasm=${found.wasm ? "yes" : "no"} native=${found.native ? "yes" : "no"}`);
    const cdm = opts.dll ? await Cdm.open(opts.dll, opts) : await Cdm.open(opts);
    try {
      console.log(`backend     : ${cdm.backend}`);
      console.log(`host        : ${cdm.host}`);
      console.log(`cdm version : ${cdm.version}`);
      console.log(`image base  : ${cdm.base}`);
    } finally {
      await cdm.close();
    }
    return;
  }

  if (opts.cmd === "run") {
    if (!opts.vector) {
      console.error("--vector is required");
      process.exit(2);
    }
    const t0 = Date.now();
    const desc = vector.load(opts.vector);
    const sample = vector.sampleBytes(desc);
    const cdm = opts.dll ? await Cdm.open(opts.dll, opts) : await Cdm.open(opts);
    let key;
    try {
      const sess = await cdm.openSession();
      try {
        const chal = await sess.challenge(desc.psshBytes);
        const url = opts.licenseUrl || desc.licenseUrl;
        const resp = await license.post(url, chal, {
          token: opts.token ?? desc.token,
        });
        await sess.update(resp);
        key = await sess.extractKey({ sample, blocks: opts.blocks });
      } finally {
        await sess.close();
      }
    } finally {
      await cdm.close();
    }

    const elapsedMs = Date.now() - t0;
    const expected = (opts.expect || desc.keyHex || "").toLowerCase();
    fs.mkdirSync(opts.out, { recursive: true });
    fs.writeFileSync(path.join(opts.out, "keys.txt"), `${key.kidHex}:${key.keyHex}\n`);
    fs.writeFileSync(
      path.join(opts.out, "result.json"),
      JSON.stringify(
        {
          backend: cdm.backend,
          host: cdm.host,
          kidHex: key.kidHex,
          keyHex: key.keyHex,
          k10: key.k10Hex,
          match: expected ? key.keyHex === expected : null,
          verify: { ok: key.verifyOk, bad: key.verifyBad },
          coreCalls: key.coreCalls,
          stepsUsed: key.stepsUsed,
          blocksUsed: key.blocksUsed,
          extractMs: key.extractMs,
          elapsedMs,
        },
        null,
        2
      ) + "\n"
    );
    console.log(`KID:KEY     : ${key.kidHex}:${key.keyHex}`);
    console.log(
      `stats       : backend=${cdm.backend} calls=${key.coreCalls} steps=${key.stepsUsed} ` +
        `blocks=${key.blocksUsed} verify=${key.verifyOk}/${key.verifyOk + key.verifyBad} ` +
        `extract=${key.extractMs}ms total=${elapsedMs}ms`
    );
    if (expected && key.keyHex !== expected) {
      console.error(`MISMATCH    : expected ${expected}`);
      process.exit(1);
    }
    return;
  }

  console.error(`unknown command: ${opts.cmd}`);
  process.exit(2);
}

main().catch((err) => {
  console.error(`error: ${err.message}`);
  process.exit(1);
});
