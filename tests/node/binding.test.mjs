import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { Cdm, aes, detectBackends, license, pssh, vector } from "../../bindings/node/src/index.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");
const DLL = path.join(ROOT, "vendor", "widevinecdm.dll");
const VECTOR = path.join(ROOT, "tests", "vectors", "axinom-cmaf-h264-singlekey");
const EXPECTED_KID = "302f80dd411e4886bca5bb1f8018a024";
const EXPECTED_KEY = "15b2aaf906ebec6309d40f91289127b8";

const REQUESTED_BACKEND = process.env.VINE_TEST_BACKEND || "auto";

test("AES-128 FIPS-197 and K10 schedule inversion", () => {
  assert.equal(aes.selfTest(), true);
  const ct = aes.encryptBlock(
    Buffer.from("000102030405060708090a0b0c0d0e0f", "hex"),
    Buffer.from("00112233445566778899aabbccddeeff", "hex")
  );
  assert.equal(Buffer.from(ct).toString("hex"), "69c4e0d86a7b0430d8cdb78070b4c55a");

  const key = Buffer.from(EXPECTED_KEY, "hex");
  const k10 = aes.k10(key);
  assert.equal(Buffer.from(aes.invertSchedule(k10)).toString("hex"), EXPECTED_KEY);
});

test("Widevine PSSH build and parse round-trip", () => {
  const kid = Buffer.from(EXPECTED_KID, "hex");
  const box = pssh.build(kid);
  const parsed = pssh.parseKids(box);
  assert.equal(parsed.length, 1);
  assert.equal(Buffer.from(parsed[0]).toString("hex"), EXPECTED_KID);

  const desc = vector.load(VECTOR);
  const vecKids = pssh.parseKids(desc.psshBytes);
  assert.equal(vecKids.length, 1);
  assert.equal(Buffer.from(vecKids[0]).toString("hex"), EXPECTED_KID);
});

test("Live CDM E2E key extraction via persistent vine serve", async (t) => {
  if (!fs.existsSync(DLL)) {
    t.skip("vendor/widevinecdm.dll not present");
    return;
  }
  const found = detectBackends();
  if (REQUESTED_BACKEND === "wasm" && !found.wasm) {
    t.skip("Wasm runtime bundle not available");
    return;
  }
  if (REQUESTED_BACKEND === "native" && !found.native) {
    t.skip("Native vine binary not available");
    return;
  }
  if (!found.wasm && !found.native) {
    t.skip("No vine runtime backend built");
    return;
  }

  const desc = vector.load(VECTOR);
  const t0 = Date.now();
  const cdm = await Cdm.open(DLL, { backend: REQUESTED_BACKEND });
  try {
    assert.ok(cdm.version.length > 0);
    assert.ok(cdm.base.startsWith("0x"));
    assert.equal(await cdm.aesSelfTest(), true);

    // Session 1: default deterministic blocks (no media file required)
    const sess = await cdm.openSession();
    try {
      const chal = await sess.challenge(desc.psshBytes);
      assert.ok(chal.length > 100);
      const lic = await license.post(desc.licenseUrl, chal, { token: desc.token });
      assert.ok(lic.length > 0);
      const keys = await sess.update(lic);
      assert.ok(keys.some((k) => k.kidHex === EXPECTED_KID));

      const res = await sess.extractKey();
      assert.equal(res.kidHex, EXPECTED_KID);
      assert.equal(res.keyHex, EXPECTED_KEY);
      assert.equal(res.verifyBad, 0);
      assert.ok(res.verifyOk >= 24);
      console.log(
        `[node:${cdm.backend}] session1 KID:KEY=${res.kidHex}:${res.keyHex} ` +
          `calls=${res.coreCalls} steps=${res.stepsUsed} extract=${res.extractMs}ms total=${Date.now() - t0}ms`
      );
    } finally {
      await sess.close();
    }

    // Session 2 on native backend (fast reuse verification; skip 2nd full UpdateSession under wasm to keep CI snappy)
    if (cdm.backend === "native") {
      const sess2 = await cdm.openSession();
      try {
        const chal2 = await sess2.challenge(desc.psshBytes);
        const lic2 = await license.post(desc.licenseUrl, chal2, { token: desc.token });
        await sess2.update(lic2);
        const res2 = await sess2.extractKey({ sample: vector.sampleBytes(desc) });
        assert.equal(res2.keyHex, EXPECTED_KEY);
        assert.equal(res2.verifyBad, 0);
      } finally {
        await sess2.close();
      }
    }
  } finally {
    await cdm.close();
  }
});
