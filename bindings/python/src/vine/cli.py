"""Thin Python CLI wrapper around the native libvine runtime."""
from __future__ import annotations

import argparse
import json
import os
import time

from . import Cdm, aes_self_test, available, host_name, license as lic, vector as vec

DEFAULT_DLL = "vendor/widevinecdm.dll"


def cmd_run(args) -> int:
    if not args.vector:
        raise SystemExit("--vector is required")
    started = time.time()
    desc = vec.load(args.vector)
    os.makedirs(args.out, exist_ok=True)
    sample = vec.sample_bytes(desc)

    with Cdm(args.dll) as cdm:
        with cdm.session() as sess:
            challenge = sess.challenge(desc["psshBytes"])
            url = args.license_url or desc.get("licenseUrl")
            resp = lic.exchange(
                challenge,
                url=url,
                token=args.token if args.token is not None else desc.get("token"),
                request_path=os.path.join(args.out, "license-request.bin") if args.license_file else None,
                response_path=args.license_file,
            )
            sess.update(resp)
            key = sess.extract_key(sample=sample, blocks=args.blocks)

    expected = (args.expect or desc.get("keyHex") or "").lower()
    report = {
        "host": host_name(),
        "kidHex": key.kid_hex,
        "keyHex": key.key_hex,
        "k10": key.k10_hex,
        "match": (key.key_hex == expected) if expected else None,
        "expected": expected or None,
        "verify": {"ok": key.verify_ok, "bad": key.verify_bad},
        "coreCalls": key.core_calls,
        "stepsUsed": key.steps_used,
        "blocksUsed": key.blocks_used,
        "elapsed": round(time.time() - started, 3),
    }
    with open(os.path.join(args.out, "result.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    with open(os.path.join(args.out, "keys.txt"), "w", encoding="utf-8") as fh:
        fh.write(f"{key.kid_hex}:{key.key_hex}\n")

    print(f"KID:KEY     : {key.kid_hex}:{key.key_hex}", flush=True)
    if report["match"] is False:
        print(f"MISMATCH    : expected {expected}", flush=True)
        return 1
    return 0


def cmd_info(args) -> int:
    ok, why = available()
    print(f"usable      : {'yes' if ok else f'no ({why})'}", flush=True)
    if not ok:
        return 2
    print(f"host        : {host_name()}", flush=True)
    with Cdm(args.dll) as cdm:
        print(f"cdm version : {cdm.version}", flush=True)
        print(f"image base  : 0x{cdm.base:x}", flush=True)
    return 0


def cmd_aes(_args) -> int:
    ok = aes_self_test()
    print(f"aes self-test: {'ok' if ok else 'FAILED'}", flush=True)
    return 0 if ok else 1


def main(argv=None) -> int:
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--dll", default=DEFAULT_DLL)
    common.add_argument("--vector", default=None)
    common.add_argument("--out", default="out")
    common.add_argument("--expect", default=None)
    common.add_argument("--blocks", type=int, default=0)
    common.add_argument("--license-url", dest="license_url", default=None)
    common.add_argument("--token", default=None)
    common.add_argument("--license-file", dest="license_file", default=None)

    ap = argparse.ArgumentParser(prog="vine", parents=[common])
    ap.set_defaults(func=cmd_run)
    sub = ap.add_subparsers(dest="command")
    sub.add_parser("info", parents=[common]).set_defaults(func=cmd_info)
    sub.add_parser("aes", parents=[common]).set_defaults(func=cmd_aes)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
