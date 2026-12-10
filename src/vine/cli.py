"""Command line for the runtime.

    vine                    run one session: challenge, licence, key
    vine info               report the host, the CDM version and the profile
    vine challenge          stop after the licence request and write it out
    vine aes                AES self-test (key schedule round trip + FIPS vector)
"""
from __future__ import annotations

import argparse

from . import aes, platform as plat, profile as prof, vector as vec
from .cdm import Cdm

DEFAULT_DLL = "vendor/widevinecdm.dll"


def _log(message: str) -> None:
    print(message, flush=True)


def _common() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--dll", default=DEFAULT_DLL, help="CDM library to load")
    ap.add_argument("--vector", default=None, help="test vector directory or json")
    ap.add_argument("--out", default="out", help="where the run writes its files")
    ap.add_argument("--expect", default=None, help="key to require (overrides the vector)")
    ap.add_argument("--profile", default=None, help="CDM profile name or json file")
    ap.add_argument("--blocks", type=int, default=256)
    ap.add_argument("--pairs", type=int, default=60000)
    ap.add_argument("--license-url", dest="license_url", default=None)
    ap.add_argument("--token", default=None)
    ap.add_argument("--license-file", dest="license_file", default=None,
                    help="wait for this licence response instead of posting")
    return ap


def cmd_run(args) -> int:
    from . import runtime
    if not args.vector:
        raise SystemExit("--vector is required")
    report = runtime.run(
        args.dll, vec.load(args.vector), args.out, expect=args.expect,
        profile=args.profile, blocks=args.blocks, pairs=args.pairs,
        licence_url=args.license_url, token=args.token,
        license_file=args.license_file, log=_log)
    _log("KID:KEY     : %s:%s" % (report["kidHex"], report["keyHex"]))
    if report["match"] is False:
        _log("MISMATCH    : expected %s" % report["expected"])
        return 1
    return 0


def cmd_info(args) -> int:
    ok, why = plat.available()
    _log("host        : %s" % plat.host_note())
    _log("usable      : %s%s" % ("yes" if ok else "no", "" if ok else " (%s)" % why))
    _log("profile     : %s" % prof.DEFAULT)
    if ok:
        cdm = Cdm(args.dll, log=lambda m: None).load()
        _log("cdm version : %s" % cdm.version)
        _log("image base  : 0x%x" % cdm.base)
        for name in ("CreateCdmInstance", "InitializeCdmModule_4", "GetCdmVersion"):
            _log("export %-22s: %s" % (name, "yes" if plat.symbol(cdm.module, name) else "no"))
    return 0 if ok else 2


def cmd_challenge(args) -> int:
    descriptor = vec.load(args.vector) if args.vector else None
    if descriptor:
        init_data = descriptor["psshBytes"]
    elif args.pssh_hex:
        init_data = bytes.fromhex("".join(c for c in args.pssh_hex
                                          if c in "0123456789abcdefABCDEF"))
    else:
        raise SystemExit("need --vector or --pssh-hex")

    import os
    os.makedirs(args.out, exist_ok=True)
    cdm = Cdm(args.dll, profile=args.profile, out_dir=args.out, log=_log).load()
    try:
        cdm.create_instance()
        if not cdm.initialize():
            raise RuntimeError("Initialize did not report success")
        body = cdm.generate_request(init_data)
    finally:
        cdm.destroy()
    path = args.write or os.path.join(args.out, "challenge.bin")
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(body)
    _log("challenge   : %d bytes -> %s" % (len(body), path))
    return 0


def cmd_aes(args) -> int:
    good = aes.self_test()
    _log("aes self-test: %s" % ("ok" if good else "FAILED"))
    return 0 if good else 1


def build_parser() -> argparse.ArgumentParser:
    common = _common()
    ap = argparse.ArgumentParser(prog="vine", description=__doc__,
                                 parents=[common],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.set_defaults(func=cmd_run)
    sub = ap.add_subparsers(dest="command")

    sub.add_parser("info", parents=[common], help="host / version / profile"
                   ).set_defaults(func=cmd_info)

    chal = sub.add_parser("challenge", parents=[common],
                          help="generate and save a licence request")
    chal.add_argument("--pssh-hex", default=None)
    chal.add_argument("--write", default=None)
    chal.set_defaults(func=cmd_challenge)

    sub.add_parser("aes", parents=[common], help="AES self-test"
                   ).set_defaults(func=cmd_aes)
    return ap


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except RuntimeError as exc:
        _log("error: %s" % exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
