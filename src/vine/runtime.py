"""The Widevine runtime: load the CDM, run one session, return its key.

This is the entry point of the package.  It works the same on every host that
can load the library: challenge, licence, key.
"""
from __future__ import annotations

import json
import os
import time

from . import license as lic
from . import platform as plat
from . import cores, tables, vector as vec
from .cdm import Cdm


def _sample_bytes(descriptor: dict) -> bytes | None:
    """The vector's own media bytes, used as the runtime's input blocks."""
    names = descriptor.get("sample") or []
    if isinstance(names, str):
        names = [names]
    chunks = []
    for name in names:
        path = os.path.join(descriptor.get("dir", "."), name)
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                chunks.append(fh.read())
    return b"".join(chunks) or None


def run(dll: str, vector: str | dict, out: str = "out", *,
        expect: str | None = None, profile: str | None = None,
        blocks: int = 256, pairs: int = 60000, change_list: str | None = None,
        licence_url: str | None = None, token: str | None = None,
        license_file: str | None = None, log=print) -> dict:
    started = time.time()
    descriptor = vector if isinstance(vector, dict) else vec.load(vector)
    os.makedirs(out, exist_ok=True)

    payload = _sample_bytes(descriptor)
    if not payload:
        raise RuntimeError("vector has no sample bytes to feed the core")

    cdm = Cdm(dll, profile=profile, out_dir=out, log=log)
    log("[vine] host=%s dll=%s" % (plat.host_note(), dll))
    cdm.load()
    log("[vine] version %s base 0x%x" % (cdm.version, cdm.base))

    try:
        cdm.create_instance()
        if not cdm.initialize():
            raise RuntimeError("Initialize did not report success")
        log("[vine] instance 0x%x initialized" % cdm.pointer)

        challenge = cdm.generate_request(descriptor["psshBytes"])
        log("[vine] challenge %d bytes" % len(challenge))

        url = licence_url or descriptor.get("licenseUrl")
        response = lic.exchange(
            challenge, url=url,
            token=token if token is not None else descriptor.get("token"),
            request_path=os.path.join(out, "license-request.bin") if license_file else None,
            response_path=license_file,
        )
        log("[vine] licence response %d bytes" % len(response))
        with open(os.path.join(out, "license-response.bin"), "wb") as fh:
            fh.write(response)

        cdm.update_session(response)
        kid = cdm.host.kid or descriptor["kid"]
        log("[vine] session keys: %s" % [k.hex() for k, _ in cdm.host.key_status])

        summary = cores.sample(cdm, kid, os.path.join(out, "session"), payload,
                               blocks=blocks, pairs_cap=pairs,
                               change_list=change_list, log=log)
    finally:
        cdm.destroy()

    report = tables.key(summary["samples"], log=log)
    key = bytes.fromhex(report["key"])
    expected = (expect or descriptor.get("keyHex") or "").lower()
    report["kidHex"] = kid.hex()
    report["keyHex"] = key.hex()
    report["match"] = (key.hex() == expected) if expected else None
    report["expected"] = expected or None
    report["license"] = {"url": url, "bytes": len(response)}
    report["elapsed"] = round(time.time() - started, 2)
    report["out"] = out

    with open(os.path.join(out, "result.json"), "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)
    with open(os.path.join(out, "keys.txt"), "w", encoding="utf-8") as fh:
        fh.write("%s:%s\n" % (report["kidHex"], report["keyHex"]))

    if expected and key.hex() != expected:
        raise RuntimeError("key %s does not match %s" % (key.hex(), expected))
    return report
