"""Host-side HTTP license bridge for running the zero-dep native `vine` CLI."""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import threading
import time
import urllib.request


def _serve_once(vec: dict, req_path: str, rsp_path: str, stop: threading.Event,
                err: list[str]) -> None:
    while not stop.is_set():
        if os.path.exists(req_path) and os.path.getsize(req_path) > 0:
            try:
                body = open(req_path, "rb").read()
                req = urllib.request.Request(vec["licenseUrl"], data=body, method="POST")
                req.add_header("Content-Type", "application/octet-stream")
                if vec.get("token"):
                    req.add_header("X-AxDRM-Message", vec["token"])
                with urllib.request.urlopen(req, timeout=60) as resp:
                    data = resp.read()
                tmp = rsp_path + ".tmp"
                with open(tmp, "wb") as fh:
                    fh.write(data)
                os.replace(tmp, rsp_path)
                print(f"[bridge] exchanged {len(body)}B challenge -> {len(data)}B license", flush=True)
            except Exception as exc:
                err.append(str(exc))
                sys.stderr.write(f"[bridge] error: {exc}\n")
            return
        stop.wait(0.03)


def main() -> int:
    if "--" not in sys.argv or len(sys.argv) < 5:
        sys.stderr.write("usage: license_bridge.py <vector_dir> <out_dir> -- <cmd...>\n")
        return 2
    sep = sys.argv.index("--")
    vec_dir, out_dir = sys.argv[1], sys.argv[2]
    cmd = sys.argv[sep + 1:]

    with open(os.path.join(vec_dir, "vector.json"), encoding="utf-8") as fh:
        vec = json.load(fh)

    os.makedirs(out_dir, exist_ok=True)
    pssh_path = os.path.join(out_dir, "pssh.bin")
    req_path = os.path.join(out_dir, "license-request.bin")
    rsp_path = os.path.join(out_dir, "license-response.bin")

    with open(pssh_path, "wb") as fh:
        fh.write(base64.b64decode("".join(vec["pssh"].split())))
    for p in (req_path, rsp_path):
        if os.path.exists(p):
            os.remove(p)

    stop = threading.Event()
    err: list[str] = []
    t = threading.Thread(target=_serve_once, args=(vec, req_path, rsp_path, stop, err), daemon=True)
    t.start()

    try:
        rc = subprocess.call(cmd)
    finally:
        stop.set()
        t.join(timeout=5.0)

    if err and rc == 0:
        return 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
