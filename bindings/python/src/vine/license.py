"""Optional HTTP / file-handoff licence exchange helper."""
from __future__ import annotations

import os
import time
import urllib.request


def post(url: str, body: bytes, *, token: str | None = None,
         timeout: int = 90) -> bytes:
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/octet-stream")
    if token:
        request.add_header("X-AxDRM-Message", token)
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read()


def handoff(request_path: str, response_path: str, body: bytes,
            *, timeout: float = 120.0) -> bytes:
    tmp = request_path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(body)
    os.replace(tmp, request_path)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(response_path) and os.path.getsize(response_path):
            with open(response_path, "rb") as fh:
                return fh.read()
        time.sleep(0.05)
    raise TimeoutError(f"no licence response at {response_path}")


def exchange(body: bytes, *, url: str | None = None, token: str | None = None,
             request_path: str | None = None, response_path: str | None = None,
             timeout: float = 90.0) -> bytes:
    if request_path and response_path:
        return handoff(request_path, response_path, body, timeout=timeout)
    if not url:
        raise ValueError("licence url required")
    return post(url, body, token=token, timeout=int(timeout))
