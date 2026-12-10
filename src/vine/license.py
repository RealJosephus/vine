"""Licence exchange.

The request body is the CDM's signed challenge; the response is opaque to us and
is handed straight back to `UpdateSession`.  Both a direct POST and a
file-handoff mode are supported, the latter for hosts where the Python process
has no usable network stack.
"""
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
    """Write the challenge, then wait for an external tool to drop the answer."""
    with open(request_path, "wb") as fh:
        fh.write(body)
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(response_path) and os.path.getsize(response_path):
            with open(response_path, "rb") as fh:
                return fh.read()
        time.sleep(0.2)
    raise TimeoutError("no licence response at %s" % response_path)


def exchange(body: bytes, *, url: str | None = None, token: str | None = None,
             request_path: str | None = None, response_path: str | None = None,
             timeout: float = 90.0) -> bytes:
    if request_path and response_path:
        return handoff(request_path, response_path, body, timeout=timeout)
    if not url:
        raise ValueError("licence url required")
    return post(url, body, token=token, timeout=int(timeout))
