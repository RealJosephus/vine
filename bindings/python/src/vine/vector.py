"""Test-vector JSON loader."""
from __future__ import annotations

import base64
import json
import os


def _decode_init_data(text: str) -> bytes:
    compact = "".join(text.split())
    try:
        return bytes.fromhex(compact)
    except ValueError:
        return base64.b64decode(compact)


def load(path: str) -> dict:
    if os.path.isdir(path):
        path = os.path.join(path, "vector.json")
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    raw.setdefault("dir", os.path.dirname(os.path.abspath(path)))
    kid = raw.get("kidHex") or raw.get("kid", "").replace("-", "")
    if not kid:
        raise ValueError("vector has no kid")
    raw["kidHex"] = kid.lower()
    raw["kid"] = bytes.fromhex(raw["kidHex"])
    if raw.get("pssh"):
        raw["psshBytes"] = _decode_init_data(raw["pssh"])
    else:
        from . import pssh_build
        raw["psshBytes"] = pssh_build(raw["kid"])
    if raw.get("keyHex"):
        raw["keyHex"] = raw["keyHex"].lower()
    return raw


def sample_bytes(descriptor: dict) -> bytes | None:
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
