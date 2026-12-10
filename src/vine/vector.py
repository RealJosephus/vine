"""Test-vector descriptor: the public KID/KEY pair plus how to reach the licence."""
from __future__ import annotations

import base64
import json
import os

from . import pssh


def _decode_init_data(text: str) -> bytes:
    """The field is hex in some vector files and base64 in others."""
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
        raw["psshBytes"] = pssh.widevine(raw["kid"])
    if raw.get("keyHex"):
        raw["keyHex"] = raw["keyHex"].lower()
    return raw
