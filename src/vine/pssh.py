"""Widevine PSSH container (ISO/IEC 23001-7 'pssh' box, version 1).

The CDM only needs the init-data bytes; this module exists so a caller can go
from a KID to the exact PSSH a player would hand it, and so the vector file can
be checked against the bytes actually sent.
"""
from __future__ import annotations

import struct

WIDEVINE_SYSTEM_ID = bytes.fromhex("edef8ba979d64acea3c827dcd51d21ed")


def _box(payload: bytes, kind: bytes = b"pssh") -> bytes:
    return struct.pack(">I", 8 + len(payload)) + kind + payload


def _widevine_proto(kid: bytes) -> bytes:
    """protobuf: field 1 (algorithm) = 1, field 2 (key_id) = kid."""
    return b"\x08\x01\x12\x10" + kid


def widevine(kid: bytes, *, extra: bytes = b"", version: int = 1) -> bytes:
    if len(kid) != 16:
        raise ValueError("KID must be 16 bytes")
    body = struct.pack(">I", version) + WIDEVINE_SYSTEM_ID
    body += struct.pack(">I", 1) + kid
    data = _widevine_proto(kid) + extra
    body += struct.pack(">I", len(data)) + data
    return _box(body)


def parse(blob: bytes) -> dict:
    size, kind = struct.unpack_from(">I4s", blob, 0)
    if kind != b"pssh":
        raise ValueError("not a pssh box")
    payload = blob[8:size]
    out: dict = {"version": struct.unpack_from(">I", payload, 0)[0],
                 "system_id": payload[4:20], "kids": [], "data": b""}
    pos = 20
    if out["version"] > 0:
        if pos + 4 > len(payload):
            return out
        count = struct.unpack_from(">I", payload, pos)[0]
        pos += 4
        for _ in range(count):
            if pos + 16 > len(payload):
                return out
            out["kids"].append(payload[pos:pos + 16])
            pos += 16
    if pos + 4 <= len(payload):
        n = struct.unpack_from(">I", payload, pos)[0]
        pos += 4
        out["data"] = payload[pos:pos + n]
    return out
