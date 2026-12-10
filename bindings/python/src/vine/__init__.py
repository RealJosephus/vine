"""Thin Python binding for the vine native Widevine runtime."""
from __future__ import annotations

import ctypes
from ctypes import byref, c_size_t, c_uint8, c_void_p
from dataclasses import dataclass

from . import _lib, license, vector

__version__ = "2.0.0"
__all__ = [
    "Cdm",
    "KeyInfo",
    "KeyResult",
    "Profile",
    "Session",
    "VineError",
    "aes_encrypt_block",
    "aes_invert_schedule",
    "aes_k10",
    "aes_self_test",
    "available",
    "has_embedded_cdm",
    "host_name",
    "license",
    "pssh_build",
    "pssh_parse_kids",
    "vector",
]


class VineError(RuntimeError):
    def __init__(self, message: str, code: int = -1):
        super().__init__(message)
        self.code = code


@dataclass
class Profile:
    cbc_a_rva: int = 0
    ctr_a_rva: int = 0
    ctr_b_rva: int = 0
    cbc_b_rva: int = 0
    table_size: int = 0
    flag_off: int = 0
    perm_off: int = 0
    node_tables: int = 0
    change_list: str | None = None

    @classmethod
    def default(cls) -> "Profile":
        lib = _lib.load()
        cp = _lib.CProfile()
        lib.vine_profile_default(byref(cp))
        return cls(
            cbc_a_rva=cp.cbc_a_rva,
            ctr_a_rva=cp.ctr_a_rva,
            ctr_b_rva=cp.ctr_b_rva,
            cbc_b_rva=cp.cbc_b_rva,
            table_size=cp.table_size,
            flag_off=cp.flag_off,
            perm_off=cp.perm_off,
            node_tables=cp.node_tables,
            change_list=cp.change_list.decode("utf-8") if cp.change_list else None,
        )


@dataclass(frozen=True)
class KeyInfo:
    kid: bytes
    status: int
    system_code: int

    @property
    def kid_hex(self) -> str:
        return self.kid.hex()


@dataclass(frozen=True)
class KeyResult:
    kid: bytes
    key: bytes
    k10: bytes
    key_status: int
    verify_ok: int
    verify_bad: int
    core_calls: int
    steps_used: int
    blocks_used: int
    votes: int

    @property
    def kid_hex(self) -> str:
        return self.kid.hex()

    @property
    def key_hex(self) -> str:
        return self.key.hex()

    @property
    def k10_hex(self) -> str:
        return self.k10.hex()


def available() -> tuple[bool, str]:
    return _lib.available()


def host_name() -> str:
    return _lib.load().vine_host_name().decode("utf-8")


def has_embedded_cdm() -> bool:
    return bool(_lib.load().vine_has_embedded_cdm())


def _check(lib: ctypes.CDLL, rc: int, op: str) -> None:
    if rc != 0:
        detail = _lib.last_error(lib) or f"error code {rc}"
        raise VineError(f"{op}: {detail}", code=rc)


class Session:
    def __init__(self, cdm: "Cdm"):
        self._cdm = cdm
        self._lib = cdm._lib
        self._handle = c_void_p()
        rc = self._lib.vine_session_open(cdm._handle, byref(self._handle))
        _check(self._lib, rc, "vine_session_open")

    def close(self) -> None:
        if self._handle:
            self._lib.vine_session_close(self._handle)
            self._handle = c_void_p()

    def __enter__(self) -> "Session":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def challenge(self, pssh: bytes, *, timeout_ms: int = 30000) -> bytes:
        out_ptr = c_void_p()
        out_len = c_size_t()
        buf = ctypes.create_string_buffer(pssh, len(pssh))
        rc = self._lib.vine_session_challenge(
            self._handle, buf, len(pssh), timeout_ms, byref(out_ptr), byref(out_len)
        )
        _check(self._lib, rc, "vine_session_challenge")
        try:
            return ctypes.string_at(out_ptr.value, out_len.value)
        finally:
            self._lib.vine_free(out_ptr)

    def update(self, license_response: bytes, *, timeout_ms: int = 30000) -> None:
        buf = ctypes.create_string_buffer(license_response, len(license_response))
        rc = self._lib.vine_session_update(
            self._handle, buf, len(license_response), timeout_ms
        )
        _check(self._lib, rc, "vine_session_update")

    @property
    def keys(self) -> list[KeyInfo]:
        n = self._lib.vine_session_key_count(self._handle)
        out: list[KeyInfo] = []
        info = _lib.CKeyInfo()
        for i in range(n):
            if self._lib.vine_session_key_info(self._handle, i, byref(info)) == 0:
                out.append(KeyInfo(bytes(info.kid), info.status, info.system_code))
        return out

    def extract_key(
        self,
        *,
        kid: bytes | None = None,
        sample: bytes | None = None,
        blocks: int = 0,
        min_votes: int = 0,
        mask: int = 0,
        change_list: str | None = None,
    ) -> KeyResult:
        kid_buf = None
        if kid is not None:
            if len(kid) != 16:
                raise ValueError("kid must be 16 bytes")
            kid_buf = ctypes.create_string_buffer(kid, 16)

        sample_buf = None
        sample_len = 0
        if sample:
            sample_buf = ctypes.create_string_buffer(sample, len(sample))
            sample_len = len(sample)

        cl_bytes = change_list.encode("utf-8") if change_list else None
        opts = _lib.CExtractOpts(
            blocks=blocks,
            min_votes=min_votes,
            mask=mask,
            change_list=cl_bytes,
        )
        res = _lib.CKey()
        rc = self._lib.vine_session_extract_key(
            self._handle, kid_buf, sample_buf, sample_len, byref(opts), byref(res)
        )
        _check(self._lib, rc, "vine_session_extract_key")
        return KeyResult(
            kid=bytes(res.kid),
            key=bytes(res.key),
            k10=bytes(res.k10),
            key_status=res.key_status,
            verify_ok=res.verify_ok,
            verify_bad=res.verify_bad,
            core_calls=res.core_calls,
            steps_used=res.steps_used,
            blocks_used=res.blocks_used,
            votes=res.votes,
        )


class Cdm:
    def __init__(self, dll_path: str | None = None, *, profile: Profile | None = None):
        self._lib = _lib.load()
        self._handle = c_void_p()
        cprof_ptr = None
        cl_bytes = None
        if profile is not None:
            cl_bytes = profile.change_list.encode("utf-8") if profile.change_list else None
            cprof = _lib.CProfile(
                cbc_a_rva=profile.cbc_a_rva,
                ctr_a_rva=profile.ctr_a_rva,
                ctr_b_rva=profile.ctr_b_rva,
                cbc_b_rva=profile.cbc_b_rva,
                table_size=profile.table_size,
                flag_off=profile.flag_off,
                perm_off=profile.perm_off,
                node_tables=profile.node_tables,
                change_list=cl_bytes,
            )
            cprof_ptr = byref(cprof)
        path_arg = dll_path.encode("utf-8") if dll_path else None
        rc = self._lib.vine_open(path_arg, cprof_ptr, byref(self._handle))
        _check(self._lib, rc, "vine_open")

    def close(self) -> None:
        if self._handle:
            self._lib.vine_close(self._handle)
            self._handle = c_void_p()

    def __enter__(self) -> "Cdm":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def version(self) -> str:
        v = self._lib.vine_cdm_version(self._handle)
        return v.decode("utf-8", "replace") if v else ""

    @property
    def base(self) -> int:
        return int(self._lib.vine_cdm_base(self._handle))

    def has_export(self, name: str) -> bool:
        return bool(self._lib.vine_cdm_has_export(self._handle, name.encode("utf-8")))

    def session(self) -> Session:
        return Session(self)


def aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    if len(key) != 16 or len(block) != 16:
        raise ValueError("AES-128 key and block must be 16 bytes")
    out = (c_uint8 * 16)()
    _lib.load().vine_aes_encrypt_block(
        ctypes.create_string_buffer(key, 16),
        ctypes.create_string_buffer(block, 16),
        out,
    )
    return bytes(out)


def aes_k10(key: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError("AES-128 key must be 16 bytes")
    out = (c_uint8 * 16)()
    _lib.load().vine_aes_k10(ctypes.create_string_buffer(key, 16), out)
    return bytes(out)


def aes_invert_schedule(k10: bytes) -> bytes:
    if len(k10) != 16:
        raise ValueError("K10 must be 16 bytes")
    out = (c_uint8 * 16)()
    _lib.load().vine_aes_invert_schedule(ctypes.create_string_buffer(k10, 16), out)
    return bytes(out)


def aes_self_test() -> bool:
    return bool(_lib.load().vine_aes_self_test())


def pssh_build(kid: bytes, *, extra: bytes = b"") -> bytes:
    if len(kid) != 16:
        raise ValueError("KID must be 16 bytes")
    cap = 128 + len(extra)
    out = (c_uint8 * cap)()
    out_len = c_size_t()
    extra_buf = ctypes.create_string_buffer(extra, len(extra)) if extra else None
    lib = _lib.load()
    rc = lib.vine_pssh_build(
        ctypes.create_string_buffer(kid, 16),
        extra_buf, len(extra), out, cap, byref(out_len),
    )
    _check(lib, rc, "vine_pssh_build")
    return bytes(out[: out_len.value])


def pssh_parse_kids(blob: bytes) -> list[bytes]:
    out = ((c_uint8 * 16) * 32)()
    count = c_size_t()
    lib = _lib.load()
    rc = lib.vine_pssh_parse_kids(
        ctypes.create_string_buffer(blob, len(blob)), len(blob), out, 32, byref(count)
    )
    _check(lib, rc, "vine_pssh_parse_kids")
    return [bytes(out[i]) for i in range(min(count.value, 32))]
