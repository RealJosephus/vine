"""Low-level ctypes loader for libvine (libvine.so / vine.dll)."""
from __future__ import annotations

import ctypes
import os
import sys
from ctypes import (POINTER, Structure, c_char_p, c_int, c_size_t, c_uint8,
                    c_uint32, c_uint64, c_void_p)


class CProfile(Structure):
    _fields_ = [
        ("cbc_a_rva", c_uint32),
        ("ctr_a_rva", c_uint32),
        ("ctr_b_rva", c_uint32),
        ("cbc_b_rva", c_uint32),
        ("table_size", c_uint32),
        ("flag_off", c_uint32),
        ("perm_off", c_uint32),
        ("node_tables", c_uint32),
        ("change_list", c_char_p),
    ]


class CExtractOpts(Structure):
    _fields_ = [
        ("blocks", c_uint32),
        ("min_votes", c_uint32),
        ("mask", c_uint8),
        ("_pad", c_uint8 * 3),
        ("change_list", c_char_p),
    ]


class CKey(Structure):
    _fields_ = [
        ("kid", c_uint8 * 16),
        ("key", c_uint8 * 16),
        ("k10", c_uint8 * 16),
        ("key_status", c_uint32),
        ("verify_ok", c_uint32),
        ("verify_bad", c_uint32),
        ("core_calls", c_uint32),
        ("steps_used", c_uint32),
        ("blocks_used", c_uint32),
        ("votes", c_uint32),
    ]


class CKeyInfo(Structure):
    _fields_ = [
        ("kid", c_uint8 * 16),
        ("status", c_uint32),
        ("system_code", c_uint32),
    ]


_LIB: ctypes.CDLL | None = None
_LIB_ERR = ""


def find_library() -> str | None:
    env = os.environ.get("VINE_LIB")
    if env and os.path.isfile(env):
        return env

    names = ("vine.dll", "libvine.dll") if os.name == "nt" else ("libvine.so",)
    here = os.path.dirname(os.path.abspath(__file__))
    # bindings/python/src/vine -> repo root is 4 levels up
    repo = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(here))))
    search_dirs = [
        here,
        os.path.join(repo, "build"),
        os.path.join(repo, "build", "Release"),
        os.path.join(repo, "build", "Debug"),
        os.path.abspath("build"),
        os.path.abspath(os.path.join("build", "Release")),
        os.getcwd(),
    ]
    for d in search_dirs:
        for name in names:
            p = os.path.join(d, name)
            if os.path.isfile(p):
                return p
    return None


def load() -> ctypes.CDLL:
    global _LIB, _LIB_ERR
    if _LIB is not None:
        return _LIB

    path = find_library()
    if not path:
        _LIB_ERR = "libvine shared library not found (build with make/cmake or set VINE_LIB)"
        raise RuntimeError(_LIB_ERR)

    try:
        lib = ctypes.CDLL(path)
    except OSError as exc:
        _LIB_ERR = f"cannot load {path}: {exc}"
        raise RuntimeError(_LIB_ERR) from exc

    lib.vine_host_name.argtypes = []
    lib.vine_host_name.restype = c_char_p

    lib.vine_last_error.argtypes = []
    lib.vine_last_error.restype = c_char_p

    lib.vine_has_embedded_cdm.argtypes = []
    lib.vine_has_embedded_cdm.restype = c_int

    lib.vine_profile_default.argtypes = [POINTER(CProfile)]
    lib.vine_profile_default.restype = None

    lib.vine_free.argtypes = [c_void_p]
    lib.vine_free.restype = None

    lib.vine_open.argtypes = [c_char_p, POINTER(CProfile), POINTER(c_void_p)]
    lib.vine_open.restype = c_int

    lib.vine_close.argtypes = [c_void_p]
    lib.vine_close.restype = None

    lib.vine_cdm_version.argtypes = [c_void_p]
    lib.vine_cdm_version.restype = c_char_p

    lib.vine_cdm_base.argtypes = [c_void_p]
    lib.vine_cdm_base.restype = c_uint64

    lib.vine_cdm_has_export.argtypes = [c_void_p, c_char_p]
    lib.vine_cdm_has_export.restype = c_int

    lib.vine_session_open.argtypes = [c_void_p, POINTER(c_void_p)]
    lib.vine_session_open.restype = c_int

    lib.vine_session_close.argtypes = [c_void_p]
    lib.vine_session_close.restype = None

    lib.vine_session_challenge.argtypes = [
        c_void_p, c_void_p, c_size_t, c_uint32,
        POINTER(c_void_p), POINTER(c_size_t),
    ]
    lib.vine_session_challenge.restype = c_int

    lib.vine_session_update.argtypes = [c_void_p, c_void_p, c_size_t, c_uint32]
    lib.vine_session_update.restype = c_int

    lib.vine_session_key_count.argtypes = [c_void_p]
    lib.vine_session_key_count.restype = c_size_t

    lib.vine_session_key_info.argtypes = [c_void_p, c_size_t, POINTER(CKeyInfo)]
    lib.vine_session_key_info.restype = c_int

    lib.vine_session_extract_key.argtypes = [
        c_void_p, c_void_p, c_void_p, c_size_t,
        POINTER(CExtractOpts), POINTER(CKey),
    ]
    lib.vine_session_extract_key.restype = c_int

    lib.vine_aes_encrypt_block.argtypes = [c_void_p, c_void_p, c_void_p]
    lib.vine_aes_encrypt_block.restype = None

    lib.vine_aes_k10.argtypes = [c_void_p, c_void_p]
    lib.vine_aes_k10.restype = None

    lib.vine_aes_invert_schedule.argtypes = [c_void_p, c_void_p]
    lib.vine_aes_invert_schedule.restype = None

    lib.vine_aes_self_test.argtypes = []
    lib.vine_aes_self_test.restype = c_int

    lib.vine_pssh_build.argtypes = [
        c_void_p, c_void_p, c_size_t, c_void_p, c_size_t, POINTER(c_size_t),
    ]
    lib.vine_pssh_build.restype = c_int

    lib.vine_pssh_parse_kids.argtypes = [
        c_void_p, c_size_t, c_void_p, c_size_t, POINTER(c_size_t),
    ]
    lib.vine_pssh_parse_kids.restype = c_int

    _LIB = lib
    return lib


def available() -> tuple[bool, str]:
    try:
        load()
        return True, ""
    except RuntimeError as exc:
        return False, str(exc)


def last_error(lib: ctypes.CDLL) -> str:
    msg = lib.vine_last_error()
    return msg.decode("utf-8", "replace") if msg else ""
