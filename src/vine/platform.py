"""The only OS-dependent layer: the Win32 or Linux-native calls everything sits on.

Everything above this file is plain Python.  This module supports:
  - 64-bit Windows (native Windows or Wine running Windows CPython)
  - 64-bit Linux x86_64 via `libvine_native.so` (direct PE mapping, no Wine)

    load_library(path)         -> handle          LoadLibraryW / vine_load
    symbol(handle, name)       -> address | None  GetProcAddress / vine_symbol
    regions()                  -> (base, size, readable)
    readable(addr, size)       -> bool
    protect_rw(addr, size)     -> bool
    alloc_exec(code)           -> address
    read/qword/memmove
"""
from __future__ import annotations

import bisect
import ctypes
import os
import platform as pyplat
import shutil
import struct
import subprocess
import sys
import tempfile
from ctypes import (POINTER, Structure, byref, c_char_p, c_int, c_size_t,
                    c_uint32, c_uint64, c_void_p)

IS_WINDOWS = os.name == "nt"
IS_LINUX_X64 = (sys.platform == "linux"
                and pyplat.machine().lower() in ("x86_64", "amd64"))

MEM_COMMIT, MEM_RESERVE = 0x1000, 0x2000
PAGE_NOACCESS, PAGE_GUARD = 0x01, 0x100
READABLE = 0xEE
RW, RWX = 0x04, 0x40

_k = None
_MBI = None
_nat = None
_nat_err = ""
_maps_cache: list[tuple[int, int]] = []


class _MemoryInfo(Structure):
    _fields_ = [("BaseAddress", c_void_p), ("AllocationBase", c_void_p),
                ("AllocationProtect", c_uint32), ("PartitionId", ctypes.c_uint16),
                ("_pad", ctypes.c_uint16), ("RegionSize", c_size_t),
                ("State", c_uint32), ("Protect", c_uint32),
                ("Type", c_uint32), ("_pad2", c_uint32)]


class VineHostCallbacks(Structure):
    _fields_ = [
        ("on_set_timer", c_void_p),
        ("on_initialized", c_void_p),
        ("on_new_session", c_void_p),
        ("on_reject", c_void_p),
        ("on_message", c_void_p),
        ("on_keys", c_void_p),
        ("on_platform", c_void_p),
        ("on_query_op", c_void_p),
        ("on_storage", c_void_p),
        ("on_get_host", c_void_p),
    ]


def _find_or_build_native() -> str | None:
    global _nat_err
    env = os.environ.get("VINE_NATIVE_LIB")
    if env and os.path.isfile(env):
        return env
    here = os.path.dirname(os.path.abspath(__file__))
    repo = os.path.dirname(os.path.dirname(here))
    candidates = [
        os.path.join(repo, "native", "libvine_native.so"),
        os.path.join(here, "libvine_native.so"),
        os.path.abspath("libvine_native.so"),
    ]
    for path in candidates:
        if os.path.isfile(path):
            return path
    src = os.path.join(repo, "native", "vine.c")
    cc = shutil.which("gcc") or shutil.which("clang") or shutil.which("cc")
    if os.path.isfile(src) and cc:
        out = os.path.join(repo, "native", "libvine_native.so")
        try:
            with open(out + ".tmp", "wb"):
                pass
            os.unlink(out + ".tmp")
        except OSError:
            out = os.path.join(tempfile.gettempdir(), "libvine_native.so")
        cmd = [cc, "-O2", "-g", "-shared", "-fPIC", "-DVINE_SHARED",
               "-o", out, src, "-lpthread"]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode == 0 and os.path.isfile(out):
            return out
        _nat_err = "failed to build libvine_native.so: %s" % (res.stderr.strip()[:200],)
        return None
    _nat_err = "libvine_native.so not found (build native/vine.c with -shared -fPIC -DVINE_SHARED)"
    return None


def _native():
    global _nat, _nat_err
    if _nat is not None:
        return _nat
    if not IS_LINUX_X64:
        return None
    path = _find_or_build_native()
    if not path:
        return None
    try:
        lib = ctypes.CDLL(path)
    except OSError as exc:
        _nat_err = "cannot load %s: %s" % (path, exc)
        return None
    lib.vine_load.argtypes = [c_char_p]
    lib.vine_load.restype = c_uint64
    lib.vine_symbol.argtypes = [c_uint64, c_char_p]
    lib.vine_symbol.restype = c_uint64
    lib.vine_set_host_callbacks.argtypes = [POINTER(VineHostCallbacks)]
    lib.vine_set_host_callbacks.restype = c_uint64
    lib.vine_call_ms.argtypes = [c_uint64] * 8
    lib.vine_call_ms.restype = c_uint64
    lib.vine_call_core.argtypes = [c_uint64] * 7
    lib.vine_call_core.restype = None
    lib.vine_protect_rw.argtypes = [c_uint64, c_uint64]
    lib.vine_protect_rw.restype = c_int
    lib.vine_alloc_exec.argtypes = [c_void_p, c_uint64]
    lib.vine_alloc_exec.restype = c_uint64
    lib.vine_regions.argtypes = [POINTER(c_uint64), c_int]
    lib.vine_regions.restype = c_int
    lib.vine_read_safe.argtypes = [c_uint64, c_void_p, c_uint64]
    lib.vine_read_safe.restype = c_int
    _nat = lib
    return _nat


def is_native_linux() -> bool:
    return (not IS_WINDOWS) and IS_LINUX_X64 and (_native() is not None)


def available() -> tuple[bool, str]:
    if IS_WINDOWS:
        if struct.calcsize("P") != 8:
            return False, "64-bit Windows CPython is required (a 32-bit host cannot load the CDM)"
        return True, ""
    if IS_LINUX_X64:
        if _native() is not None:
            return True, ""
        return False, _nat_err or "Linux native loader unavailable"
    return False, ("this host drives a Windows x64 PE; run it under Windows, "
                   "Linux x86_64 native, or Wine with Windows CPython")


def require() -> None:
    ok, why = available()
    if not ok:
        raise RuntimeError(why)


def _kernel():
    global _k
    if _k is None:
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.LoadLibraryW.argtypes = [ctypes.c_wchar_p]
        k.LoadLibraryW.restype = c_void_p
        k.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
        k.GetModuleHandleW.restype = c_void_p
        k.GetProcAddress.argtypes = [c_void_p, ctypes.c_char_p]
        k.GetProcAddress.restype = c_void_p
        k.VirtualQuery.argtypes = [c_void_p, c_void_p, c_size_t]
        k.VirtualQuery.restype = c_size_t
        k.VirtualProtect.argtypes = [c_void_p, c_size_t, c_uint32, POINTER(c_uint32)]
        k.VirtualProtect.restype = c_int
        k.VirtualAlloc.argtypes = [c_void_p, c_size_t, c_uint32, c_uint32]
        k.VirtualAlloc.restype = c_void_p
        k.VirtualFree.argtypes = [c_void_p, c_size_t, c_uint32]
        k.VirtualFree.restype = c_int
        _k = k
    return _k


def load_library(path: str) -> int:
    require()
    if is_native_linux():
        handle = int(_native().vine_load(os.path.abspath(path).encode()))
        if not handle:
            raise OSError("vine_load failed for %s" % path)
        return handle
    handle = _kernel().LoadLibraryW(os.path.abspath(path))
    if not handle:
        raise OSError("LoadLibraryW failed for %s (error %d)"
                      % (path, ctypes.get_last_error()))
    return int(handle)


def symbol(handle: int, name: str) -> int | None:
    if is_native_linux():
        return int(_native().vine_symbol(handle, name.encode())) or None
    return _kernel().GetProcAddress(c_void_p(handle), name.encode()) or None


def set_host_callbacks(cbs: VineHostCallbacks) -> int:
    return int(_native().vine_set_host_callbacks(byref(cbs)))


def call_ms(fn: int, *args: int) -> int:
    padded = [int(a or 0) for a in args] + [0] * (7 - len(args))
    return int(_native().vine_call_ms(int(fn), *padded[:7]))


def call_core(entry: int, a1: int, a2: int, a3: int, a4: int, a5: int, tbl: int) -> None:
    _native().vine_call_core(int(entry), int(a1), int(a2), int(a3), int(a4), int(a5), int(tbl))


def _merge_spans(spans: list[tuple[int, int]]) -> list[tuple[int, int]]:
    spans = sorted((lo, hi) for lo, hi in spans if hi > lo)
    merged: list[tuple[int, int]] = []
    for lo, hi in spans:
        if merged and lo <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], hi))
        else:
            merged.append((lo, hi))
    return merged


def _native_tracked_spans() -> list[tuple[int, int]]:
    lib = _native()
    if lib is None:
        return []
    buf = (c_uint64 * 65536)()
    n = int(lib.vine_regions(buf, 32768))
    return _merge_spans([(int(buf[i * 2]), int(buf[i * 2 + 1])) for i in range(n)])


def _proc_maps_spans() -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    try:
        with open("/proc/self/maps", "r", encoding="ascii", errors="replace") as fh:
            for line in fh:
                parts = line.split(None, 5)
                if len(parts) < 2 or "r" not in parts[1]:
                    continue
                path = parts[5].strip() if len(parts) >= 6 else ""
                if path in ("[vvar]", "[vvar_vclock]", "[vdso]", "[vsyscall]"):
                    continue
                lo_s, hi_s = parts[0].split("-", 1)
                lo, hi = int(lo_s, 16), int(hi_s, 16)
                if hi > lo:
                    spans.append((lo, hi))
    except OSError:
        return []
    return _merge_spans(spans)


def _parse_proc_maps() -> list[tuple[int, int]]:
    tracked = _native_tracked_spans()
    proc = _proc_maps_spans()
    return _merge_spans(tracked + proc) if proc else tracked


def _spans_cover(spans: list[tuple[int, int]], addr: int, size: int) -> bool:
    end = addr + size
    cur = addr
    idx = bisect.bisect_right(spans, (cur, 1 << 64)) - 1
    while cur < end:
        if idx < 0 or idx >= len(spans):
            return False
        lo, hi = spans[idx]
        if lo > cur or hi <= cur:
            return False
        cur = hi
        idx += 1
    return True


def _yield_chunks(spans: list[tuple[int, int]], chunk: int = 16 * 1024 * 1024):
    for lo, hi in spans:
        cur = lo
        while cur < hi:
            nxt = min(cur + chunk, hi)
            yield cur, nxt - cur, True
            if nxt >= hi:
                break
            cur = nxt - 32


def regions():
    global _MBI, _maps_cache
    if is_native_linux():
        tracked = _native_tracked_spans()
        proc = _proc_maps_spans()
        _maps_cache = _merge_spans(tracked + proc) if proc else tracked
        yield from _yield_chunks(tracked)
        if proc:
            extra = [(lo, hi) for lo, hi in proc
                     if not _spans_cover(tracked, lo, hi - lo)]
            yield from _yield_chunks(extra)
        return
    if _MBI is None:
        _MBI = _MemoryInfo()
    k, mbi = _kernel(), _MBI
    addr, limit = 0x10000, 0x0000_7FFF_FFFF_0000
    while addr < limit:
        if not k.VirtualQuery(c_void_p(addr), byref(mbi), ctypes.sizeof(mbi)):
            return
        base, size = int(mbi.BaseAddress or 0), int(mbi.RegionSize or 0)
        good = (mbi.State == MEM_COMMIT
                and bool(mbi.Protect & READABLE)
                and not (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
        yield base, size, good
        if not size:
            return
        addr = base + size


def readable(addr: int, size: int) -> bool:
    """True when every page of [addr, addr+size) is committed and readable."""
    global _maps_cache
    if not addr or addr < 0x10000 or size <= 0:
        return False
    if is_native_linux():
        if not _maps_cache:
            _maps_cache = _parse_proc_maps()
        if _spans_cover(_maps_cache, addr, size):
            return True
        _maps_cache = _parse_proc_maps()
        return _spans_cover(_maps_cache, addr, size)
    k, mbi = _kernel(), _MemoryInfo()
    end, cur = addr + size, addr
    while cur < end:
        if not k.VirtualQuery(c_void_p(cur), byref(mbi), ctypes.sizeof(mbi)):
            return False
        if (mbi.State != MEM_COMMIT
                or not (mbi.Protect & READABLE)
                or (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))):
            return False
        nxt = int(mbi.BaseAddress or 0) + int(mbi.RegionSize or 0)
        if nxt <= cur:
            return False
        cur = nxt
    return True


def read(addr: int, size: int) -> bytes:
    return ctypes.string_at(addr, size)


def read_safe(addr: int, size: int) -> bytes:
    if not addr or addr < 0x10000 or size <= 0:
        return b""
    if is_native_linux():
        buf = ctypes.create_string_buffer(size)
        if _native().vine_read_safe(addr, buf, size):
            return buf.raw
        return b""
    if not readable(addr, size):
        return b""
    return read(addr, size)


def qword(addr: int) -> int:
    return struct.unpack("<Q", read(addr, 8))[0]


def memmove(addr: int, data: bytes) -> None:
    ctypes.memmove(addr, data, len(data))


def protect_rw(addr: int, size: int) -> bool:
    if is_native_linux():
        return bool(_native().vine_protect_rw(addr, size))
    old = c_uint32(0)
    return bool(_kernel().VirtualProtect(c_void_p(addr), size, RW, byref(old)))


def alloc_exec(code: bytes) -> int:
    if is_native_linux():
        buf = ctypes.create_string_buffer(code, len(code))
        page = int(_native().vine_alloc_exec(ctypes.addressof(buf), len(code)))
        if not page:
            raise RuntimeError("vine_alloc_exec failed")
        return page
    page = _kernel().VirtualAlloc(None, 0x1000, MEM_COMMIT | MEM_RESERVE, RWX)
    if not page:
        raise RuntimeError("VirtualAlloc(RWX) failed")
    ctypes.memmove(page, code, len(code))
    return int(page)


def host_note() -> str:
    """A one-line description of what is carrying the DLL, for logs."""
    if is_native_linux():
        return "linux-native"
    if not IS_WINDOWS:
        return "non-Windows host (unusable)"
    wine = bool(os.environ.get("WINEPREFIX")) or "wine" in \
        (os.environ.get("WINELOADER", "").lower())
    return "wine" if wine else "windows"
