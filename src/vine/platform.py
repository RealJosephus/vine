"""The only OS-dependent layer: the Win32 calls everything else sits on.

Everything above this file is plain Python.  This module needs a Windows x64
process, which means either Windows itself or Wine running a Windows CPython;
`available()` answers that question and `require()` gives the reason when not.

    load_library(path)         -> handle          LoadLibraryW
    symbol(handle, name)       -> address | None  GetProcAddress
    regions()                  -> (base, size, readable)   VirtualQuery
    readable(addr, size)       -> bool
    protect_rw(addr, size)     -> bool            VirtualProtect
    alloc_exec(code)           -> address         VirtualAlloc + write
    read/qword/memmove
"""
from __future__ import annotations

import ctypes
import os
import struct
from ctypes import POINTER, Structure, byref, c_int, c_size_t, c_uint32, c_void_p

IS_WINDOWS = os.name == "nt"

MEM_COMMIT, MEM_RESERVE = 0x1000, 0x2000
PAGE_NOACCESS, PAGE_GUARD = 0x01, 0x100
READABLE = 0xEE
RW, RWX = 0x04, 0x40

_k = None
_MBI = None


class _MemoryInfo(Structure):
    _fields_ = [("BaseAddress", c_void_p), ("AllocationBase", c_void_p),
                ("AllocationProtect", c_uint32), ("PartitionId", ctypes.c_uint16),
                ("_pad", ctypes.c_uint16), ("RegionSize", c_size_t),
                ("State", c_uint32), ("Protect", c_uint32),
                ("Type", c_uint32), ("_pad2", c_uint32)]


def available() -> tuple[bool, str]:
    if not IS_WINDOWS:
        return False, ("this host drives a Windows x64 PE; run it under Windows, "
                       "or under Wine with a Windows CPython (see docs in cli --help)")
    if struct.calcsize("P") != 8:
        return False, "64-bit Windows CPython is required (a 32-bit host cannot load the CDM)"
    return True, ""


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
    handle = _kernel().LoadLibraryW(os.path.abspath(path))
    if not handle:
        raise OSError("LoadLibraryW failed for %s (error %d)"
                      % (path, ctypes.get_last_error()))
    return int(handle)


def symbol(handle: int, name: str) -> int | None:
    return _kernel().GetProcAddress(c_void_p(handle), name.encode()) or None


def regions():
    global _MBI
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
    if not addr or addr < 0x10000 or size <= 0:
        return False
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


def qword(addr: int) -> int:
    return struct.unpack("<Q", read(addr, 8))[0]


def memmove(addr: int, data: bytes) -> None:
    ctypes.memmove(addr, data, len(data))


def protect_rw(addr: int, size: int) -> bool:
    old = c_uint32(0)
    return bool(_kernel().VirtualProtect(c_void_p(addr), size, RW, byref(old)))


def alloc_exec(code: bytes) -> int:
    page = _kernel().VirtualAlloc(None, 0x1000, MEM_COMMIT | MEM_RESERVE, RWX)
    if not page:
        raise RuntimeError("VirtualAlloc(RWX) failed")
    ctypes.memmove(page, code, len(code))
    return int(page)


def host_note() -> str:
    """A one-line description of what is carrying the DLL, for logs."""
    if not IS_WINDOWS:
        return "non-Windows host (unusable)"
    wine = bool(os.environ.get("WINEPREFIX")) or "wine" in \
        (os.environ.get("WINELOADER", "").lower())
    return "wine" if wine else "windows"
