"""CDM instance lifecycle: load, create, initialize, session, licence, destroy.

Fixed signatures only; the vtable slots used here are

    0  Initialize            3  CreateSessionAndGenerateRequest
    5  UpdateSession         8  TimerExpired
   16  SendPlatformChallenge 17 SetServerCertificate/QueryOutputProtection
   18  SetStorageId          19 Destroy

and the four AES cores are plain functions called through a small
jump that also loads rax with the table (ctypes cannot set rax).
"""
from __future__ import annotations

import struct
from ctypes import (CFUNCTYPE, POINTER, addressof, c_char_p, c_int, c_size_t,
                    c_uint32, c_void_p, cast, create_string_buffer)

from . import platform as plat
from . import profile as prof
from .host import Host


class Cdm:
    def __init__(self, dll: str, *, profile: str | None = None,
                 out_dir: str = ".", log=print):
        self.dll = dll
        self.profile = prof.load(profile)
        self.out_dir = out_dir
        self.log = log
        self.host = Host(out_dir, log)
        self.host.cdm = self
        self.module = 0
        self.base = 0
        self.pointer = 0
        self.version = ""
        self._core_jump = 0
        self._scratch = None

    # ------------------------------------------------------------- loading
    def load(self) -> "Cdm":
        self.module = plat.load_library(self.dll)
        self.base = self.module                    # the DLL base == HMODULE
        get_version = plat.symbol(self.module, "GetCdmVersion")
        if get_version:
            if plat.is_native_linux():
                ptr = plat.call_ms(get_version)
                self.version = c_char_p(ptr).value.decode() if ptr else ""
            else:
                self.version = CFUNCTYPE(c_char_p)(get_version)().decode()
        init_module = plat.symbol(self.module, "InitializeCdmModule_4")
        if init_module:
            if plat.is_native_linux():
                plat.call_ms(init_module)
            else:
                CFUNCTYPE(None)(init_module)()
        return self

    def create_instance(self) -> "Cdm":
        create = plat.symbol(self.module, "CreateCdmInstance")
        if not create:
            raise RuntimeError("CreateCdmInstance export missing")
        if plat.is_native_linux():
            self.host.bind()
            ks = create_string_buffer(b"com.widevine.alpha", 18)
            self.pointer = plat.call_ms(
                create, 10, addressof(ks), 18, self.host.get_host_function_addr, 0)
        else:
            get_host = CFUNCTYPE(c_void_p, c_int, c_void_p)
            fn = CFUNCTYPE(c_void_p, c_int, c_char_p, c_uint32, get_host, c_void_p)(create)
            self.pointer = fn(10, b"com.widevine.alpha", 18,
                              cast(self.host.get_host_function, get_host), None)
        if not self.pointer:
            raise RuntimeError("CreateCdmInstance(10) returned NULL")
        return self

    # ------------------------------------------------------------- vtable
    def _vtable_target(self, index: int) -> int:
        vtbl = cast(self.pointer, POINTER(c_void_p))[0]
        return int(cast(vtbl + index * 8, POINTER(c_void_p))[0])

    def slot(self, index: int, restype, *argtypes):
        target = self._vtable_target(index)
        if plat.is_native_linux():
            return lambda *args: plat.call_ms(target, *args)
        return CFUNCTYPE(restype, c_void_p, *argtypes)(target)

    def call(self, index: int, *args):
        """Untyped call: every argument goes in as a pointer-sized word."""
        if plat.is_native_linux():
            return plat.call_ms(self._vtable_target(index), self.pointer, *args)
        types = [c_size_t if isinstance(a, int) and a < 0x1_0000_0000 and not isinstance(a, bool)
                 else c_void_p for a in args]
        return self.slot(index, None, *types)(self.pointer, *args)

    # ------------------------------------------------------------- api
    def initialize(self) -> bool:
        self.slot(0, None, c_int, c_int, c_int)(self.pointer, 1, 0, 0)
        self.host.pump(2.0, stop=lambda: self.host.initialized is not None)
        return bool(self.host.initialized)

    def generate_request(self, init_data: bytes, *,
                         session_type: int = 0, init_type: int = 0,
                         promise: int = 1, timeout: float = 30.0) -> bytes:
        self.host.challenge = None
        fn = self.slot(3, None, c_uint32, c_uint32, c_uint32, c_void_p, c_uint32)
        buf = create_string_buffer(init_data, len(init_data))
        fn(self.pointer, promise, session_type, init_type, addressof(buf), len(init_data))
        self.host.pump(timeout, stop=lambda: self.host.challenge is not None)
        if self.host.challenge is None:
            raise RuntimeError("no session message (rejection: %r)" % (self.host.rejected,))
        return self.host.challenge

    def update_session(self, response: bytes, *, promise: int = 2,
                       timeout: float = 30.0) -> None:
        sid = self.host.session_id
        before = len(self.host.key_status)
        fn = self.slot(5, None, c_uint32, c_void_p, c_uint32, c_void_p, c_uint32)
        s = create_string_buffer(sid, len(sid)) if sid else None
        body = create_string_buffer(response, len(response))
        fn(self.pointer, promise,
           addressof(s) if s else None, len(sid),
           addressof(body), len(response))
        self.host.pump(timeout, stop=lambda: len(self.host.key_status) > before
                       or self.host.rejected is not None)
        if self.host.rejected:
            raise RuntimeError("UpdateSession rejected: %r" % (self.host.rejected,))

    def set_storage_id(self, version: int) -> None:
        ident = b"vine-store-0001"
        buf = create_string_buffer(ident, len(ident))
        fn = self.slot(18, None, c_uint32, c_void_p, c_uint32)
        fn(self.pointer, version, addressof(buf), len(ident))

    def destroy(self) -> None:
        if not self.pointer:
            return
        try:
            self.slot(19, None)(self.pointer)
        except Exception:
            pass
        self.pointer = 0

    # ------------------------------------------------------------- crypto cores
    def core(self, name: str, table: int, payload: bytes, iv: bytes,
             out_addr: int) -> None:
        """Call an AES core with rax = table.

        The core reads the table from rax and/or the fifth argument, so the
        jump does `mov rax, table; mov r11, entry; jmp r11` and every real
        argument stays where the calling convention already put it.
        """
        entry = self.base + self.profile["cores"][name]
        order = self.profile["core_args"]
        if plat.is_native_linux():
            in_addr, iv_addr, _ = self.scratch()
            plat.memmove(in_addr, payload)
            plat.memmove(iv_addr, iv)
            values = {"in": in_addr, "len": 16, "iv": iv_addr, "out": out_addr, "tbl": table}
            args = [values[a] for a in order]
            plat.call_core(entry, args[0], args[1], args[2], args[3], args[4], table)
            return
        code = (b"\x48\xB8" + struct.pack("<Q", table) +
                b"\x49\xBB" + struct.pack("<Q", entry) +
                b"\x41\xFF\xE3")
        if not self._core_jump:
            self._core_jump = plat.alloc_exec(code)
        else:
            plat.memmove(self._core_jump, code)
        values = {"in": payload, "len": 16, "iv": iv, "out": out_addr, "tbl": table}
        types = [c_size_t if a == "len" else c_void_p for a in order]
        CFUNCTYPE(None, *types)(self._core_jump)(*[values[a] for a in order])

    def scratch(self) -> tuple[int, int, int]:
        if self._scratch is None:
            self._scratch = create_string_buffer(0x400)
        base = addressof(self._scratch)
        return base, base + 0x100, base + 0x200
