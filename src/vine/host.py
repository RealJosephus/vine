"""CDM Host_11 callback object, its Buffer vtable, and the timer pump.

Every virtual call passes `this` in rcx, so each callback takes it as its first
argument; getting that wrong shifts every later argument by one register.

`Buffer` has a four-slot vtable (Destroy, SetSize, Data, Size) and is handed out
by `Allocate`; the CDM keeps the pointer and later calls the slots directly.

Notifications the runtime does not act on share one no-op: the slot still has to
hold a valid address, because the CDM calls it whether or not anyone listens.
"""
from __future__ import annotations

import os
import struct
import time
from ctypes import (CFUNCTYPE, POINTER, Structure, addressof, c_double, c_int, c_int64,
                    c_uint32, c_uint64, c_void_p, cast, create_string_buffer)

from . import platform as plat


class Buffer(Structure):
    _fields_ = [("vtbl", c_void_p), ("data", c_void_p),
                ("cap", c_uint32), ("size", c_uint32)]


def _noop(*_args):
    return None


class Host:
    """Owns the callback vtable and everything the CDM hands back."""

    def __init__(self, out_dir: str = ".", log=print):
        self.out_dir = out_dir
        self.log = log
        self.cdm = None                      # set by Cdm once the instance exists
        self.buffers: dict[int, tuple] = {}
        self.timers: list[tuple[float, int]] = []
        self.storage_request: int | None = None
        self.session_id = b""
        self.kid: bytes | None = None
        self.key_status: list[tuple[bytes, int]] = []
        self.challenge: bytes | None = None
        self.initialized: bool | None = None
        self.rejected: dict | None = None
        self._seq = 0
        self.get_host_function_addr = 0
        if plat.is_native_linux():
            self._build_native_callbacks()
        else:
            self._build_buffers()
            self._build_vtable()

    def _build_native_callbacks(self) -> None:
        self._native_cbs = [
            CFUNCTYPE(None, c_int64, c_void_p)(
                lambda delay_ms, ctx: self._on_set_timer(None, delay_ms, ctx)),
            CFUNCTYPE(None, c_int)(
                lambda ok: self._on_initialized(None, ok)),
            CFUNCTYPE(None, c_uint32, c_void_p, c_uint32)(
                lambda promise, sid, size: self._on_new_session(None, promise, sid, size)),
            CFUNCTYPE(None, c_uint32, c_uint32, c_uint32, c_void_p, c_uint32)(
                lambda promise, exc, code, msg, size: self._on_reject(
                    None, promise, exc, code, msg, size)),
            CFUNCTYPE(None, c_void_p, c_uint32, c_uint32, c_void_p, c_uint32)(
                lambda sid, sid_n, mtype, msg, msg_n: self._on_message(
                    None, sid, sid_n, mtype, msg, msg_n)),
            CFUNCTYPE(None, c_void_p, c_uint32, c_int, c_void_p, c_uint32)(
                lambda sid, sid_n, has_new, keys, count: self._on_keys(
                    None, sid, sid_n, has_new, keys, count)),
            CFUNCTYPE(None, c_void_p, c_uint32, c_void_p, c_uint32)(
                lambda svc, sn, ch, cn: self._on_platform(None, svc, sn, ch, cn)),
            CFUNCTYPE(None)(
                lambda: self._on_query_op(None)),
            CFUNCTYPE(None, c_uint32)(
                lambda version: self._on_storage(None, version)),
            CFUNCTYPE(None, c_int)(
                lambda version: self.log("[host] GetCdmHost(version=%d)" % int(version))),
        ]
        self._native_struct = plat.VineHostCallbacks(
            *[cast(cb, c_void_p).value for cb in self._native_cbs])
        self.bind()

    def bind(self) -> None:
        if plat.is_native_linux():
            self.get_host_function_addr = plat.set_host_callbacks(self._native_struct)

    # ------------------------------------------------------------- buffers
    def _build_buffers(self) -> None:
        def destroy(this):
            self.buffers.pop(this, None)

        def set_size(this, n):
            cast(this, POINTER(Buffer)).contents.size = n

        def data(this):
            return cast(this, POINTER(Buffer)).contents.data

        def size(this):
            return cast(this, POINTER(Buffer)).contents.size

        self._buf_fns = [
            CFUNCTYPE(None, c_void_p)(destroy),
            CFUNCTYPE(None, c_void_p, c_uint32)(set_size),
            CFUNCTYPE(c_void_p, c_void_p)(data),
            CFUNCTYPE(c_uint32, c_void_p)(size),
        ]
        self._buf_vtable = (c_void_p * 4)(
            *[cast(fn, c_void_p).value for fn in self._buf_fns])

    def allocate(self, capacity: int) -> int:
        raw = create_string_buffer(max(capacity, 1))
        obj = Buffer()
        obj.vtbl = addressof(self._buf_vtable)
        obj.data = addressof(raw)
        obj.cap = capacity
        obj.size = 0
        addr = addressof(obj)
        self.buffers[addr] = (obj, raw, max(capacity, 1))
        return addr

    # ------------------------------------------------------------- callbacks
    def _on_allocate(self, this, cap):
        return self.allocate(int(cap))

    def _on_set_timer(self, this, delay_ms, ctx):
        self.timers.append((time.time() * 1000.0 + max(int(delay_ms), 0), int(ctx or 0)))

    def _on_wall_time(self, this):
        return time.time()

    def _on_initialized(self, this, ok):
        self.initialized = bool(ok)
        self.log("[cdm] OnInitialized(%s)" % self.initialized)

    def _on_new_session(self, this, promise, sid, size):
        data = plat.read(sid, size) if sid and size else b""
        self.session_id = data
        self.log("[cdm] OnResolveNewSessionPromise(%dB %r)"
                 % (len(data), data.decode("latin1")))

    def _on_reject(self, this, promise, exc, sys_code, msg, size):
        text = plat.read(msg, size).decode("latin1", "replace") if msg and size else ""
        self.rejected = dict(promise=int(promise), exception=int(exc),
                             system_code=int(sys_code), message=text)
        self.log("[cdm] OnRejectPromise(exception=%d system_code=%d %r)"
                 % (int(exc), int(sys_code), text))

    def _on_message(self, this, sid, sid_n, mtype, msg, msg_n):
        body = plat.read(msg, msg_n) if msg and msg_n else b""
        self._seq += 1
        name = "msg-%d-type%d.bin" % (self._seq, int(mtype))
        with open(os.path.join(self.out_dir, name), "wb") as fh:
            fh.write(body)
        self.challenge = body
        self.log("[cdm] OnSessionMessage(type=%d, size=%d)" % (int(mtype), len(body)))

    def _on_keys(self, this, sid, sid_n, has_new, keys, count):
        if not keys or not count:
            return
        for i in range(int(count)):
            kid_p, kid_n, status, sys_code = struct.unpack(
                "<QIII", plat.read(int(keys) + i * 24, 20))
            key_id = plat.read(kid_p, kid_n) if kid_p and kid_n else b""
            self.key_status.append((key_id, int(status)))
            if len(key_id) == 16:
                self.kid = key_id
            self.log("      key[%d] kid=%s status=%d" % (i, key_id.hex(), int(status)))

    def _on_platform(self, this, service, sn, challenge, cn):
        self.log("[host] SendPlatformChallenge -> no verifier")
        if self.cdm is not None:
            self.cdm.call(16, None, 0, None, 0, None, 0)

    def _on_query_op(self, this):
        if self.cdm is not None:
            self.cdm.call(17, 0, 0, 0)

    def _on_fileio(self, this, client):
        return None

    def _on_storage(self, this, version):
        self.storage_request = int(version or 1)

    # ------------------------------------------------------------- vtable
    def _build_vtable(self) -> None:
        fields = [
            (CFUNCTYPE(c_void_p, c_void_p, c_uint32), self._on_allocate),
            (CFUNCTYPE(None, c_void_p, c_int64, c_void_p), self._on_set_timer),
            (CFUNCTYPE(c_double, c_void_p), self._on_wall_time),
            (CFUNCTYPE(None, c_void_p, c_int), self._on_initialized),
            (CFUNCTYPE(None, c_void_p, c_uint32, c_uint32), _noop),
            (CFUNCTYPE(None, c_void_p, c_uint32, c_void_p, c_uint32), self._on_new_session),
            (CFUNCTYPE(None, c_void_p, c_uint32), _noop),
            (CFUNCTYPE(None, c_void_p, c_uint32, c_uint32, c_uint32, c_void_p, c_uint32),
             self._on_reject),
            (CFUNCTYPE(None, c_void_p, c_void_p, c_uint32, c_uint32, c_void_p, c_uint32),
             self._on_message),
            (CFUNCTYPE(None, c_void_p, c_void_p, c_uint32, c_int, c_void_p, c_uint32),
             self._on_keys),
            (CFUNCTYPE(None, c_void_p, c_void_p, c_uint32, c_double), _noop),
            (CFUNCTYPE(None, c_void_p, c_void_p, c_uint32), _noop),
            (CFUNCTYPE(None, c_void_p, c_void_p, c_uint32, c_void_p, c_uint32),
             self._on_platform),
            (CFUNCTYPE(None, c_void_p, c_uint32), _noop),
            (CFUNCTYPE(None, c_void_p), self._on_query_op),
            (CFUNCTYPE(None, c_void_p, c_uint32, c_uint32), _noop),
            (CFUNCTYPE(c_void_p, c_void_p, c_void_p), self._on_fileio),
            (CFUNCTYPE(None, c_void_p, c_uint32), self._on_storage),
            (CFUNCTYPE(None, c_void_p, c_uint32, c_uint64), _noop),
        ]
        self._callbacks = [proto(fn) for proto, fn in fields]
        self._vtable = (c_void_p * len(self._callbacks))(
            *[cast(cb, c_void_p).value for cb in self._callbacks])
        self._holder = (c_void_p * 1)(addressof(self._vtable))
        self.address = addressof(self._holder)

        get_host_type = CFUNCTYPE(c_void_p, c_int, c_void_p)
        host_addr = self.address

        def get_host(version, user):
            self.log("[host] GetCdmHost(version=%d)" % int(version))
            return host_addr

        self.get_host_function = get_host_type(get_host)

    # ------------------------------------------------------------- timers
    def pump(self, seconds: float, stop=None) -> None:
        deadline = time.time() + seconds
        while time.time() < deadline:
            if stop is not None and stop():
                return
            now = time.time() * 1000.0
            due = [t for t in self.timers if t[0] <= now]
            if due:
                self.timers = [t for t in self.timers if t[0] > now]
                for _, ctx in due:
                    if self.cdm is not None:
                        self.cdm.call(8, ctx)
            if self.storage_request is not None:
                version, self.storage_request = self.storage_request, None
                if self.cdm is not None:
                    self.cdm.set_storage_id(version)
            time.sleep(0.004)
