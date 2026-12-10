"""vine: a small, portable Widevine runtime.

The runtime has two halves.  `platform` is the only OS-dependent code (it needs a
Windows x64 process, which Wine provides on Linux and macOS); everything else --
the host callback object, the AES cores inside the CDM and the table reading --
is plain Python and identical on every platform.

    from vine import runtime, vector
    report = runtime.run("vendor/widevinecdm.dll", vector.load("tests/vectors/x"))
    print(report["keyHex"])
"""
from __future__ import annotations

from . import aes, cores, host, license, platform, profile, pssh, runtime, tables, vector
from .cdm import Cdm

__all__ = ["Cdm", "aes", "cores", "host", "license", "platform",
           "profile", "pssh", "runtime", "tables", "vector"]
__version__ = "1.0.0"
