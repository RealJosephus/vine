"""Per-build CDM constants.

The four AES core RVAs and the order in which each core takes its arguments
cannot be derived at runtime, so they live in data (a profile), not in code.
A new CDM build is a new profile entry or a JSON file.
"""
from __future__ import annotations

import json
import os

TABLE_SIZE = 0x232A8
FLAG_OFF = 0x232A0
PERM_OFF = 0x222A0
NODE_TABLES = 0x40

PROFILES = {
    # Chrome 159 / widevinecdm.dll 4.10.3112.0 (win x64)
    "win-4.10.3112.0": {
        "module": "widevinecdm.dll",
        "cores": {"cbc_a": 0x42BE80, "ctr_a": 0x423F50,
                  "ctr_b": 0x4F16B0, "cbc_b": 0x4F95D0},
        # MSVC x64: rcx, rdx, r8, r9, [rsp+0x28]
        "core_args": ["in", "len", "iv", "out", "tbl"],
        "table_size": TABLE_SIZE,
        "flag_off": FLAG_OFF,
        "perm_off": PERM_OFF,
        "node_tables": NODE_TABLES,
        # "<offset>[*width][@mask]" steps, ';' separated.  Each step changes
        # every byte of the named table words; `tables.key` reads the resulting
        # (original, changed) output pairs.
        "change_list": ";".join([
            "0x1c020*4", "0x1c028*4", "0x1c080*4", "0x1c088*4",
            "0x1c240*4", "0x1c248*4", "0x1c250*4", "0x1c258*4",
            "0x1c280*4", "0x1c288*4", "0x1c290*4", "0x1c298*4",
            "0x1c030", "0x1c038", "0x1c0d0", "0x1c0d8",
            "0x1c030,0x1c038", "0x1c0d0,0x1c0d8",
        ]),
    },
}

DEFAULT = "win-4.10.3112.0"


def load(spec: str | None = None) -> dict:
    if not spec:
        return dict(PROFILES[DEFAULT])
    if os.path.isfile(spec):
        with open(spec, encoding="utf-8") as fh:
            prof = json.load(fh)
    elif spec in PROFILES:
        prof = dict(PROFILES[spec])
    else:
        raise SystemExit("unknown profile %r (known: %s)" % (spec, ", ".join(PROFILES)))
    prof.setdefault("table_size", TABLE_SIZE)
    prof.setdefault("flag_off", FLAG_OFF)
    prof.setdefault("perm_off", PERM_OFF)
    prof.setdefault("node_tables", NODE_TABLES)
    prof.setdefault("core_args", ["in", "len", "iv", "out", "tbl"])
    return prof
