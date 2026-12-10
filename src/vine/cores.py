"""The AES cores inside the CDM.

After a licence is installed the CDM holds one table node per KID: eight
pointers followed by the tables themselves, each table a `table_size` blob whose
first bytes are an 8-bit flag and whose `perm_off` region is a byte permutation.
Locating that node makes it possible to (a) find the (encrypt, decrypt) core
pair that round-trips, and (b) change single table words and record how the
output moves -- the material `tables.key` turns into the content key.
"""
from __future__ import annotations

import json
import os

from . import platform as plat
from .cdm import Cdm

MASK64 = 0xFFFFFFFFFFFFFFFF


def _stream(seed: int):
    """A repeatable byte stream, so a probe block can be replayed from its seed."""
    state = [seed]

    def step() -> bytes:
        buf = bytearray(16)
        s = state[0]
        for k in range(16):
            s ^= (s << 13) & MASK64
            s ^= s >> 7
            s ^= (s << 17) & MASK64
            buf[k] = (s >> 24) & 0xFF
        state[0] = s
        return bytes(buf)

    return step


def _perm_ok(addr: int, perm_off: int) -> bool:
    if not plat.readable(addr + perm_off, 256):
        return False
    return len(set(plat.read(addr + perm_off, 256))) == 256


def _table_ok(addr: int, profile: dict, strict: bool) -> bool:
    size = profile["table_size"]
    if addr < 0x10000 or addr & 7 or not plat.readable(addr, size):
        return False
    if plat.read(addr + profile["flag_off"], 1)[0] > 1:
        return False
    return _perm_ok(addr, profile["perm_off"]) if strict else True


def tables_at(node: int, profile: dict) -> list[dict] | None:
    span = profile["node_tables"]
    if node < 0x10000 or node & 7 or not plat.readable(node, span + 64):
        return None
    out = []
    for slot in range(8):
        ptr = plat.qword(node + span + slot * 8)
        if not ptr:
            continue
        if not _table_ok(ptr, profile, True) and not _table_ok(ptr, profile, False):
            return None
        out.append({"addr": ptr, "slot": slot})
    if len(out) < 2 or len({t["addr"] for t in out}) != len(out):
        return None
    return out


def locate_kid(kid: bytes, profile: dict, log=print) -> tuple[int, list[dict]]:
    for base, size, usable in plat.regions():
        if not usable:
            continue
        block = plat.read_safe(base, size)
        if not block:
            continue
        at = block.find(kid)
        while at >= 0:
            here = base + at
            for delta in (0x80, 0x20, 0x98):
                if here >= delta:
                    found = tables_at(here - delta, profile)
                    if found:
                        log("[cores] KID node 0x%x (kid+0x%x), %d tables"
                            % (here - delta, delta, len(found)))
                        return here - delta, found
            at = block.find(kid, at + 1)
    raise RuntimeError("KID node not found (licence may not be installed)")


def find_pair(cdm: Cdm, tables: list[dict], log=print) -> dict:
    """Pick the core/slot pair that behaves as an exact inverse pair.

    Every (core, table, shape) combination is tried as a forward step, then every
    other as the reverse; the one that returns the original block on all 8
    samples is the live cipher pair.  Shape 0 feeds the block as input, shape 1
    as IV (the CTR core is `out = in ^ E(iv)`).
    """
    cores = list(cdm.profile["cores"])
    _, _, out_addr = cdm.scratch()
    zero = b"\0" * 16
    best = None
    calls = 0

    for ci, name_a in enumerate(cores):
        for ta in tables:
            for shape_a in (0, 1):
                step = _stream(0x243F6A8885A308D3 ^ (ci << 40)
                               ^ (ta["slot"] << 16) ^ (shape_a * 0x9E3779B9))
                xs, ys = [], []
                for _ in range(8):
                    x = step()
                    xs.append(x)
                    cdm.core(name_a, ta["addr"],
                             x if shape_a == 0 else zero,
                             zero if shape_a == 0 else x, out_addr)
                    calls += 1
                    ys.append(plat.read(out_addr, 16))
                for name_b in cores:
                    for tb in tables:
                        for shape_b in (0, 1):
                            ok = 0
                            for i in range(8):
                                cdm.core(name_b, tb["addr"],
                                         ys[i] if shape_b == 0 else zero,
                                         zero if shape_b == 0 else ys[i], out_addr)
                                calls += 1
                                if plat.read(out_addr, 16) == xs[i]:
                                    ok += 1
                            if shape_a == 1 and shape_b == 0 and ok == 8:
                                ctr = name_a.startswith("ctr")
                                if best is None or (ctr and not best["ctr"]):
                                    best = {"e": name_a, "e_slot": ta["slot"],
                                            "d": name_b, "d_slot": tb["slot"],
                                            "ctr": ctr, "ok": ok}
    if best is None:
        raise RuntimeError("no core/table pair round-trips")
    best["calls"] = calls
    log("[cores] pair: E=%s slot %d / D=%s slot %d"
        % (best["e"], best["e_slot"], best["d"], best["d_slot"]))
    return best


def sample(cdm: Cdm, kid: bytes, out_dir: str, data: bytes, *, blocks: int = 256,
           pairs_cap: int = 60000, change_list: str | None = None,
           mask: int = 0xFF, log=print) -> dict:
    """Feed the vector's own media bytes to the live core, then move the table.

    `data` is the sample the run is about; it is cut into consecutive 16-byte
    blocks (wrapping when the sample is shorter than `blocks`)."""
    profile = cdm.profile
    change_list = change_list or profile["change_list"]
    os.makedirs(out_dir, exist_ok=True)
    samples_path = os.path.join(out_dir, "samples.jsonl")

    node, tables = locate_kid(kid, profile, log)
    pair = find_pair(cdm, tables, log)
    e_name, e_slot, d_name, d_slot = pair["e"], pair["e_slot"], pair["d"], pair["d_slot"]
    table = next(t["addr"] for t in tables if t["slot"] == e_slot)
    plat.protect_rw(table, profile["table_size"])
    is_ctr = e_name.startswith("ctr")

    _, _, out_addr = cdm.scratch()
    zero = b"\0" * 16

    if len(data) < 16:
        data = data.ljust(16, b"\0")
    span = max(16, (len(data) // 16) * 16)
    filled = data * (blocks * 16 // span + 1)
    inputs = [filled[i * 16:(i + 1) * 16] for i in range(blocks)]

    def run(b: bytes) -> bytes:
        if is_ctr:
            cdm.core(e_name, table, zero, b, out_addr)
        else:
            cdm.core(e_name, table, b, zero, out_addr)
        return plat.read(out_addr, 16)

    reference = [run(b) for b in inputs]

    steps = []
    for group in [g for g in change_list.split(";") if g.strip()]:
        offsets, _, mask_text = group.partition("@")
        step_mask = int(mask_text, 16) if mask_text else mask
        words = []
        for token in offsets.split(","):
            off_text, _, width_text = token.strip().partition("*")
            words.append((int(off_text, 16), int(width_text, 16) if width_text else 1))
        if words:
            steps.append((words, step_mask))

    calls = 0
    with open(samples_path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "kind": "change-plan", "pid": os.getpid(), "core": e_name, "slot": e_slot,
            "flag": plat.read(table + profile["flag_off"], 1)[0], "table": "0x%x" % table,
            "blocks": blocks, "mask": mask, "list": change_list}) + "\n")

        produced = 0
        for words, step_mask in steps:
            if any(off + width > profile["table_size"] for off, width in words):
                continue
            for off, width in words:
                original = plat.read(table + off, width)
                plat.memmove(table + off, bytes(b ^ step_mask for b in original))
            try:
                for idx, b in enumerate(inputs):
                    out = run(b)
                    calls += 1
                    moved = sum(1 for i in range(16) if out[i] != reference[idx][i])
                    if moved and produced < pairs_cap:
                        inp, iv = (zero, b) if is_ctr else (b, zero)
                        offs = ["0x%x" % o if w == 1 else "0x%x*%x" % (o, w) for o, w in words]
                        fh.write(json.dumps({
                            "kind": "change-pair", "pid": os.getpid(), "core": e_name,
                            "slot": e_slot, "off": words[0][0], "offs": offs,
                            "mask": step_mask, "span": words[0][1], "idx": idx, "diffs": moved,
                            "in": inp.hex(), "iv": iv.hex(),
                            "c": reference[idx].hex(), "f": out.hex()}) + "\n")
                        produced += 1
            finally:
                for off, width in words:
                    original = plat.read(table + off, width)
                    plat.memmove(table + off, bytes(b ^ step_mask for b in original))
            fh.flush()

    summary = {"kid": kid.hex(), "node": "0x%x" % node, "tables": len(tables),
               "e_core": e_name, "e_slot": e_slot, "d_core": d_name, "d_slot": d_slot,
               "pairs": produced, "calls": calls, "samples": samples_path}
    with open(os.path.join(out_dir, "cores.json"), "w", encoding="utf-8") as fh:
        json.dump(summary, fh, indent=2)
    log("[cores] %s pairs=%d calls=%d -> %s"
        % (kid.hex(), produced, calls, samples_path))
    return summary
