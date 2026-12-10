"""The CDM's AES tables, and the key they hold.

Model (measured, not assumed): the CTR core at the profile's `ctr` slot behaves
as `out = in ^ AES_E_K(iv)`, so changing one byte of the table yields a
different encryption under the same key.  For one table-byte change and one
output position, the observed change is

    INV_S(c ^ k) ^ INV_S(c' ^ k)

for the key byte k -- a function of k alone.  Two output positions that see the
same pre-S-box change therefore have identical 256-block vectors, which is all
the position pairing needs: no S-box model, no column assumption.

The 16 bytes read this way are the last round key; `aes.invert_schedule` walks
the key schedule back to the content key, and `verify_key` checks it against the
`(iv, E_K(iv))` samples every call returns for free.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict

from .aes import INV_SBOX, encrypt_block_expanded, expand, invert_schedule

_INV_XOR = tuple(bytes(INV_SBOX[b ^ k] for b in range(256)) for k in range(256))


def _offset(value) -> int:
    """Offsets are written as "0x1c020" or "0x1c020*4"; an int is already one."""
    return int(value.split("*")[0], 16) if isinstance(value, str) else int(value)


def load_samples(path: str) -> list[dict]:
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            row = json.loads(line)
            if row.get("kind") != "change-pair":
                continue
            c, f = bytes.fromhex(row["c"]), bytes.fromhex(row["f"])
            out.append({
                "c": c, "f": f,
                "pos": [i for i in range(16) if c[i] != f[i]],
                "offs": tuple(_offset(v) for v in row["offs"]),
                "mask": row.get("mask", 0xFF),
                "iv": row.get("iv"), "inp": row.get("in"),
            })
    return out


# --------------------------------------------------------------- fingerprints

def _fingerprints(rows: list[dict], pos: int) -> dict[int, int]:
    """For every candidate key byte, the change vector it would produce."""
    cs = bytes(r["c"][pos] for r in rows)
    fs = bytes(r["f"][pos] for r in rows)
    return {k: int.from_bytes(cs.translate(tbl), "little")
            ^ int.from_bytes(fs.translate(tbl), "little")
            for k, tbl in enumerate(_INV_XOR)}


def _equal_columns(a: dict[int, int], b: dict[int, int]) -> list[tuple[int, int]]:
    """Candidate pairs (k_a, k_b) whose change vectors are identical."""
    index: dict[int, list[int]] = defaultdict(list)
    for k, vec in a.items():
        if vec:
            index[vec].append(k)
    out = []
    for k, vec in b.items():
        if vec and vec in index:
            out.extend((ki, k) for ki in index[vec])
    return out


def pairwise_votes(rows: list[dict], min_votes: int = 2):
    """Vote for each of the 16 K10 bytes from every equal-position pair.

    Rows are grouped by (mask, offsets, changed positions) because only rows from
    the same change share a delta; widest change sets go first since they connect
    the position graph fastest."""
    groups: dict[tuple, list[dict]] = defaultdict(list)
    for r in rows:
        if len(r["pos"]) >= 2:
            groups[(r["mask"], r["offs"], tuple(r["pos"]))].append(r)

    votes: dict[int, Counter] = defaultdict(Counter)
    relations = []
    order = sorted(groups.items(), key=lambda kv: (-len(kv[1][0]["pos"]), str(kv[0][1])))
    for (mask, offs, pos), grp in order:
        entry = {"mask": mask, "offs": list(offs), "pos": list(pos),
                 "pairs": len(grp), "relations": []}
        fps = {p: _fingerprints(grp, p) for p in pos} if len(grp) >= 16 else {}
        for a in range(len(pos)):
            for b in range(a + 1, len(pos)):
                i, j = pos[a], pos[b]
                sols = _equal_columns(fps[i], fps[j]) if fps else \
                    _equal_columns(_fingerprints(grp, i), _fingerprints(grp, j))
                if len(sols) == 1:
                    (ki, kj), = sols
                    entry["relations"].append({"i": i, "j": j, "k_i": ki, "k_j": kj})
                    votes[i][ki] += 1
                    votes[j][kj] += 1
                elif sols:
                    entry["relations"].append({"i": i, "j": j, "solutions": len(sols)})
        if entry["relations"]:
            relations.append(entry)
        if len(votes) == 16 and all(sum(c.values()) >= min_votes for c in votes.values()):
            break
    return votes, relations


def verify_key(rows: list[dict], key: bytes) -> tuple[int, int]:
    """Every row carries `(iv, E_K(iv))` because `c = in ^ E_K(iv)`."""
    ok = bad = 0
    schedule = expand(key)
    cache: dict[bytes, bytes] = {}
    for r in rows:
        if not r.get("iv") or not r.get("inp"):
            continue
        iv, inp = bytes.fromhex(r["iv"]), bytes.fromhex(r["inp"])
        if len(iv) != 16 or len(inp) != 16:
            continue
        ct = cache.get(iv)
        if ct is None:
            ct = encrypt_block_expanded(schedule, iv)
            cache[iv] = ct
        want = bytes(a ^ b for a, b in zip(r["c"], inp))
        if ct == want:
            ok += 1
        else:
            bad += 1
    return ok, bad


def key(samples_path: str, *, log=print) -> dict:
    rows = load_samples(samples_path)
    log("[tables] change pairs: %d" % len(rows))
    if not rows:
        raise RuntimeError("no change pairs in %s" % samples_path)

    votes, relations = pairwise_votes(rows)
    reading = {pos: counter.most_common(1)[0][0] for pos, counter in votes.items()}
    for pos in sorted(reading):
        log("  K10[%2d] = 0x%02x  (%d votes)"
            % (pos, reading[pos], sum(votes[pos].values())))

    report = {"samples": samples_path, "change_pairs": len(rows),
              "k10_bytes": {str(k): v for k, v in sorted(reading.items())},
              "groups": len(relations), "votes": sum(sum(c.values()) for c in votes.values())}

    if len(reading) != 16:
        report["complete"] = False
        raise RuntimeError("read %d/16 K10 bytes" % len(reading))

    k10 = bytes(reading[i] for i in range(16))
    content_key = invert_schedule(k10)
    ok, bad = verify_key(rows, content_key)
    report.update({"complete": True, "k10": k10.hex(), "key": content_key.hex(),
                   "verify": {"ok": ok, "bad": bad}})
    log("[tables] K10 %s -> key %s (%d ok / %d bad)"
        % (k10.hex(), content_key.hex(), ok, bad))
    if bad:
        raise RuntimeError("key fails the round-trip check")
    return report
