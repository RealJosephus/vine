"""Sample files, the key round-trip check, and the reading of K10 bytes."""
import json

import pytest

from vine import aes, tables

KEY = bytes.fromhex("15b2aaf906ebec6309d40f91289127b8")


def _sample_rows(key: bytes, count: int = 8) -> list[dict]:
    rows = []
    for i in range(count):
        iv = bytes([i]) * 16
        inp = bytes([(i * 7) & 0xFF]) * 16
        stream = aes.encrypt_block(key, iv)
        rows.append({"iv": iv.hex(), "inp": inp.hex(),
                     "c": bytes(a ^ b for a, b in zip(inp, stream))})
    return rows


def test_verify_key_accepts_the_right_key():
    rows = _sample_rows(KEY)
    assert tables.verify_key(rows, KEY) == (len(rows), 0)


def test_verify_key_rejects_a_wrong_key():
    rows = _sample_rows(KEY)
    wrong = bytes(16)
    ok, bad = tables.verify_key(rows, wrong)
    assert ok == 0 and bad == len(rows)


def test_verify_key_skips_rows_without_iv():
    rows = _sample_rows(KEY) + [{"c": bytes(16)}]
    assert tables.verify_key(rows, KEY) == (len(rows) - 1, 0)


def test_load_samples_reads_pairs_and_ignores_the_rest(tmp_path):
    path = tmp_path / "samples.jsonl"
    c = bytes(range(16))
    f = bytes(range(1, 17))
    lines = [
        {"kind": "change-plan", "mask": 0xFF},
        {"kind": "change-scan", "hist": [0] * 17},
        {"kind": "change-pair", "c": c.hex(), "f": f.hex(),
         "off": "0x1c020*4", "offs": ["0x1c020*4"], "mask": 0xFF},
        {"kind": "change-pair", "c": c.hex(), "f": f.hex(),
         "off": 0x1c030, "offs": [0x1c030], "mask": 0x0F},
        {"kind": "restore-check", "ok": 1},
    ]
    path.write_text("\n".join(json.dumps(x) for x in lines) + "\n", encoding="utf-8")

    rows = tables.load_samples(str(path))
    assert len(rows) == 2
    assert rows[0]["offs"] == (0x1C020,)
    assert rows[1]["offs"] == (0x1C030,)
    assert rows[0]["pos"] == list(range(16))


def test_key_refuses_an_empty_sample_file(tmp_path):
    path = tmp_path / "samples.jsonl"
    path.write_text('{"kind": "change-plan"}\n', encoding="utf-8")
    with pytest.raises(RuntimeError, match="no change pairs"):
        tables.key(str(path), log=lambda m: None)


def test_key_reports_an_incomplete_reading(tmp_path):
    path = tmp_path / "samples.jsonl"
    row = {"kind": "change-pair", "c": ("00" * 16), "f": ("00" * 16),
           "off": 0x1C020, "offs": [0x1C020], "mask": 255}
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match=r"read \d+/16 K10 bytes"):
        tables.key(str(path), log=lambda m: None)
