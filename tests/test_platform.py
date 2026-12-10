"""Platform layer, profile, license handoff, and CLI smoke tests (portable, no CDM required)."""
import base64
import ctypes
import json

import pytest

from vine import cli, license as lic, platform as plat, profile as prof, pssh, vector


def test_spans_cover_single_and_adjacent():
    spans = [(0x1000, 0x3000), (0x3000, 0x5000), (0x8000, 0x9000)]
    assert plat._spans_cover(spans, 0x1000, 0x2000) is True
    assert plat._spans_cover(spans, 0x2000, 0x2000) is True
    assert plat._spans_cover(spans, 0x1000, 0x4000) is True
    assert plat._spans_cover(spans, 0x1000, 0x4001) is False
    assert plat._spans_cover(spans, 0x5000, 0x1000) is False
    assert plat._spans_cover(spans, 0x0500, 0x1000) is False
    assert plat._spans_cover(spans, 0x8000, 0x1000) is True
    assert plat._spans_cover([], 0x1000, 0x10) is False


def test_readable_rejects_null_low_and_nonpositive():
    assert plat.readable(0, 16) is False
    assert plat.readable(0x1000, 16) is False
    assert plat.readable(0x100000, 0) is False
    assert plat.readable(0x100000, -4) is False
    assert plat.read_safe(0, 16) == b""
    assert plat.read_safe(0x1000, 16) == b""
    assert plat.read_safe(0x100000, 0) == b""


def test_read_safe_reads_live_buffer():
    buf = ctypes.create_string_buffer(b"vine-safe-read-test!", 20)
    assert plat.read_safe(ctypes.addressof(buf), 20) == b"vine-safe-read-test!"


def test_host_note_non_empty():
    note = plat.host_note()
    assert isinstance(note, str) and len(note) > 0


def test_default_profile_loads():
    p = prof.load()
    assert p["module"] == "widevinecdm.dll"
    assert set(p["cores"]) == {"cbc_a", "ctr_a", "ctr_b", "cbc_b"}
    assert prof.load(prof.DEFAULT) == p


def test_custom_profile_json_defaults(tmp_path):
    custom = tmp_path / "custom.json"
    custom.write_text(json.dumps({"module": "test.dll", "cores": {}}), encoding="utf-8")
    loaded = prof.load(str(custom))
    assert loaded["module"] == "test.dll"
    assert loaded["table_size"] == prof.TABLE_SIZE
    assert loaded["core_args"] == ["in", "len", "iv", "out", "tbl"]


def test_license_handoff_and_validation(tmp_path):
    req = tmp_path / "req.bin"
    rsp = tmp_path / "rsp.bin"
    rsp.write_bytes(b"\xde\xad\xbe\xef")
    got = lic.exchange(b"challenge", request_path=str(req), response_path=str(rsp), timeout=5.0)
    assert req.read_bytes() == b"challenge"
    assert got == b"\xde\xad\xbe\xef"
    with pytest.raises(ValueError, match="url required"):
        lic.exchange(b"challenge")


def test_vector_load_synthesizes_and_decodes_pssh(tmp_path):
    kid_hex = "302f80dd411e4886bca5bb1f8018a024"
    v1 = tmp_path / "v1.json"
    v1.write_text(json.dumps({"kid": "302f80dd-411e-4886-bca5-bb1f8018a024"}), encoding="utf-8")
    d1 = vector.load(str(v1))
    assert d1["kidHex"] == kid_hex
    assert pssh.parse(d1["psshBytes"])["kids"] == [bytes.fromhex(kid_hex)]

    raw_pssh = pssh.widevine(bytes.fromhex(kid_hex), extra=b"\x1a\x02hi")
    v2 = tmp_path / "v2.json"
    v2.write_text(json.dumps({"kidHex": kid_hex.upper(),
                              "pssh": base64.b64encode(raw_pssh).decode()}), encoding="utf-8")
    d2 = vector.load(str(v2))
    assert d2["psshBytes"] == raw_pssh
    assert d2["kidHex"] == kid_hex


def test_cli_aes_self_test():
    assert cli.main(["aes"]) == 0


@pytest.mark.cdm
def test_cli_info_succeeds_when_usable(dll_path):
    ok, why = plat.available()
    if not ok:
        pytest.skip(why)
    assert cli.main(["info", "--dll", dll_path]) == 0
