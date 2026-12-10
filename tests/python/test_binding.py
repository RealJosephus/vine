"""Tests for the thin Python binding over libvine."""
import random

import pytest

import vine
from vine import cli, license as lic, vector

EXPECTED_KID = "302f80dd411e4886bca5bb1f8018a024"
EXPECTED_KEY = "15b2aaf906ebec6309d40f91289127b8"


def test_aes_via_libvine():
    assert vine.aes_self_test() is True
    ct = vine.aes_encrypt_block(
        bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
        bytes.fromhex("00112233445566778899aabbccddeeff"),
    )
    assert ct == bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

    rng = random.Random(20261210)
    for _ in range(32):
        key = bytes(rng.randrange(256) for _ in range(16))
        assert vine.aes_invert_schedule(vine.aes_k10(key)) == key


def test_pssh_via_libvine(vector_path):
    kid = bytes.fromhex(EXPECTED_KID)
    box = vine.pssh_build(kid)
    assert vine.pssh_parse_kids(box) == [kid]

    desc = vector.load(vector_path)
    assert vine.pssh_parse_kids(desc["psshBytes"]) == [kid]


def test_profile_and_host():
    p = vine.Profile.default()
    assert p.ctr_a_rva == 0x423F50
    assert p.table_size == 0x232A8
    assert isinstance(vine.host_name(), str) and len(vine.host_name()) > 0


def test_license_handoff(tmp_path):
    req = tmp_path / "req.bin"
    rsp = tmp_path / "rsp.bin"
    rsp.write_bytes(b"\xde\xad\xbe\xef")
    got = lic.exchange(b"challenge", request_path=str(req), response_path=str(rsp), timeout=5.0)
    assert req.read_bytes() == b"challenge"
    assert got == b"\xde\xad\xbe\xef"
    with pytest.raises(ValueError, match="url required"):
        lic.exchange(b"challenge")


def test_cli_aes():
    assert cli.main(["aes"]) == 0


@pytest.mark.cdm
def test_live_cdm_extraction(vector_path):
    ok, why = vine.available()
    if not ok:
        pytest.skip(why)
    assert vine.has_embedded_cdm() is True
    desc = vector.load(vector_path)
    # No DLL path passed — uses the embedded CDM directly
    with vine.Cdm() as cdm:
        assert cdm.version
        assert cdm.base != 0
        assert cdm.has_export("CreateCdmInstance")

        # Extract with default deterministic input blocks (no media file needed)
        with cdm.session() as sess:
            chal = sess.challenge(desc["psshBytes"])
            assert len(chal) > 100
            resp = lic.post(desc["licenseUrl"], chal, token=desc.get("token"))
            assert len(resp) > 0
            sess.update(resp)
            assert any(k.kid_hex == EXPECTED_KID for k in sess.keys)
            res = sess.extract_key()
            assert res.kid_hex == EXPECTED_KID
            assert res.key_hex == EXPECTED_KEY
            assert res.verify_bad == 0
            assert res.verify_ok >= 24

        # Second session on the SAME Cdm instance (verifies CDM reuse + sample bytes)
        with cdm.session() as sess2:
            chal2 = sess2.challenge(desc["psshBytes"])
            resp2 = lic.post(desc["licenseUrl"], chal2, token=desc.get("token"))
            sess2.update(resp2)
            res2 = sess2.extract_key(sample=vector.sample_bytes(desc))
            assert res2.key_hex == EXPECTED_KEY
            assert res2.verify_bad == 0


@pytest.mark.cdm
def test_cli_run_and_info(vector_path, tmp_path):
    ok, why = vine.available()
    if not ok:
        pytest.skip(why)
    assert cli.main(["info"]) == 0
    assert cli.main(["--vector", vector_path, "--out", str(tmp_path)]) == 0
    assert (tmp_path / "keys.txt").read_text(encoding="utf-8").strip() == f"{EXPECTED_KID}:{EXPECTED_KEY}"
    assert cli.main(["--vector", vector_path, "--out", str(tmp_path / "bad"), "--expect", "00" * 16]) == 1
