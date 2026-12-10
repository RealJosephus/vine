"""The pssh container: build, parse, and the bytes the vector actually carries."""
import pytest

from vine import pssh, vector

KID = bytes.fromhex("302f80dd411e4886bca5bb1f8018a024")


def test_widevine_round_trip():
    box = pssh.widevine(KID)
    parsed = pssh.parse(box)
    assert parsed["version"] == 1
    assert parsed["system_id"] == pssh.WIDEVINE_SYSTEM_ID
    assert parsed["kids"] == [KID]
    assert parsed["data"].endswith(KID)


def test_box_length_is_self_consistent():
    box = pssh.widevine(KID)
    assert int.from_bytes(box[:4], "big") == len(box)


def test_kid_must_be_16_bytes():
    with pytest.raises(ValueError):
        pssh.widevine(b"\x00" * 15)


def test_not_a_pssh_box():
    with pytest.raises(ValueError):
        pssh.parse(b"\x00" * 32)


def test_vector_pssh_carries_the_kid(vector_path):
    descriptor = vector.load(vector_path)
    parsed = pssh.parse(descriptor["psshBytes"])
    assert parsed["system_id"] == pssh.WIDEVINE_SYSTEM_ID
    assert parsed["version"] == 0
    assert KID in parsed["data"]
    assert descriptor["kid"] == KID


def test_vector_key_is_lowercase_hex(vector_path):
    descriptor = vector.load(vector_path)
    assert descriptor["keyHex"] == "15b2aaf906ebec6309d40f91289127b8"
    assert bytes.fromhex(descriptor["keyHex"]) == bytes.fromhex(
        __import__("base64").b64decode(descriptor["keyBase64"]).hex())
