"""The AES primitives and the key schedule round trip."""
import os
import random

from vine import aes

FIPS_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
FIPS_IN = bytes.fromhex("00112233445566778899aabbccddeeff")
FIPS_OUT = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")


def test_fips_197_vector():
    assert aes.encrypt_block(FIPS_KEY, FIPS_IN) == FIPS_OUT


def test_sbox_is_a_permutation():
    assert len(bytes(aes.INV_SBOX)) == 256
    assert all(aes.INV_SBOX[aes.SBOX[i]] == i for i in range(256))


def test_last_round_key_round_trip():
    rng = random.Random(20241210)
    for _ in range(64):
        key = bytes(rng.randrange(256) for _ in range(16))
        assert aes.invert_schedule(aes.k10_of(key)) == key


def test_self_test():
    assert aes.self_test()


def test_published_vector_key_round_trips():
    key = bytes.fromhex("15b2aaf906ebec6309d40f91289127b8")
    assert aes.invert_schedule(aes.k10_of(key)) == key
