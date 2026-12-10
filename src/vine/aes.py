"""AES-128 block primitives (both directions) and key-schedule inversion.

The CDM keeps its AES tables rather than a plain key: once the last round key
K10 is read from those tables, inverting the key schedule gives the content key,
and `encrypt_block` gives an independent check (the CTR core is
`out = in ^ AES_E_K(iv)`, so every sample carries an `(iv, E_K(iv))` pair).
"""
from __future__ import annotations

SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")

_t = bytearray(256)
for _i, _v in enumerate(SBOX):
    _t[_v] = _i
INV_SBOX = bytes(_t)

RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def xtime(a: int) -> int:
    a <<= 1
    return (a ^ 0x11B) & 0xFF if a & 0x100 else a


def expand(key: bytes) -> list[list[int]]:
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= rcon
            rcon = xtime(rcon)
        w.append([w[i - 4][j] ^ t[j] for j in range(4)])
    return w


def k10_of(key: bytes) -> bytes:
    w = expand(key)
    return bytes(b for word in w[40:44] for b in word)


def invert_schedule(k10: bytes) -> bytes:
    """Recover the AES-128 key from the last-round key."""
    w: list[list[int] | None] = [None] * 44
    for i in range(4):
        w[40 + i] = list(k10[i * 4:(i + 1) * 4])
    for i in range(39, -1, -1):
        if i % 4 == 0:
            t = list(w[i + 3])            # type: ignore[arg-type]
            t = t[1:] + t[:1]
            t = [SBOX[b] for b in t]
            t[0] ^= RCON[(i + 4) // 4 - 1]
            w[i] = [w[i + 4][j] ^ t[j] for j in range(4)]   # type: ignore[index]
        else:
            w[i] = [w[i + 4][j] ^ w[i + 3][j] for j in range(4)]   # type: ignore[index]
    return bytes(b for word in w[0:4] for b in word)          # type: ignore[misc]


def encrypt_block_expanded(w: list[list[int]], block: bytes) -> bytes:
    s = [block[i] ^ w[i // 4][i % 4] for i in range(16)]
    for rnd in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]
        if rnd != 10:
            out = []
            for c in range(4):
                a = s[c * 4:c * 4 + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                out += [a[r] ^ t ^ xtime(a[r] ^ a[(r + 1) % 4]) for r in range(4)]
            s = out
        s = [s[i] ^ w[rnd * 4 + i // 4][i % 4] for i in range(16)]
    return bytes(s)


def encrypt_block(key: bytes, block: bytes) -> bytes:
    return encrypt_block_expanded(expand(key), block)


def self_test(key: bytes = bytes.fromhex("15b2aaf906ebec6309d40f91289127b8")) -> bool:
    """FIPS-197 vector plus a K10 round trip."""
    if encrypt_block(bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
                     bytes.fromhex("00112233445566778899aabbccddeeff")) != \
            bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a"):
        return False
    return invert_schedule(k10_of(key)) == key
