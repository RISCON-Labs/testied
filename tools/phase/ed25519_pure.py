#!/usr/bin/env python3
"""Pure-Python stdlib RFC-8032 Ed25519 signing and verification (`python3 -I` safe, zero external deps).

Includes built-in RFC 8032 Section 7.1 official test vectors (`--self-test`).
Never persists private seeds to disk; callers pass 32-byte seed in memory (sourced from macOS Keychain).
"""
from __future__ import annotations

import hashlib
import sys

Q = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, Q - 2, Q)) % Q
I_CONST = pow(2, (Q - 1) // 4, Q)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _inv(z: int) -> int:
    return pow(z, Q - 2, Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(D * y * y + 1) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = (x * I_CONST) % Q
    if x % 2 != 0:
        x = Q - x
    return x


BY = (4 * _inv(5)) % Q
BX = _xrecover(BY)
B = (BX % Q, BY % Q, 1, (BX * BY) % Q)


def _point_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % Q
    b = ((y1 + x1) * (y2 + x2)) % Q
    c = (2 * D * t1 * t2) % Q
    d = (2 * z1 * z2) % Q
    e = (b - a) % Q
    f = (d - c) % Q
    g = (d + c) % Q
    h = (b + a) % Q
    return ((e * f) % Q, (g * h) % Q, (f * g) % Q, (e * h) % Q)


def _scalar_mult(s: int, pt: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    res = (0, 1, 1, 0)
    cur = pt
    k = s
    while k > 0:
        if k & 1:
            res = _point_add(res, cur)
        cur = _point_add(cur, cur)
        k >>= 1
    return res


def _encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    zi = _inv(z)
    xp = (x * zi) % Q
    yp = (y * zi) % Q
    enc = yp | ((xp & 1) << 255)
    return enc.to_bytes(32, "little")


def _decode_point(raw: bytes) -> tuple[int, int, int, int]:
    if len(raw) != 32:
        raise ValueError("Ed25519 point must be 32 bytes")
    val = int.from_bytes(raw, "little")
    y = val & ((1 << 255) - 1)
    sign = (val >> 255) & 1
    if y >= Q:
        raise ValueError("Non-canonical y coordinate")
    xx = (y * y - 1) * _inv(D * y * y + 1) % Q
    x = pow(xx, (Q + 3) // 8, Q)
    if (x * x - xx) % Q != 0:
        x = (x * I_CONST) % Q
    if (x * x - xx) % Q != 0:
        raise ValueError("Point not on Ed25519 curve")
    if x == 0 and sign == 1:
        raise ValueError("Invalid negative zero x")
    if (x & 1) != sign:
        x = Q - x
    return (x, y, 1, (x * y) % Q)


def public_key_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = bytearray(_sha512(seed))
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    return _encode_point(_scalar_mult(a, B))


def sign(seed: bytes, message: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = bytearray(_sha512(seed))
    h[0] &= 248
    h[31] &= 127
    h[31] |= 64
    a = int.from_bytes(h[:32], "little")
    prefix = bytes(h[32:])
    pub = _encode_point(_scalar_mult(a, B))
    r = int.from_bytes(_sha512(prefix + message), "little") % L
    r_enc = _encode_point(_scalar_mult(r, B))
    k = int.from_bytes(_sha512(r_enc + pub + message), "little") % L
    s = (r + k * a) % L
    return r_enc + s.to_bytes(32, "little")


def verify(pub: bytes, message: bytes, signature: bytes) -> bool:
    if len(pub) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _decode_point(pub)
        r_enc = signature[:32]
        r_pt = _decode_point(r_enc)
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= L:
        return False
    k = int.from_bytes(_sha512(r_enc + pub + message), "little") % L
    lhs = _scalar_mult(s, B)
    rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
    return _encode_point(lhs) == _encode_point(rhs)


def self_test() -> None:
    # RFC 8032 Section 7.1 Test Vectors 1, 2, 3
    vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    for idx, (sk_hex, pk_hex, msg_hex, sig_hex) in enumerate(vectors, 1):
        sk = bytes.fromhex(sk_hex)
        pk = bytes.fromhex(pk_hex)
        msg = bytes.fromhex(msg_hex)
        sig = bytes.fromhex(sig_hex)
        got_pk = public_key_from_seed(sk)
        if got_pk != pk:
            raise AssertionError(f"RFC8032 vector {idx} pubkey mismatch")
        got_sig = sign(sk, msg)
        if got_sig != sig:
            raise AssertionError(f"RFC8032 vector {idx} sig mismatch")
        if not verify(pk, msg, sig):
            raise AssertionError(f"RFC8032 vector {idx} verify failed")
        bad_sig = bytes([sig[0] ^ 1]) + sig[1:]
        if verify(pk, msg, bad_sig):
            raise AssertionError(f"RFC8032 vector {idx} 1-bit tamper accepted")


if __name__ == "__main__":
    self_test()
    print("ED25519_PURE_SELF_TEST PASS: RFC-8032 vectors 1..3 + 1-bit tamper rejection verified")
    sys.exit(0)
