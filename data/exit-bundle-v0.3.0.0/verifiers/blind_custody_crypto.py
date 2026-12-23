#!/usr/bin/env python3
"""Testied v0.2.0 Zero-Knowledge Blind Custody Cryptography Engine.

Implements:
  1. Post-Quantum Hybrid Key Encapsulation (`X25519 + ML-KEM-768`, NIST FIPS 203 via native OpenSSL 4.x)
     bound via RFC 5869 HKDF-SHA384 over both recipient SPKI SHA-384 fingerprints.
  2. Streaming Chunked `AES-256-GCM` (default 4 MiB chunks) with per-chunk AAD binding
     (`po_id`, `chunk_index`, `chunk_count`, `is_final`) and SHA-384 chunk Merkle root.
  3. Verifiable `GF(256)` Shamir Secret Sharing (`k-of-n`, default `2-of-3`) enforcing
     `custodian_held_shares < threshold_k` (default `0`) so Testied mathematically cannot
     decrypt escrowed clinical envelopes (`No-View` / HHS OCR NIST SP 800-111 Safe Harbor).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEM_SUITE = "X25519-ML-KEM-768-HKDF-SHA384-V1"
AEAD_ALGO = "AES-256-GCM-CHUNKED-4MIB"
SHAMIR_SCHEME = "SHAMIR-GF256-VERIFIABLE-V1"
DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024  # 4 MiB

KEM_INFO_PREFIX = b"TESTIED-BLIND-CUSTODY-KEM-V1\x00"
CHUNK_AAD_PREFIX = b"TESTIED-CHUNK-V1\x00"
CHUNK_LEAF_PREFIX = b"\x00TESTIED-CHUNK-LEAF-V1\x00"
CHUNK_NODE_PREFIX = b"\x01TESTIED-CHUNK-NODE-V1\x00"
SHARE_COMMIT_PREFIX = b"TESTIED-SHARE-V1\x00"


class BlindCustodyCryptoError(ValueError):
    """Fail-closed cryptographic error for blind custody envelopes."""


def _run_openssl(args: List[str]) -> subprocess.CompletedProcess:
    proc = subprocess.run(["openssl"] + args, capture_output=True, timeout=30)
    if proc.returncode != 0:
        raise BlindCustodyCryptoError(
            f"openssl {' '.join(args)} failed: {proc.stderr.decode('utf-8', 'replace').strip()}"
        )
    return proc


def _spki_sha384_from_pem(pub_pem: str) -> str:
    with tempfile.TemporaryDirectory() as td:
        p_in = Path(td) / "pub.pem"
        p_der = Path(td) / "pub.der"
        p_in.write_text(pub_pem, encoding="utf-8")
        _run_openssl(["pkey", "-pubin", "-in", str(p_in), "-outform", "DER", "-out", str(p_der)])
        return hashlib.sha384(p_der.read_bytes()).hexdigest()


def generate_recipient_kem_keypair() -> Dict[str, Any]:
    """Generate a hybrid X25519 + ML-KEM-768 recipient keypair (held strictly by partner hospital HSM)."""
    x_priv = X25519PrivateKey.generate()
    x_priv_pem = x_priv.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    x_pub_pem = x_priv.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        ml_priv_p = t / "mlkem768.key"
        ml_pub_p = t / "mlkem768.pub"
        _run_openssl(["genpkey", "-algorithm", "ML-KEM-768", "-out", str(ml_priv_p)])
        _run_openssl(["pkey", "-in", str(ml_priv_p), "-pubout", "-out", str(ml_pub_p)])
        ml_priv_pem = ml_priv_p.read_text(encoding="ascii")
        ml_pub_pem = ml_pub_p.read_text(encoding="ascii")

    return {
        "kem_suite": KEM_SUITE,
        "x25519": {
            "private_key_pem": x_priv_pem,
            "public_key_pem": x_pub_pem,
            "spki_sha384": _spki_sha384_from_pem(x_pub_pem),
        },
        "ml_kem_768": {
            "private_key_pem": ml_priv_pem,
            "public_key_pem": ml_pub_pem,
            "spki_sha384": _spki_sha384_from_pem(ml_pub_pem),
        },
    }


def _derive_hybrid_kek(
    ss_x25519: bytes,
    ss_mlkem768: bytes,
    envelope_nonce: bytes,
    x25519_spki_sha384: str,
    mlkem768_spki_sha384: str,
) -> bytes:
    info = (
        KEM_INFO_PREFIX
        + bytes.fromhex(x25519_spki_sha384)
        + bytes.fromhex(mlkem768_spki_sha384)
    )
    hkdf = HKDF(
        algorithm=hashes.SHA384(),
        length=32,
        salt=envelope_nonce,
        info=info,
    )
    return hkdf.derive(ss_x25519 + ss_mlkem768)


def hybrid_kem_wrap_dek(
    dek: bytes,
    *,
    x25519_pub_pem: str,
    mlkem768_pub_pem: str,
    po_id: str,
) -> Dict[str, Any]:
    """Encapsulate a 32-byte DEK under X25519 + ML-KEM-768 hybrid KEM."""
    if len(dek) != 32:
        raise BlindCustodyCryptoError("DEK must be exactly 32 bytes")

    x_spki = _spki_sha384_from_pem(x25519_pub_pem)
    ml_spki = _spki_sha384_from_pem(mlkem768_pub_pem)
    envelope_nonce = secrets.token_bytes(32)

    # 1. Classical X25519 ephemeral ECDH
    recip_x = serialization.load_pem_public_key(x25519_pub_pem.encode("ascii"))
    if not isinstance(recip_x, X25519PublicKey):
        raise BlindCustodyCryptoError("Expected X25519 public key")
    eph_x = X25519PrivateKey.generate()
    ss_x = eph_x.exchange(recip_x)
    eph_x_pub_raw = eph_x.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    # 2. Post-Quantum ML-KEM-768 encapsulation via native OpenSSL 4.x
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        pub_p = t / "ml_pub.pem"
        ct_p = t / "ml_ct.bin"
        ss_p = t / "ml_ss.bin"
        pub_p.write_text(mlkem768_pub_pem, encoding="ascii")
        _run_openssl([
            "pkeyutl", "-encap", "-pubin", "-inkey", str(pub_p),
            "-out", str(ct_p), "-secret", str(ss_p),
        ])
        ml_ct = ct_p.read_bytes()
        ss_ml = ss_p.read_bytes()

    kek = _derive_hybrid_kek(ss_x, ss_ml, envelope_nonce, x_spki, ml_spki)
    wrap_nonce = hashlib.sha384(b"WRAP-NONCE\x00" + envelope_nonce + po_id.encode("utf-8")).digest()[:12]
    wrap_aad = KEM_INFO_PREFIX + po_id.encode("utf-8") + bytes.fromhex(x_spki) + bytes.fromhex(ml_spki)
    wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad)

    return {
        "kem_suite": KEM_SUITE,
        "envelope_nonce_b64": base64.b64encode(envelope_nonce).decode("ascii"),
        "recipient_x25519_spki_sha384": x_spki,
        "recipient_mlkem768_spki_sha384": ml_spki,
        "x25519_ephemeral_pub_b64": base64.b64encode(eph_x_pub_raw).decode("ascii"),
        "mlkem768_ciphertext_b64": base64.b64encode(ml_ct).decode("ascii"),
        "wrapped_dek_aes256gcm_b64": base64.b64encode(wrapped_dek).decode("ascii"),
    }


def hybrid_kem_unwrap_dek(
    kem_block: Dict[str, Any],
    *,
    x25519_priv_pem: str,
    mlkem768_priv_pem: str,
    po_id: str,
) -> bytes:
    """Decapsulate hybrid X25519 + ML-KEM-768 KEM and unwrap the 32-byte DEK."""
    if kem_block.get("kem_suite") != KEM_SUITE:
        raise BlindCustodyCryptoError(f"Unsupported kem_suite: {kem_block.get('kem_suite')}")

    x_priv = serialization.load_pem_private_key(x25519_priv_pem.encode("ascii"), password=None)
    if not isinstance(x_priv, X25519PrivateKey):
        raise BlindCustodyCryptoError("Expected X25519 private key")
    x_pub_pem = x_priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    x_spki = _spki_sha384_from_pem(x_pub_pem)
    if x_spki != kem_block.get("recipient_x25519_spki_sha384"):
        raise BlindCustodyCryptoError("X25519 recipient SPKI fingerprint mismatch")

    eph_x_pub = X25519PublicKey.from_public_bytes(base64.b64decode(kem_block["x25519_ephemeral_pub_b64"]))
    ss_x = x_priv.exchange(eph_x_pub)

    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        priv_p = t / "ml_priv.pem"
        pub_p = t / "ml_pub.pem"
        ct_p = t / "ml_ct.bin"
        ss_p = t / "ml_ss.bin"
        priv_p.write_text(mlkem768_priv_pem, encoding="ascii")
        _run_openssl(["pkey", "-in", str(priv_p), "-pubout", "-out", str(pub_p)])
        ml_spki = _spki_sha384_from_pem(pub_p.read_text(encoding="ascii"))
        if ml_spki != kem_block.get("recipient_mlkem768_spki_sha384"):
            raise BlindCustodyCryptoError("ML-KEM-768 recipient SPKI fingerprint mismatch")
        ct_p.write_bytes(base64.b64decode(kem_block["mlkem768_ciphertext_b64"]))
        _run_openssl([
            "pkeyutl", "-decap", "-inkey", str(priv_p),
            "-in", str(ct_p), "-secret", str(ss_p),
        ])
        ss_ml = ss_p.read_bytes()

    envelope_nonce = base64.b64decode(kem_block["envelope_nonce_b64"])
    kek = _derive_hybrid_kek(ss_x, ss_ml, envelope_nonce, x_spki, ml_spki)
    wrap_nonce = hashlib.sha384(b"WRAP-NONCE\x00" + envelope_nonce + po_id.encode("utf-8")).digest()[:12]
    wrap_aad = KEM_INFO_PREFIX + po_id.encode("utf-8") + bytes.fromhex(x_spki) + bytes.fromhex(ml_spki)
    wrapped_dek = base64.b64decode(kem_block["wrapped_dek_aes256gcm_b64"])
    try:
        return AESGCM(kek).decrypt(wrap_nonce, wrapped_dek, wrap_aad)
    except Exception as exc:
        raise BlindCustodyCryptoError(f"DEK unwrap failed (tampered KEM or wrong key): {exc}") from exc


# ---------------------------------------------------------------------------
# Streaming Chunked AES-256-GCM + SHA-384 Chunk Merkle Root
# ---------------------------------------------------------------------------

def _sha384_merkle_root(leaves: List[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha384(b"").digest()
    if n == 1:
        return leaves[0]
    k = 1
    while (k << 1) < n:
        k <<= 1
    left = _sha384_merkle_root(leaves[:k])
    right = _sha384_merkle_root(leaves[k:])
    return hashlib.sha384(CHUNK_NODE_PREFIX + left + right).digest()


def _chunk_nonce(base_nonce_12b: bytes, chunk_index: int) -> bytes:
    return hashlib.sha256(base_nonce_12b + struct.pack(">I", chunk_index)).digest()[:12]


def _chunk_aad(po_id: str, chunk_index: int, chunk_count: int, is_final: bool) -> bytes:
    return CHUNK_AAD_PREFIX + po_id.encode("utf-8") + struct.pack(">II?", chunk_index, chunk_count, is_final)


def encrypt_chunked_payload(
    plaintext: bytes,
    *,
    dek: bytes,
    po_id: str,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> Tuple[bytes, Dict[str, Any]]:
    """Encrypt arbitrary-size clinical payload into length-framed AES-256-GCM chunks."""
    if len(dek) != 32:
        raise BlindCustodyCryptoError("DEK must be 32 bytes")
    if chunk_size <= 0:
        raise BlindCustodyCryptoError("chunk_size must be positive")

    base_nonce = secrets.token_bytes(12)
    slices = [plaintext[i:i + chunk_size] for i in range(0, len(plaintext), chunk_size)] or [b""]
    chunk_count = len(slices)
    aes = AESGCM(dek)

    framed = bytearray()
    # Frame header: magic(8) + chunk_count(4) + base_nonce(12)
    framed.extend(b"TSTENC01")
    framed.extend(struct.pack(">I", chunk_count))
    framed.extend(base_nonce)

    leaves: List[bytes] = []
    for idx, pt_chunk in enumerate(slices):
        is_final = idx == chunk_count - 1
        ct_chunk = aes.encrypt(
            _chunk_nonce(base_nonce, idx),
            pt_chunk,
            _chunk_aad(po_id, idx, chunk_count, is_final),
        )
        framed.extend(struct.pack(">I", len(ct_chunk)))
        framed.extend(ct_chunk)
        leaves.append(hashlib.sha384(CHUNK_LEAF_PREFIX + struct.pack(">I", idx) + ct_chunk).digest())

    ct_bytes = bytes(framed)
    meta = {
        "aead_algorithm": AEAD_ALGO,
        "chunk_size_bytes": chunk_size,
        "chunk_count": chunk_count,
        "chunk_merkle_root_sha384": _sha384_merkle_root(leaves).hex(),
        "ciphertext_total_bytes": len(ct_bytes),
        "ciphertext_sha384": hashlib.sha384(ct_bytes).hexdigest(),
    }
    return ct_bytes, meta


def verify_ciphertext_framing_blind(ct_bytes: bytes, expected_meta: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Zero-knowledge verification of ciphertext framing, SHA-384, and chunk Merkle root WITHOUT DEK."""
    errors: List[str] = []
    if len(ct_bytes) < 24 or ct_bytes[:8] != b"TSTENC01":
        return False, ["invalid_ciphertext_magic_header"]
    if len(ct_bytes) != expected_meta.get("ciphertext_total_bytes"):
        errors.append("ciphertext_total_bytes_mismatch")
    actual_sha384 = hashlib.sha384(ct_bytes).hexdigest()
    if actual_sha384 != expected_meta.get("ciphertext_sha384"):
        errors.append("ciphertext_sha384_mismatch")

    chunk_count = struct.unpack(">I", ct_bytes[8:12])[0]
    if chunk_count != expected_meta.get("chunk_count"):
        errors.append(f"chunk_count_mismatch:{chunk_count}!={expected_meta.get('chunk_count')}")
    pos = 24
    leaves: List[bytes] = []
    for idx in range(chunk_count):
        if pos + 4 > len(ct_bytes):
            errors.append(f"truncated_chunk_length_at:{idx}")
            break
        clen = struct.unpack(">I", ct_bytes[pos:pos + 4])[0]
        pos += 4
        if pos + clen > len(ct_bytes):
            errors.append(f"truncated_chunk_body_at:{idx}")
            break
        ct_chunk = ct_bytes[pos:pos + clen]
        pos += clen
        leaves.append(hashlib.sha384(CHUNK_LEAF_PREFIX + struct.pack(">I", idx) + ct_chunk).digest())
    if pos != len(ct_bytes):
        errors.append("trailing_bytes_after_final_chunk")
    if len(leaves) == chunk_count:
        root_hex = _sha384_merkle_root(leaves).hex()
        if root_hex != expected_meta.get("chunk_merkle_root_sha384"):
            errors.append("chunk_merkle_root_sha384_mismatch")
    return len(errors) == 0, errors


def decrypt_chunked_payload(ct_bytes: bytes, *, dek: bytes, po_id: str) -> bytes:
    """Decrypt length-framed AES-256-GCM chunks, failing closed on reorder/truncation/bitflip."""
    if len(ct_bytes) < 24 or ct_bytes[:8] != b"TSTENC01":
        raise BlindCustodyCryptoError("Invalid ciphertext frame header")
    chunk_count = struct.unpack(">I", ct_bytes[8:12])[0]
    base_nonce = ct_bytes[12:24]
    aes = AESGCM(dek)
    pos = 24
    out = bytearray()
    for idx in range(chunk_count):
        if pos + 4 > len(ct_bytes):
            raise BlindCustodyCryptoError(f"Truncated chunk length at {idx}")
        clen = struct.unpack(">I", ct_bytes[pos:pos + 4])[0]
        pos += 4
        if pos + clen > len(ct_bytes):
            raise BlindCustodyCryptoError(f"Truncated chunk body at {idx}")
        ct_chunk = ct_bytes[pos:pos + clen]
        pos += clen
        is_final = idx == chunk_count - 1
        try:
            pt = aes.decrypt(
                _chunk_nonce(base_nonce, idx),
                ct_chunk,
                _chunk_aad(po_id, idx, chunk_count, is_final),
            )
        except Exception as exc:
            raise BlindCustodyCryptoError(f"AEAD chunk {idx} authentication failed: {exc}") from exc
        out.extend(pt)
    if pos != len(ct_bytes):
        raise BlindCustodyCryptoError("Trailing unauthenticated bytes after final chunk")
    return bytes(out)


# ---------------------------------------------------------------------------
# Verifiable GF(256) Shamir Secret Sharing (k-of-n Threshold Escrow)
# ---------------------------------------------------------------------------

def _gf256_mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def _gf256_pow(a: int, e: int) -> int:
    res = 1
    base = a
    while e > 0:
        if e & 1:
            res = _gf256_mul(res, base)
        base = _gf256_mul(base, base)
        e >>= 1
    return res


def _gf256_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("GF(256) inverse of 0")
    return _gf256_pow(a, 254)


def _eval_poly(coeffs: Sequence[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = _gf256_mul(acc, x) ^ c
    return acc


def share_commitment_sha384(share_index: int, share_bytes: bytes) -> str:
    return hashlib.sha384(SHARE_COMMIT_PREFIX + bytes([share_index]) + share_bytes).hexdigest()


def shamir_split_secret(
    secret: bytes,
    *,
    threshold_k: int = 2,
    total_shares_n: int = 3,
    holder_roles: Optional[List[str]] = None,
    custodian_held_shares: int = 0,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Split a secret (e.g. 32-byte DEK) into k-of-n verifiable shares over GF(256)."""
    if not (2 <= threshold_k <= total_shares_n <= 255):
        raise BlindCustodyCryptoError(f"Invalid threshold parameters: k={threshold_k}, n={total_shares_n}")
    if custodian_held_shares >= threshold_k or custodian_held_shares < 0:
        raise BlindCustodyCryptoError(
            f"INV-19 VIOLATION: custodian_held_shares ({custodian_held_shares}) must be < threshold_k ({threshold_k})"
        )
    if holder_roles is None:
        default_roles = ["HOSPITAL_PRIMARY_HSM", "HOSPITAL_DR_HSM", "INDEPENDENT_FIDUCIARY_ESCROW"]
        holder_roles = [default_roles[i] if i < len(default_roles) else f"ESCROW_HOLDER_{i+1}" for i in range(total_shares_n)]
    if len(holder_roles) != total_shares_n:
        raise BlindCustodyCryptoError("holder_roles length must equal total_shares_n")

    raw_shares = [bytearray(len(secret)) for _ in range(total_shares_n)]
    for b_idx, byte_val in enumerate(secret):
        coeffs = [byte_val] + [secrets.randbelow(256) for _ in range(threshold_k - 1)]
        for s_idx in range(total_shares_n):
            raw_shares[s_idx][b_idx] = _eval_poly(coeffs, s_idx + 1)

    shares: List[Dict[str, Any]] = []
    public_holders: List[Dict[str, Any]] = []
    for s_idx in range(total_shares_n):
        idx = s_idx + 1
        s_bytes = bytes(raw_shares[s_idx])
        commit = share_commitment_sha384(idx, s_bytes)
        shares.append({
            "share_index": idx,
            "holder_role": holder_roles[s_idx],
            "share_b64": base64.b64encode(s_bytes).decode("ascii"),
            "share_commitment_sha384": commit,
        })
        public_holders.append({
            "share_index": idx,
            "holder_role": holder_roles[s_idx],
            "share_commitment_sha384": commit,
        })

    policy = {
        "scheme": SHAMIR_SCHEME,
        "threshold_k": threshold_k,
        "total_shares_n": total_shares_n,
        "custodian_held_shares": custodian_held_shares,
        "share_holders": public_holders,
    }
    return shares, policy


def shamir_recover_secret(
    shares: Sequence[Dict[str, Any]],
    *,
    threshold_policy: Dict[str, Any],
) -> bytes:
    """Verify share commitments and reconstruct secret via Lagrange interpolation at x=0 in GF(256)."""
    k = int(threshold_policy["threshold_k"])
    if len(shares) < k:
        raise BlindCustodyCryptoError(f"Insufficient shares: got {len(shares)}, need {k}")

    expected_commits = {
        int(h["share_index"]): h["share_commitment_sha384"]
        for h in threshold_policy.get("share_holders") or []
    }
    used: List[Tuple[int, bytes]] = []
    seen = set()
    for sh in shares[:k]:
        idx = int(sh["share_index"])
        if idx in seen or not (1 <= idx <= 255):
            raise BlindCustodyCryptoError(f"Duplicate or invalid share_index: {idx}")
        seen.add(idx)
        raw = base64.b64decode(sh["share_b64"])
        actual_commit = share_commitment_sha384(idx, raw)
        if idx in expected_commits and actual_commit != expected_commits[idx]:
            raise BlindCustodyCryptoError(f"Share commitment mismatch for share_index={idx}")
        used.append((idx, raw))

    secret_len = len(used[0][1])
    if any(len(raw) != secret_len for _, raw in used):
        raise BlindCustodyCryptoError("Inconsistent share byte lengths")

    xs = [x for x, _ in used]
    out = bytearray(secret_len)
    for b_idx in range(secret_len):
        val = 0
        for i in range(k):
            xi, yi = xs[i], used[i][1][b_idx]
            num = 1
            den = 1
            for j in range(k):
                if i == j:
                    continue
                xj = xs[j]
                num = _gf256_mul(num, xj)         # 0 ^ xj = xj
                den = _gf256_mul(den, xi ^ xj)
            lagrange_i = _gf256_mul(num, _gf256_inv(den))
            val ^= _gf256_mul(yi, lagrange_i)
        out[b_idx] = val
    return bytes(out)
