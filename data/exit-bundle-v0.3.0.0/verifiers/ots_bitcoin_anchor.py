#!/usr/bin/env python3
"""Air-Gapped OpenTimestamps v1 (.ots) + 80-Byte Bitcoin Block-Header PoW Verifier (Testied v0.3.0.0).

Pure Python 3 standard library — ZERO network access required at verification time.
Independently verifies that a target file/digest was committed into a real Bitcoin mainnet
block's Merkle tree AND that the 80-byte Bitcoin block header satisfies cryptographic
Proof-of-Work (`SHA256d(header_80b) <= compact_bits_target`), providing PKI-independent
long-term time anchoring alongside RFC 3161 X.509 Dual-TSA (`INV-28`).
"""
from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
OTS_TAG_PENDING = bytes.fromhex("83dfe30d2ef90c8e")
OTS_TAG_BITCOIN = bytes.fromhex("0588960d73d71901")


class OtsVerificationError(ValueError):
    """Fail-closed OpenTimestamps binary parsing or Bitcoin PoW verification error."""


def _varuint_decode(buf: bytes, pos: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise OtsVerificationError("VARUINT_TRUNCATED")
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
        if shift > 63:
            raise OtsVerificationError("VARUINT_OVERFLOW")


def _parse_op_tree(
    buf: bytes,
    pos: int,
    msg: bytes,
    out: List[Dict[str, Any]],
    depth: int,
    budget: List[int],
) -> int:
    if depth > 256:
        raise OtsVerificationError("OTS_TREE_MAX_DEPTH_EXCEEDED")
    while True:
        if budget[0] <= 0:
            raise OtsVerificationError("OTS_TREE_NODE_BUDGET_EXCEEDED")
        budget[0] -= 1
        if pos >= len(buf):
            raise OtsVerificationError("OTS_UNEXPECTED_EOF")
        tag = buf[pos]
        pos += 1

        if tag == 0xFF:
            # Fork: parse one branch, then continue parsing sibling branch with same `msg`
            pos = _parse_op_tree(buf, pos, msg, out, depth + 1, budget)
            continue

        if tag == 0x00:
            # Attestation leaf
            if pos + 8 > len(buf):
                raise OtsVerificationError("OTS_ATTESTATION_TAG_TRUNCATED")
            att_tag = buf[pos : pos + 8]
            pos += 8
            payload_len, pos = _varuint_decode(buf, pos)
            if pos + payload_len > len(buf):
                raise OtsVerificationError("OTS_ATTESTATION_PAYLOAD_TRUNCATED")
            payload = buf[pos : pos + payload_len]
            pos += payload_len

            if att_tag == OTS_TAG_BITCOIN:
                height, p_end = _varuint_decode(payload, 0)
                if p_end != len(payload):
                    raise OtsVerificationError("OTS_BITCOIN_HEIGHT_TRAILING_BYTES")
                out.append({
                    "type": "bitcoin",
                    "height": height,
                    "merkle_root_le_hex": msg.hex(),
                    "merkle_root_be_hex": msg[::-1].hex(),
                })
            elif att_tag == OTS_TAG_PENDING:
                uri_len, u_pos = _varuint_decode(payload, 0)
                uri = payload[u_pos : u_pos + uri_len].decode("utf-8", errors="replace")
                out.append({
                    "type": "pending",
                    "calendar_uri": uri,
                    "commitment_hex": msg.hex(),
                })
            else:
                out.append({
                    "type": "unknown",
                    "tag_hex": att_tag.hex(),
                    "commitment_hex": msg.hex(),
                })
            return pos

        # Unary / binary operations
        if tag == 0x08:  # SHA-256
            msg = hashlib.sha256(msg).digest()
        elif tag == 0x02:  # SHA-1
            msg = hashlib.sha1(msg).digest()  # noqa: S324 (required by OTS binary spec)
        elif tag == 0x03:  # RIPEMD-160
            h = hashlib.new("ripemd160")
            h.update(msg)
            msg = h.digest()
        elif tag == 0xF0:  # APPEND
            n, pos = _varuint_decode(buf, pos)
            if pos + n > len(buf):
                raise OtsVerificationError("OTS_APPEND_TRUNCATED")
            msg = msg + buf[pos : pos + n]
            pos += n
        elif tag == 0xF1:  # PREPEND
            n, pos = _varuint_decode(buf, pos)
            if pos + n > len(buf):
                raise OtsVerificationError("OTS_PREPEND_TRUNCATED")
            msg = buf[pos : pos + n] + msg
            pos += n
        elif tag == 0xF2:  # REVERSE
            msg = msg[::-1]
        elif tag == 0xF3:  # HEXLIFY
            msg = msg.hex().encode("ascii")
        else:
            raise OtsVerificationError(f"UNSUPPORTED_OTS_OP:0x{tag:02x}")


def parse_ots_proof(ots_bytes: bytes) -> Tuple[bytes, List[Dict[str, Any]]]:
    """Parse OpenTimestamps v1 binary proof into `(file_digest_sha256_32b, attestations)`."""
    if not ots_bytes or len(ots_bytes) < len(OTS_MAGIC) + 35:
        raise OtsVerificationError("OTS_PROOF_TOO_SHORT")
    if not ots_bytes.startswith(OTS_MAGIC):
        raise OtsVerificationError("OTS_MAGIC_HEADER_MISMATCH")
    pos = len(OTS_MAGIC)
    ver, pos = _varuint_decode(ots_bytes, pos)
    if ver != 1:
        raise OtsVerificationError(f"UNSUPPORTED_OTS_VERSION:{ver}")
    if pos >= len(ots_bytes) or ots_bytes[pos] != 0x08:
        raise OtsVerificationError("OTS_FILE_HASH_MUST_BE_SHA256")
    pos += 1
    if pos + 32 > len(ots_bytes):
        raise OtsVerificationError("OTS_FILE_DIGEST_TRUNCATED")
    file_digest = ots_bytes[pos : pos + 32]
    pos += 32

    attestations: List[Dict[str, Any]] = []
    end_pos = _parse_op_tree(ots_bytes, pos, file_digest, attestations, 0, [4096])
    if end_pos != len(ots_bytes):
        raise OtsVerificationError("OTS_TRAILING_BYTES")
    if not attestations:
        raise OtsVerificationError("OTS_EMPTY_ATTESTATIONS")
    return file_digest, attestations


def expand_compact_bits_target(bits: int) -> int:
    """Expand Bitcoin 32-bit compact `nBits` field into 256-bit PoW target integer."""
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    if (bits & 0x00800000) != 0 or mantissa == 0:
        raise OtsVerificationError("INVALID_COMPACT_BITS_TARGET")
    if exponent <= 3:
        return mantissa >> (8 * (3 - exponent))
    return mantissa << (8 * (exponent - 3))


def verify_bitcoin_header_pow(
    header_hex: str,
    *,
    expected_block_hash: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify an 80-byte raw Bitcoin block header offline (SHA256d PoW <= compact nBits target)."""
    try:
        raw = bytes.fromhex(header_hex.strip())
    except ValueError as exc:
        raise OtsVerificationError("INVALID_HEADER_HEX") from exc
    if len(raw) != 80:
        raise OtsVerificationError(f"BITCOIN_HEADER_MUST_BE_80_BYTES:{len(raw)}")

    version, = struct.unpack_from("<I", raw, 0)
    prev_block_be = raw[4:36][::-1].hex()
    merkle_root_le = raw[36:68]
    merkle_root_be = merkle_root_le[::-1].hex()
    timestamp, bits, nonce = struct.unpack_from("<III", raw, 68)

    hash_le = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
    hash_be = hash_le[::-1].hex()
    hash_int = int.from_bytes(hash_le, "little")
    target = expand_compact_bits_target(bits)
    pow_valid = hash_int <= target

    if not pow_valid:
        raise OtsVerificationError(f"BITCOIN_POW_FAILED:hash={hash_be}")
    if expected_block_hash is not None and hash_be != expected_block_hash.lower():
        raise OtsVerificationError(f"BITCOIN_BLOCK_HASH_MISMATCH:expected={expected_block_hash},got={hash_be}")

    return {
        "valid": True,
        "version": version,
        "block_hash": hash_be,
        "prev_block_hash": prev_block_be,
        "merkle_root_be": merkle_root_be,
        "merkle_root_le_hex": merkle_root_le.hex(),
        "timestamp_utc_unix": timestamp,
        "bits_hex": f"0x{bits:08x}",
        "nonce": nonce,
        "pow_valid": True,
    }


def verify_ots_offline(
    *,
    target_bytes: bytes,
    ots_bytes: bytes,
    pinned_headers_by_height: Dict[int, Dict[str, Any]],
) -> Dict[str, Any]:
    """Verify an OpenTimestamps v1 proof offline against target bytes and pinned 80-byte Bitcoin headers."""
    errors: List[str] = []
    target_sha256 = hashlib.sha256(target_bytes).digest()

    try:
        ots_digest, attestations = parse_ots_proof(ots_bytes)
    except OtsVerificationError as exc:
        return {
            "valid": False,
            "schema": "testied-ots-bitcoin-verification/v1",
            "errors": [str(exc)],
            "verdict_tiers": {
                "INTEGRITY_VALID": False,
                "TRUST_VALIDATED": "FAILED",
                "POLICY_SATISFIED": "FAILED",
                "EVIDENCE_INCOMPLETE": True,
            },
        }

    if ots_digest != target_sha256:
        errors.append(f"ots_target_digest_mismatch:expected={target_sha256.hex()},got={ots_digest.hex()}")

    verified_blocks: List[Dict[str, Any]] = []
    btc_atts = [a for a in attestations if a["type"] == "bitcoin"]
    pending_atts = [a for a in attestations if a["type"] == "pending"]

    if not btc_atts:
        errors.append("no_finalized_bitcoin_attestation_in_ots")

    for att in btc_atts:
        height = int(att["height"])
        hdr_rec = pinned_headers_by_height.get(height)
        if hdr_rec is None:
            errors.append(f"missing_pinned_bitcoin_header_for_height:{height}")
            continue
        try:
            hdr_ver = verify_bitcoin_header_pow(
                str(hdr_rec["header_hex"]),
                expected_block_hash=hdr_rec.get("hash"),
            )
        except OtsVerificationError as exc:
            errors.append(f"bitcoin_header_pow_invalid:{height}:{exc}")
            continue

        if hdr_ver["merkle_root_le_hex"] != att["merkle_root_le_hex"]:
            errors.append(
                f"bitcoin_merkle_root_mismatch:height={height}:"
                f"header={hdr_ver['merkle_root_be']}:ots={att['merkle_root_be_hex']}"
            )
            continue

        verified_blocks.append({
            "height": height,
            "block_hash": hdr_ver["block_hash"],
            "merkle_root": hdr_ver["merkle_root_be"],
            "block_timestamp_unix": hdr_ver["timestamp_utc_unix"],
            "pow_valid": True,
        })

    ok = len(errors) == 0 and len(verified_blocks) >= 1
    return {
        "valid": ok,
        "schema": "testied-ots-bitcoin-verification/v1",
        "target_sha256": target_sha256.hex(),
        "verified_bitcoin_blocks": verified_blocks,
        "pending_calendar_count": len(pending_atts),
        "verdict_tiers": {
            "INTEGRITY_VALID": ok,
            "TRUST_VALIDATED": "AIR_GAPPED_BITCOIN_POW_MERKLE_VERIFIED" if ok else "FAILED",
            "POLICY_SATISFIED": "DUAL_TIME_ANCHOR_PKI_INDEPENDENT" if ok else "FAILED",
            "EVIDENCE_INCOMPLETE": not ok,
        },
        "errors": errors,
    }


def load_pinned_headers_json(path: Path) -> Dict[int, Dict[str, Any]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    blocks = doc.get("blocks") or {}
    return {int(k): v for k, v in blocks.items()}
