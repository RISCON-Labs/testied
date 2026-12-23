#!/usr/bin/env python3
"""C2SP tlog-checkpoint / tlog-cosignature (cosignature/v1) 3-of-4 Witness Protocol
& <=60s Micro-Batch Checkpoint Scheduler for Testied Peer-to-Peer Co-Protocol.

Architecture:
- Partners participate as peer `tlog-witness` cosigners (NOT vendor/client).
- Each witness maintains monotonic state `(origin -> last_tree_size, last_root_hash)` and
  refuses equivocation (same size, different root) or rollback (smaller size).
- Quorum policy: 3-of-4 witness cosignatures required (`N=4, K=3`, proved safe under b<=1 in INV-06).
- Explicit honesty flag: local simulation runs declare
  `deployment_independence_status = "PROTOCOL_VERIFIED_SINGLE_OPERATOR_SIMULATION"` and
  NEVER claim real external institutional witness independence until >=3 separate
  organizations operate independent witness keys.
- <=60s micro-batch checkpoint SLA tracker explicitly tags `CHECKPOINT_SLA_EXCEEDED`
  whenever flush interval exceeds 60.0s (fail-transparent, never silently hidden).
"""
from __future__ import annotations

import base64
import hashlib
import json
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SCHEMA = "testied-c2sp-witness-checkpoint/v1"
PEER_RELATIONSHIP = "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT"
DEFAULT_SLA_SECONDS = 60.0


def ed25519_pubkey_bytes(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def c2sp_key_hash_v1(name: str, key_type: int, pubkey_bytes: bytes) -> bytes:
    """C2SP signed-note / tlog-cosignature 4-byte key hash: SHA-256(name + '\\n' + key_type_byte + pubkey)[:4]."""
    h = hashlib.sha256(name.encode("utf-8") + b"\n" + bytes([key_type]) + pubkey_bytes).digest()
    return h[:4]


def format_checkpoint_note_body(origin: str, tree_size: int, root_hash_bytes: bytes, extra_lines: Optional[List[str]] = None) -> str:
    """C2SP tlog-checkpoint body: origin\\ntree_size\\nbase64(root_hash)\\n[extra...]"""
    if "\n" in origin or not origin.strip():
        raise ValueError("INVALID_ORIGIN")
    if tree_size < 0:
        raise ValueError("NEGATIVE_TREE_SIZE")
    lines = [origin, str(tree_size), base64.b64encode(root_hash_bytes).decode("ascii")]
    if extra_lines:
        lines.extend(extra_lines)
    return "\n".join(lines) + "\n"


def cosignature_v1_signing_message(timestamp_sec: int, note_body: str) -> bytes:
    """C2SP tlog-cosignature/v1 message format:
    'cosignature/v1\\ntime <unix_sec>\\n' + note_body
    """
    if timestamp_sec < 0:
        raise ValueError("NEGATIVE_TIMESTAMP")
    return f"cosignature/v1\ntime {timestamp_sec}\n".encode("utf-8") + note_body.encode("utf-8")


# ---------------------------------------------------------------------------
# RFC 6962 §2.1 Merkle Tree Hash & §2.1.2 Consistency Proofs + C2SP Wire Format
# ---------------------------------------------------------------------------

def rfc6962_leaf_hash(leaf_bytes: bytes) -> bytes:
    """RFC 6962 §2.1: MTH({d(0)}) = SHA-256(0x00 || d(0))."""
    return hashlib.sha256(b"\x00" + leaf_bytes).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    """RFC 6962 §2.1: SHA-256(0x01 || left || right)."""
    if len(left) != 32 or len(right) != 32:
        raise ValueError("MERKLE_NODE_MUST_BE_32_BYTES")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        return 0
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def rfc6962_mth(leaf_hashes: List[bytes]) -> bytes:
    """Compute RFC 6962 Merkle Tree Hash over pre-hashed 32-byte leaves."""
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    return rfc6962_node_hash(rfc6962_mth(leaf_hashes[:k]), rfc6962_mth(leaf_hashes[k:]))


def _rfc6962_subproof(m: int, leaf_hashes: List[bytes], b: bool) -> List[bytes]:
    """RFC 6962 §2.1.2 SUBPROOF(m, D[n], b)."""
    n = len(leaf_hashes)
    if m == n:
        return [] if b else [rfc6962_mth(leaf_hashes)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        return _rfc6962_subproof(m, leaf_hashes[:k], b) + [rfc6962_mth(leaf_hashes[k:])]
    return _rfc6962_subproof(m - k, leaf_hashes[k:], False) + [rfc6962_mth(leaf_hashes[:k])]


def prove_rfc6962_consistency(leaf_hashes: List[bytes], old_size: int, new_size: int) -> List[bytes]:
    """Generate RFC 6962 §2.1.2 consistency proof from tree size `old_size` to `new_size`."""
    if old_size < 0 or new_size < old_size or new_size > len(leaf_hashes):
        raise ValueError("INVALID_CONSISTENCY_BOUNDS")
    if old_size == 0 or old_size == new_size:
        return []
    return _rfc6962_subproof(old_size, leaf_hashes[:new_size], True)


def verify_rfc6962_consistency(
    old_size: int,
    old_root: bytes,
    new_size: int,
    new_root: bytes,
    proof: List[bytes],
) -> bool:
    """Verify RFC 6962 §2.1.2 / C2SP tlog-witness consistency proof (fail-closed)."""
    if len(old_root) != 32 or len(new_root) != 32:
        return False
    if old_size < 0 or new_size < old_size or len(proof) > 63:
        return False
    if any(len(h) != 32 for h in proof):
        return False
    if old_size == 0:
        return len(proof) == 0
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root
    if not proof:
        return False

    # Standard RFC 6962 / Trillian / C2SP bit-decomposition consistency verification
    fn = old_size - 1
    sn = new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1

    # If old_size is an exact power of two, old_root is the first implicit node;
    # otherwise proof[0] is the starting subtree hash.
    idx = 0
    if (old_size & (old_size - 1)) == 0:
        fr = old_root
        sr = old_root
    else:
        fr = proof[0]
        sr = proof[0]
        idx = 1

    for p in proof[idx:]:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = rfc6962_node_hash(p, fr)
            sr = rfc6962_node_hash(p, sr)
            while fn > 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = rfc6962_node_hash(sr, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and fr == old_root and sr == new_root


def sign_log_checkpoint_note(
    origin: str,
    tree_size: int,
    root_hash_bytes: bytes,
    log_key_name: str,
    log_priv_key: Ed25519PrivateKey,
) -> str:
    """Create a C2SP signed-note checkpoint signed by the transparency log key (type 0x01)."""
    body = format_checkpoint_note_body(origin, tree_size, root_hash_bytes)
    pub = ed25519_pubkey_bytes(log_priv_key)
    kid = c2sp_key_hash_v1(log_key_name, 0x01, pub)
    sig = log_priv_key.sign(body.encode("utf-8"))
    sig_b64 = base64.b64encode(kid + sig).decode("ascii")
    return f"{body}\n\u2014 {log_key_name} {sig_b64}\n"


def log_vkey_string(log_key_name: str, log_pubkey_bytes: bytes) -> str:
    kid = c2sp_key_hash_v1(log_key_name, 0x01, log_pubkey_bytes)
    return f"{log_key_name}+{kid.hex()}+{base64.b64encode(bytes([0x01]) + log_pubkey_bytes).decode('ascii')}"


def parse_and_verify_checkpoint_note(
    note_text: str,
    trusted_logs: Dict[str, Tuple[str, bytes]],
) -> Tuple[str, int, bytes, str]:
    """Parse C2SP signed-note checkpoint and verify at least one trusted origin log signature."""
    if "\n\n" not in note_text:
        raise ValueError("MALFORMED_SIGNED_NOTE_NO_SEPARATOR")
    body_part, sig_part = note_text.split("\n\n", 1)
    note_body = body_part + "\n"
    body_lines = body_part.split("\n")
    if len(body_lines) < 3:
        raise ValueError("MALFORMED_CHECKPOINT_BODY")
    origin = body_lines[0]
    try:
        tree_size = int(body_lines[1])
    except ValueError as exc:
        raise ValueError("INVALID_CHECKPOINT_TREE_SIZE") from exc
    if tree_size < 0 or str(tree_size) != body_lines[1]:
        raise ValueError("NONCANONICAL_CHECKPOINT_TREE_SIZE")
    try:
        root_bytes = base64.b64decode(body_lines[2], validate=True)
    except Exception as exc:
        raise ValueError("INVALID_CHECKPOINT_ROOT_B64") from exc
    if len(root_bytes) != 32:
        raise ValueError("CHECKPOINT_ROOT_MUST_BE_32_BYTES")

    if origin not in trusted_logs:
        raise PermissionError(f"UNKNOWN_LOG_ORIGIN:{origin}")
    expected_name, expected_pub = trusted_logs[origin]
    expected_kid = c2sp_key_hash_v1(expected_name, 0x01, expected_pub)

    verified = False
    for raw_line in sig_part.splitlines():
        if not raw_line.startswith("\u2014 "):
            continue
        rest = raw_line[2:]
        parts = rest.split(" ", 1)
        if len(parts) != 2:
            continue
        signer_name, sig_b64 = parts
        if signer_name != expected_name:
            continue
        try:
            raw_sig = base64.b64decode(sig_b64, validate=True)
        except Exception:
            continue
        if len(raw_sig) != 68 or raw_sig[:4] != expected_kid:
            continue
        try:
            Ed25519PublicKey.from_public_bytes(expected_pub).verify(raw_sig[4:], note_body.encode("utf-8"))
            verified = True
            break
        except InvalidSignature:
            continue

    if not verified:
        raise PermissionError(f"INVALID_OR_MISSING_LOG_SIGNATURE:{origin}")
    return origin, tree_size, root_bytes, note_body


def format_c2sp_add_checkpoint_request(
    old_size: int,
    proof_hashes: List[bytes],
    signed_checkpoint_note: str,
) -> str:
    """Format standard c2sp.org/tlog-witness POST /add-checkpoint ASCII body."""
    if old_size < 0 or len(proof_hashes) > 63:
        raise ValueError("INVALID_C2SP_REQUEST_PARAMS")
    lines = [f"old {old_size}"]
    for h in proof_hashes:
        if len(h) != 32:
            raise ValueError("PROOF_HASH_MUST_BE_32_BYTES")
        lines.append(base64.b64encode(h).decode("ascii"))
    return "\n".join(lines) + "\n\n" + signed_checkpoint_note


def parse_c2sp_add_checkpoint_request(raw_text: str) -> Tuple[int, List[bytes], str]:
    """Parse standard c2sp.org/tlog-witness POST /add-checkpoint ASCII body."""
    if "\n\n" not in raw_text:
        raise ValueError("MALFORMED_C2SP_ADD_CHECKPOINT_BODY")
    header_part, note_part = raw_text.split("\n\n", 1)
    header_lines = header_part.split("\n")
    if not header_lines or not header_lines[0].startswith("old "):
        raise ValueError("MISSING_OLD_SIZE_LINE")
    old_str = header_lines[0][4:]
    if not old_str.isdigit() or (len(old_str) > 1 and old_str.startswith("0")):
        raise ValueError("NONCANONICAL_OLD_SIZE")
    old_size = int(old_str)
    proof_lines = header_lines[1:]
    if len(proof_lines) > 63:
        raise ValueError("CONSISTENCY_PROOF_EXCEEDS_63_HASHES")
    proof_hashes: List[bytes] = []
    for pl in proof_lines:
        try:
            hb = base64.b64decode(pl, validate=True)
        except Exception as exc:
            raise ValueError("INVALID_PROOF_HASH_B64") from exc
        if len(hb) != 32:
            raise ValueError("PROOF_HASH_MUST_BE_32_BYTES")
        proof_hashes.append(hb)
    return old_size, proof_hashes, note_part


def parse_cosignature_line(line: str) -> Dict[str, Any]:
    """Parse a c2sp.org/tlog-cosignature signature line (`— <name> <b64>`)."""
    s = line.strip()
    if not s.startswith("\u2014 "):
        raise ValueError("INVALID_COSIGNATURE_LINE_PREFIX")
    parts = s[2:].split(" ", 1)
    if len(parts) != 2:
        raise ValueError("INVALID_COSIGNATURE_LINE_FORMAT")
    name, b64_payload = parts
    raw = base64.b64decode(b64_payload, validate=True)
    if len(raw) != 76:
        raise ValueError("INVALID_COSIGNATURE_PAYLOAD_LEN")
    return {
        "witness_name": name,
        "key_id_hex": raw[:4].hex(),
        "timestamp_sec": struct.unpack(">Q", raw[4:12])[0],
        "cosignature_b64": b64_payload,
        "signature_line": s,
    }


@dataclass
class WitnessSlot:
    slot_id: str
    witness_name: str
    role: str  # e.g. RISCON_DRYLAB | PARTNER_HOSPITAL_SLOT | INDEPENDENT_OBSERVER_SLOT
    operator_org: str
    pubkey_bytes: bytes
    key_id_4b: bytes
    active: bool = True

    def vkey_string(self) -> str:
        # C2SP witness vkey format: <name>+<hex4>+<base64(0x04 || pubkey)>
        return f"{self.witness_name}+{self.key_id_4b.hex()}+{base64.b64encode(bytes([0x04]) + self.pubkey_bytes).decode('ascii')}"


class WitnessNode:
    """Stateful C2SP tlog-witness cosigner enforcing monotonic non-equivocating history."""

    def __init__(self, slot: WitnessSlot, private_key: Ed25519PrivateKey) -> None:
        self.slot = slot
        self._priv = private_key
        # origin -> (last_tree_size, last_root_hex, last_timestamp_sec)
        self._state: Dict[str, Tuple[int, str, int]] = {}

    def cosign(self, origin: str, tree_size: int, root_hash_hex: str, timestamp_sec: int) -> Dict[str, Any]:
        if not self.slot.active:
            raise PermissionError(f"WITNESS_INACTIVE:{self.slot.slot_id}")
        root_bytes = bytes.fromhex(root_hash_hex)
        if len(root_bytes) != 32:
            raise ValueError("ROOT_HASH_MUST_BE_32_BYTES")

        prev = self._state.get(origin)
        if prev is not None:
            prev_size, prev_root, prev_ts = prev
            if tree_size < prev_size:
                raise PermissionError(f"ROLLBACK_REJECTED:prev={prev_size},got={tree_size}")
            if tree_size == prev_size and root_hash_hex != prev_root:
                raise PermissionError(f"SPLIT_VIEW_EQUIVOCATION_REJECTED:size={tree_size}")
            if timestamp_sec < prev_ts:
                raise PermissionError(f"REPLAY_STALE_TIMESTAMP_REJECTED:prev={prev_ts},got={timestamp_sec}")

        note_body = format_checkpoint_note_body(origin, tree_size, root_bytes)
        msg = cosignature_v1_signing_message(timestamp_sec, note_body)
        sig = self._priv.sign(msg)
        # C2SP cosignature/v1 signature payload: 4-byte key_id || 8-byte uint64_be timestamp || 64-byte Ed25519 sig
        payload = self.slot.key_id_4b + struct.pack(">Q", timestamp_sec) + sig
        self._state[origin] = (tree_size, root_hash_hex, timestamp_sec)
        return {
            "slot_id": self.slot.slot_id,
            "witness_name": self.slot.witness_name,
            "operator_org": self.slot.operator_org,
            "key_id_hex": self.slot.key_id_4b.hex(),
            "timestamp_sec": timestamp_sec,
            "cosignature_b64": base64.b64encode(payload).decode("ascii"),
            "signature_line": f"\u2014 {self.slot.witness_name} {base64.b64encode(payload).decode('ascii')}",
        }


def make_slot_and_node(slot_id: str, witness_name: str, role: str, operator_org: str) -> Tuple[WitnessSlot, WitnessNode]:
    priv = Ed25519PrivateKey.generate()
    pub = ed25519_pubkey_bytes(priv)
    kid = c2sp_key_hash_v1(witness_name, 0x04, pub)
    slot = WitnessSlot(
        slot_id=slot_id,
        witness_name=witness_name,
        role=role,
        operator_org=operator_org,
        pubkey_bytes=pub,
        key_id_4b=kid,
    )
    return slot, WitnessNode(slot, priv)


def verify_quorum_checkpoint(
    *,
    origin: str,
    tree_size: int,
    root_hash_hex: str,
    cosignatures: List[Dict[str, Any]],
    trusted_slots: List[WitnessSlot],
    quorum_threshold: int = 3,
    min_timestamp_sec: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed verifier for a C2SP 3-of-4 cosigned checkpoint."""
    errors: List[str] = []
    root_bytes = bytes.fromhex(root_hash_hex)
    note_body = format_checkpoint_note_body(origin, tree_size, root_bytes)

    slot_by_kid = {s.key_id_4b.hex(): s for s in trusted_slots if s.active}
    valid_slots: Dict[str, WitnessSlot] = {}
    seen_kids = set()

    for cs in cosignatures:
        try:
            raw = base64.b64decode(cs["cosignature_b64"], validate=True)
        except Exception:
            errors.append("malformed_cosignature_b64")
            continue
        if len(raw) != 76:  # 4 + 8 + 64
            errors.append(f"invalid_cosignature_length:{len(raw)}")
            continue
        kid_hex = raw[:4].hex()
        ts_sec = struct.unpack(">Q", raw[4:12])[0]
        sig = raw[12:]

        if kid_hex in seen_kids:
            errors.append(f"duplicate_witness_cosignature:{kid_hex}")
            continue
        seen_kids.add(kid_hex)

        slot = slot_by_kid.get(kid_hex)
        if slot is None:
            errors.append(f"untrusted_or_revoked_witness_key:{kid_hex}")
            continue
        if min_timestamp_sec is not None and ts_sec < min_timestamp_sec:
            errors.append(f"stale_replay_timestamp:{slot.slot_id}:{ts_sec}<{min_timestamp_sec}")
            continue

        msg = cosignature_v1_signing_message(ts_sec, note_body)
        try:
            Ed25519PublicKey.from_public_bytes(slot.pubkey_bytes).verify(sig, msg)
            valid_slots[slot.slot_id] = slot
        except InvalidSignature:
            errors.append(f"invalid_ed25519_cosignature:{slot.slot_id}")

    distinct_orgs = sorted({s.operator_org for s in valid_slots.values()})
    quorum_met = len(valid_slots) >= quorum_threshold and len(errors) == 0
    if len(valid_slots) < quorum_threshold:
        errors.append(f"quorum_not_met:{len(valid_slots)}/{quorum_threshold}")

    independent_orgs_met = len(distinct_orgs) >= quorum_threshold
    independence_status = (
        "INDEPENDENT_MULTI_INSTITUTION_QUORUM"
        if (quorum_met and independent_orgs_met)
        else ("PROTOCOL_VERIFIED_SINGLE_OPERATOR_SIMULATION" if quorum_met else "QUORUM_FAILED")
    )

    return {
        "schema": SCHEMA,
        "relationship": PEER_RELATIONSHIP,
        "valid": quorum_met,
        "origin": origin,
        "tree_size": tree_size,
        "root_hash_hex": root_hash_hex,
        "valid_cosigner_count": len(valid_slots),
        "quorum_threshold": quorum_threshold,
        "distinct_operator_orgs": distinct_orgs,
        "deployment_independence_status": independence_status,
        "verdict_tiers": {
            "INTEGRITY_VALID": quorum_met,
            "TRUST_VALIDATED": (
                "MULTI_INSTITUTION_WITNESSED"
                if (quorum_met and independent_orgs_met)
                else ("SINGLE_OPERATOR_SIMULATION_NOT_INDEPENDENT" if quorum_met else "FAILED")
            ),
            "POLICY_SATISFIED": "QUORUM_3_OF_4_SATISFIED" if quorum_met else "FAILED",
            "EVIDENCE_INCOMPLETE": not independent_orgs_met,
        },
        "errors": errors,
    }


@dataclass
class MicroBatchCheckpointScheduler:
    """<=60s micro-batch checkpoint daemon state machine with explicit SLA breach telemetry."""
    origin: str
    sla_seconds: float = DEFAULT_SLA_SECONDS
    tree_size: int = 0
    pending_leaves: List[str] = field(default_factory=list)
    last_flush_ts: Optional[float] = None
    history: List[Dict[str, Any]] = field(default_factory=list)

    def ingest_leaf(self, leaf_hash_hex: str) -> None:
        if len(leaf_hash_hex) != 64:
            raise ValueError("LEAF_HASH_MUST_BE_64_HEX")
        self.pending_leaves.append(leaf_hash_hex)

    def flush(
        self,
        *,
        now_ts: float,
        witness_nodes: List[WitnessNode],
        trusted_slots: List[WitnessSlot],
        quorum_threshold: int = 3,
    ) -> Dict[str, Any]:
        if not self.pending_leaves:
            return {"flushed": False, "reason": "NO_PENDING_LEAVES"}
        gap_s = 0.0 if self.last_flush_ts is None else round(now_ts - self.last_flush_ts, 3)
        sla_exceeded = (self.last_flush_ts is not None) and (gap_s > self.sla_seconds)

        prev_root = self.history[-1]["root_hash_hex"] if self.history else ("0" * 64)
        new_size = self.tree_size + len(self.pending_leaves)
        root_hash = hashlib.sha256(
            ("TESTIED-MICROBATCH-ROOT-V1\x00" + prev_root + "\n" + "\n".join(self.pending_leaves)).encode("ascii")
        ).hexdigest()

        ts_int = int(now_ts)
        cosigs: List[Dict[str, Any]] = []
        witness_errors: List[str] = []
        for node in witness_nodes:
            try:
                cosigs.append(node.cosign(self.origin, new_size, root_hash, ts_int))
            except Exception as exc:
                witness_errors.append(f"{node.slot.slot_id}:{exc}")

        ver = verify_quorum_checkpoint(
            origin=self.origin,
            tree_size=new_size,
            root_hash_hex=root_hash,
            cosignatures=cosigs,
            trusted_slots=trusted_slots,
            quorum_threshold=quorum_threshold,
        )

        record = {
            "flushed": ver["valid"],
            "origin": self.origin,
            "tree_size": new_size,
            "batch_leaf_count": len(self.pending_leaves),
            "root_hash_hex": root_hash,
            "flush_ts": now_ts,
            "inter_flush_gap_seconds": gap_s,
            "sla_limit_seconds": self.sla_seconds,
            "sla_status": "CHECKPOINT_SLA_EXCEEDED" if sla_exceeded else "WITHIN_60S_SLA",
            "witness_errors": witness_errors,
            "quorum_verification": ver,
        }
        if ver["valid"]:
            self.tree_size = new_size
            self.pending_leaves.clear()
            self.last_flush_ts = now_ts
            self.history.append(record)
        return record
