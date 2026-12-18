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
