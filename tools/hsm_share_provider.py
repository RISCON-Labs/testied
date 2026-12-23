#!/usr/bin/env python3
"""Standard HSM Share-Wrapping Provider (RFC 5649 AES-256-KWP / PKCS#11 CKM_AES_KEY_WRAP_KWP).

Ensures Shamir 2-of-3 decryption shares (`Share 1` Hospital Primary HSM,
`Share 2` Hospital DR HSM, `Share 3` Independent Fiduciary Escrow) are NEVER
persisted in plaintext outside HSM memory.

Testied (`custodian`) holds ZERO HSM slot KEKs and ZERO wrapped/unwrapped shares (`INV-19`, `INV-27`).
"""
from __future__ import annotations

import base64
import hashlib
import json
import secrets
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Tuple

from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap_with_padding, aes_key_wrap_with_padding

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import blind_custody_crypto as bcc  # noqa: E402

SCHEMA = "testied-hsm-wrapped-share/v1"
WRAP_ALGORITHM = "RFC5649-AES-256-KWP (PKCS#11 CKM_AES_KEY_WRAP_KWP)"


class HsmProviderError(PermissionError):
    """Fail-closed HSM slot authentication or RFC 5649 KWP unwrap error."""


@dataclass
class HsmSlotDescriptor:
    slot_uri: str           # e.g. pkcs11:token=hospital-primary-hsm;object=kek-v1 or kmip://...
    holder_role: str        # HOSPITAL_PRIMARY_HSM | HOSPITAL_DR_HSM | INDEPENDENT_FIDUCIARY_ESCROW
    provider_standard: str  # PKCS11_V3_1 | KMIP_V2_1 | AWS_CLOUDHSM_KMS | AZURE_MANAGED_HSM | GCP_CLOUD_KMS
    operator_org: str
    is_custodian_controlled: bool = False


class SoftwareHsmSlotEmulator:
    """Dry-lab conformance HSM slot implementing RFC 5649 AES-256-KWP with non-exportable KEK."""

    def __init__(self, descriptor: HsmSlotDescriptor, *, kek_32b: bytes | None = None) -> None:
        if descriptor.is_custodian_controlled:
            raise HsmProviderError("CUSTODIAN_CANNOT_OPERATE_DECRYPTION_SHARE_HSM")
        self.descriptor = descriptor
        self._kek = kek_32b if kek_32b is not None else secrets.token_bytes(32)
        if len(self._kek) != 32:
            raise ValueError("HSM_KEK_MUST_BE_32_BYTES")
        self.kek_fingerprint_sha384 = hashlib.sha384(self._kek).hexdigest()

    def wrap_share(self, share: Dict[str, Any], *, po_id: str) -> Dict[str, Any]:
        """Wrap a Shamir share payload under RFC 5649 AES-256-KWP bound to po_id & share_index."""
        raw_share = base64.b64decode(share["share_b64"], validate=True)
        # Bind po_id and share_index inside the wrapped plaintext structure to prevent cross-PO splice
        aad_prefix = hashlib.sha384(f"TESTIED-HSM-SHARE-V1|{po_id}|{share['share_index']}".encode("utf-8")).digest()[:16]
        wrapped = aes_key_wrap_with_padding(self._kek, aad_prefix + raw_share)
        return {
            "schema": SCHEMA,
            "po_id": po_id,
            "share_index": int(share["share_index"]),
            "holder_role": self.descriptor.holder_role,
            "operator_org": self.descriptor.operator_org,
            "slot_uri": self.descriptor.slot_uri,
            "provider_standard": self.descriptor.provider_standard,
            "wrap_algorithm": WRAP_ALGORITHM,
            "kek_fingerprint_sha384": self.kek_fingerprint_sha384,
            "share_commitment_sha384": share["share_commitment_sha384"],
            "custodian_can_unwrap": False,
            "wrapped_share_b64": base64.b64encode(wrapped).decode("ascii"),
        }

    def unwrap_share(self, wrapped_record: Dict[str, Any], *, expected_po_id: str) -> Dict[str, Any]:
        """Unwrap RFC 5649 AES-256-KWP share inside HSM and verify PO binding + SHA-384 commitment."""
        if wrapped_record.get("schema") != SCHEMA:
            raise HsmProviderError("INVALID_WRAPPED_SHARE_SCHEMA")
        if wrapped_record.get("po_id") != expected_po_id:
            raise HsmProviderError("WRAPPED_SHARE_PO_ID_MISMATCH")
        if wrapped_record.get("slot_uri") != self.descriptor.slot_uri:
            raise HsmProviderError("HSM_SLOT_URI_MISMATCH")

        wrapped_bytes = base64.b64decode(wrapped_record["wrapped_share_b64"], validate=True)
        try:
            unwrapped = aes_key_unwrap_with_padding(self._kek, wrapped_bytes)
        except InvalidUnwrap as exc:
            raise HsmProviderError("RFC5649_AES_KWP_UNWRAP_FAILED") from exc

        if len(unwrapped) <= 16:
            raise HsmProviderError("UNWRAPPED_SHARE_TOO_SHORT")
        expected_prefix = hashlib.sha384(
            f"TESTIED-HSM-SHARE-V1|{expected_po_id}|{wrapped_record['share_index']}".encode("utf-8")
        ).digest()[:16]
        if unwrapped[:16] != expected_prefix:
            raise HsmProviderError("CROSS_PO_SHARE_SPLICE_DETECTED")

        raw_share = unwrapped[16:]
        calc_comm = bcc.share_commitment_sha384(int(wrapped_record["share_index"]), raw_share)
        if calc_comm != wrapped_record["share_commitment_sha384"]:
            raise HsmProviderError("SHARE_COMMITMENT_MISMATCH")

        return {
            "share_index": int(wrapped_record["share_index"]),
            "holder_role": self.descriptor.holder_role,
            "share_b64": base64.b64encode(raw_share).decode("ascii"),
            "share_commitment_sha384": calc_comm,
        }


def wrap_threshold_shares_to_hsms(
    shares: List[Dict[str, Any]],
    hsm_slots: List[SoftwareHsmSlotEmulator],
    *,
    po_id: str,
) -> List[Dict[str, Any]]:
    """Wrap all n Shamir shares into distinct partner/fiduciary HSM slots (0 custodian slots)."""
    if len(shares) != len(hsm_slots):
        raise ValueError("SHARES_AND_HSM_SLOTS_COUNT_MISMATCH")
    seen_uris = set()
    wrapped_out: List[Dict[str, Any]] = []
    for sh, hsm in zip(shares, hsm_slots):
        if hsm.descriptor.slot_uri in seen_uris:
            raise HsmProviderError(f"DUPLICATE_HSM_SLOT_FOR_SHARES:{hsm.descriptor.slot_uri}")
        seen_uris.add(hsm.descriptor.slot_uri)
        wrapped_out.append(hsm.wrap_share(sh, po_id=po_id))
    return wrapped_out


def recover_dek_from_hsm_wrapped_shares(
    wrapped_records: List[Dict[str, Any]],
    active_hsms: List[SoftwareHsmSlotEmulator],
    *,
    po_id: str,
    threshold_policy: Dict[str, Any],
) -> bytes:
    """Unwrap >=k shares via available partner/fiduciary HSMs and reconstruct 32-byte DEK."""
    threshold_k = int(threshold_policy["threshold_k"])
    hsm_by_uri = {h.descriptor.slot_uri: h for h in active_hsms}
    recovered_shares: List[Dict[str, Any]] = []
    for rec in wrapped_records:
        hsm = hsm_by_uri.get(rec["slot_uri"])
        if hsm is None:
            continue
        recovered_shares.append(hsm.unwrap_share(rec, expected_po_id=po_id))
        if len(recovered_shares) >= threshold_k:
            break
    if len(recovered_shares) < threshold_k:
        raise HsmProviderError(f"INSUFFICIENT_AVAILABLE_HSM_SHARES:{len(recovered_shares)}<{threshold_k}")
    return bcc.shamir_recover_secret(recovered_shares, threshold_policy=threshold_policy)


def persist_wrapped_shares_safe(out_dir: Path, wrapped_records: List[Dict[str, Any]]) -> List[Path]:
    """Write ONLY RFC 5649 HSM-wrapped share envelopes (never raw shares) to disk."""
    out_dir.mkdir(parents=True, exist_ok=True)
    paths: List[Path] = []
    for rec in wrapped_records:
        assert rec.get("wrap_algorithm") == WRAP_ALGORITHM and rec.get("custodian_can_unwrap") is False
        assert "share_b64" not in rec, "RAW_SHARE_MUST_NEVER_BE_PERSISTED"
        p = out_dir / f"{rec['po_id']}.share{rec['share_index']}.hsmwrap.json"
        p.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        paths.append(p)
    return paths
