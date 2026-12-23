#!/usr/bin/env python3
"""Universal Clinical Record Envelope Packer (`testied-custody-envelope/v1`).

Packages 5 canonical hospital clinical record classes inside the partner enclave into
zero-knowledge blind post-quantum encrypted envelopes ready for ETSI TS 119 512 custody:
  1. `FHIR_R4_EHI_BULK_EXPORT` — ONC 45 CFR §170.315(b)(10) Full EHI / FHIR Bulk `$export` NDJSON
  2. `HL7_CDA_R2` — HL7 CDA R2 / C-CDA clinical documents & PDF/A-3 consents
  3. `DICOM_WAVEFORM_CHUNKED` — DICOM Part 10 imaging & high-frequency CTG/ECG/EEG streams
  4. `EMR_READ_WRITE_ACCESS_LOG` — ASTM E2147 + Korea 2026-12-10 revised Medical Service Act
     full `기재·추가기재·수정·열람` access-log streams
  5. `PART2_SEGREGATED_SUD` — 42 CFR Part 2 (Feb 16, 2026) special-consent segregated envelopes
     enforcing dedicated key domain and mandatory redisclosure prohibition notice (INV-24).
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import blind_custody_crypto as bcc  # noqa: E402
import pqc_hybrid_signer as pqc  # noqa: E402
import sovereign_residency_profiles as srp  # noqa: E402

ENVELOPE_SCHEMA = "testied-custody-envelope/v1"
SUPPORTED_RECORD_CLASSES = frozenset({
    "FHIR_R4_EHI_BULK_EXPORT",
    "HL7_CDA_R2",
    "DICOM_WAVEFORM_CHUNKED",
    "EMR_READ_WRITE_ACCESS_LOG",
    "PART2_SEGREGATED_SUD",
})
PART2_REDISCLOSURE_NOTICE = (
    "42 CFR Part 2 PROHIBITION ON REDISCLOSURE: This record is protected by federal "
    "confidentiality rules (42 CFR Part 2) and segregated under a dedicated partner key domain."
)
PART2_DETECT_MARKERS = ("42_cfr_part_2", "42 cfr part 2", "ethud", "sud_part2", "substance_use_disorder")


class EnvelopePackingError(ValueError):
    """Fail-closed error during hospital-side clinical envelope packing."""


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _contains_part2_marker(raw_bytes: bytes) -> bool:
    low = raw_bytes.decode("utf-8", errors="ignore").lower()
    return any(m in low for m in PART2_DETECT_MARKERS)


def pack_clinical_custody_envelope(
    payload_bytes: bytes,
    *,
    tenant_id: str,
    jurisdiction_profile: str,
    storage_zone: str,
    record_class: str,
    recipient_kem_pub: Dict[str, Any],
    signer_pqc_keys: Dict[str, Any],
    retention_years: Optional[int] = None,
    permanent_record: bool = False,
    part2_key_domain_id: Optional[str] = None,
    target_extraterritorial_exposed: bool = False,
    chunk_size: int = bcc.DEFAULT_CHUNK_SIZE,
    threshold_k: int = 2,
    total_shares_n: int = 3,
    custodian_held_shares: int = 0,
    po_id: Optional[str] = None,
) -> Tuple[Dict[str, Any], bytes, List[Dict[str, Any]]]:
    """Pack and blind-encrypt a clinical payload inside the hospital enclave.

    Returns:
      (envelope_metadata_json, ciphertext_bytes, partner_local_shamir_shares)
      NOTE: `partner_local_shamir_shares` stay strictly inside the hospital/fiduciary boundary
      and are NEVER transmitted to Testied (`custodian_held_shares == 0`).
    """
    if record_class not in SUPPORTED_RECORD_CLASSES:
        raise EnvelopePackingError(f"UNSUPPORTED_RECORD_CLASS:{record_class}")

    # 1. Fail-closed sovereign residency check (INV-23)
    residency = srp.validate_residency_target(
        profile_id=jurisdiction_profile,
        storage_zone=storage_zone,
        target_extraterritorial_exposed=target_extraterritorial_exposed,
        worm_lock_mode="COMPLIANCE",
        geo_replica_count=2,
        rto_hours=24.0,
    )

    # 2. Fail-closed 42 CFR Part 2 segregation check (INV-24)
    has_part2 = _contains_part2_marker(payload_bytes)
    if has_part2 and record_class != "PART2_SEGREGATED_SUD":
        raise PermissionError("PART2_UNSEGREGATED_COMMINGLING_BLOCKED: use record_class=PART2_SEGREGATED_SUD")
    if record_class == "PART2_SEGREGATED_SUD" and not part2_key_domain_id:
        raise PermissionError("PART2_REQUIRES_DEDICATED_KEY_DOMAIN_ID")

    eff_po_id = po_id or f"PO-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(16)}"
    eff_years = max(int(retention_years or residency["min_retention_years"]), int(residency["min_retention_years"]))
    now_dt = datetime.now(timezone.utc)
    ret_until = now_dt + timedelta(days=365 * eff_years)

    # 3. Generate per-object 256-bit DEK, encrypt payload into chunked AES-256-GCM
    dek = secrets.token_bytes(32)
    ct_bytes, ct_meta = bcc.encrypt_chunked_payload(
        payload_bytes, dek=dek, po_id=eff_po_id, chunk_size=chunk_size
    )

    # 4. Hybrid PQC KEM wrap (X25519 + ML-KEM-768) + Verifiable Shamir k-of-n threshold split
    kem_block = bcc.hybrid_kem_wrap_dek(
        dek,
        x25519_pub_pem=recipient_kem_pub["x25519"]["public_key_pem"],
        mlkem768_pub_pem=recipient_kem_pub["ml_kem_768"]["public_key_pem"],
        po_id=eff_po_id,
    )
    shares, threshold_policy = bcc.shamir_split_secret(
        dek,
        threshold_k=threshold_k,
        total_shares_n=total_shares_n,
        custodian_held_shares=custodian_held_shares,
    )

    header_body: Dict[str, Any] = {
        "schema": ENVELOPE_SCHEMA,
        "po_id": eff_po_id,
        "storage_model": "WST-BLIND",
        "tenant_id": tenant_id,
        "jurisdiction_profile": jurisdiction_profile,
        "storage_zone": storage_zone,
        "record_class": record_class,
        "part2_segregated": record_class == "PART2_SEGREGATED_SUD",
        "part2_key_domain_id": part2_key_domain_id if record_class == "PART2_SEGREGATED_SUD" else None,
        "part2_redisclosure_notice": PART2_REDISCLOSURE_NOTICE if record_class == "PART2_SEGREGATED_SUD" else None,
        "contains_plaintext_phi": False,
        "custodian_holds_decryption_key": False,
        "encryption": {
            **ct_meta,
            **kem_block,
            "threshold_policy": threshold_policy,
        },
        "retention_and_hold": {
            "worm_lock_mode": "COMPLIANCE",
            "deposited_at_utc": now_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "retention_until_utc": ret_until.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "permanent_record": bool(permanent_record),
            "active_holds": [],
        },
    }
    header_bytes = canonical_json(header_body)
    header_sha384 = hashlib.sha384(header_bytes).hexdigest()

    # 5. Sign outer header with Ed25519 + ML-DSA-65 (+ optional SLH-DSA)
    pqc_sig = pqc.sign_hybrid(header_bytes, signer_pqc_keys)

    envelope = {
        **header_body,
        "outer_authenticity": {
            "envelope_header_sha384": header_sha384,
            "pqc_hybrid_signature": pqc_sig,
        },
    }
    return envelope, ct_bytes, shares


def verify_custody_envelope_blind(envelope: Dict[str, Any], ct_bytes: bytes) -> Dict[str, Any]:
    """Zero-knowledge offline verification of a custody envelope + ciphertext WITHOUT any decryption key."""
    errors: List[str] = []
    if envelope.get("schema") != ENVELOPE_SCHEMA:
        errors.append(f"invalid_schema:{envelope.get('schema')}")
    if envelope.get("storage_model") != "WST-BLIND":
        errors.append(f"unexpected_storage_model:{envelope.get('storage_model')}")
    if envelope.get("contains_plaintext_phi") is not False:
        errors.append("plaintext_phi_flag_violation")
    if envelope.get("custodian_holds_decryption_key") is not False:
        errors.append("custodian_key_possession_violation")

    enc = envelope.get("encryption") or {}
    tp = enc.get("threshold_policy") or {}
    if int(tp.get("custodian_held_shares", 99)) >= int(tp.get("threshold_k", 2)):
        errors.append("inv19_custodian_threshold_violation")

    if envelope.get("record_class") == "PART2_SEGREGATED_SUD":
        if not envelope.get("part2_key_domain_id") or not envelope.get("part2_redisclosure_notice"):
            errors.append("inv24_part2_segregation_metadata_missing")

    # Verify residency policy
    try:
        srp.validate_residency_target(
            profile_id=str(envelope.get("jurisdiction_profile", "")),
            storage_zone=str(envelope.get("storage_zone", "")),
            worm_lock_mode=str((envelope.get("retention_and_hold") or {}).get("worm_lock_mode", "")),
        )
    except Exception as exc:
        errors.append(f"residency_policy_failed:{exc}")

    # Verify ciphertext framing & chunk SHA-384 Merkle root
    ct_ok, ct_errs = bcc.verify_ciphertext_framing_blind(ct_bytes, enc)
    if not ct_ok:
        errors.extend(ct_errs)

    # Verify outer PQC hybrid signature over canonical header
    auth = envelope.get("outer_authenticity") or {}
    header_body = {k: v for k, v in envelope.items() if k != "outer_authenticity"}
    header_bytes = canonical_json(header_body)
    if hashlib.sha384(header_bytes).hexdigest() != auth.get("envelope_header_sha384"):
        errors.append("envelope_header_sha384_mismatch")
    pqc_res = pqc.verify_hybrid(header_bytes, auth.get("pqc_hybrid_signature") or {})
    if not pqc_res.get("valid"):
        errors.extend([f"pqc_sig:{e}" for e in pqc_res.get("errors", ["invalid"])])

    ok = len(errors) == 0
    return {
        "valid": ok,
        "schema": ENVELOPE_SCHEMA,
        "po_id": envelope.get("po_id"),
        "record_class": envelope.get("record_class"),
        "jurisdiction_profile": envelope.get("jurisdiction_profile"),
        "storage_zone": envelope.get("storage_zone"),
        "ciphertext_sha384": enc.get("ciphertext_sha384"),
        "verdict_tiers": {
            "INTEGRITY_VALID": ok,
            "TRUST_VALIDATED": "BLIND_PQC_HYBRID_AND_CHUNK_MERKLE_VERIFIED" if ok else "FAILED",
            "POLICY_SATISFIED": "ZERO_VIEW_RESIDENCY_AND_WORM_POLICY_MET" if ok else "FAILED",
            "EVIDENCE_INCOMPLETE": False if ok else True,
        },
        "errors": errors,
    }


def build_synthetic_clinical_fixtures() -> Dict[str, bytes]:
    """Generate 100% synthetic dry-lab fixtures for all 5 hospital record classes (0 real PHI)."""
    fhir_ndjson = "\n".join([
        json.dumps({"resourceType": "Patient", "id": "SYN-PT-001", "active": True}),
        json.dumps({"resourceType": "Encounter", "id": "SYN-ENC-001", "status": "finished"}),
        json.dumps({"resourceType": "Observation", "id": "SYN-OBS-001", "code": {"text": "12-Lead ECG"}, "valueString": "SYNTHETIC"}),
    ]).encode("utf-8")
    cda_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<ClinicalDocument><id root="SYN-CDA-001"/><title>Synthetic Discharge Summary</title></ClinicalDocument>'
    ).encode("utf-8")
    dicom_waveform = b"DICM" + (b"\x00\x01\x02\x03" * 2048)  # 8 KiB synthetic waveform frame
    kr_access_log = json.dumps({
        "standard": ["ASTM_E2147", "KR_MOHW_ART23_2026_12_10"],
        "events": [
            {"action": "READ_VIEW_열람", "actor_role": "ATTENDING_MD", "record_id": "SYN-ENC-001", "ts_utc": "2026-12-22T05:00:00Z"},
            {"action": "AMEND_수정", "actor_role": "ATTENDING_MD", "record_id": "SYN-ENC-001", "ts_utc": "2026-12-22T05:05:00Z"},
        ],
    }, ensure_ascii=False).encode("utf-8")
    part2_sud = json.dumps({
        "notice": "42 CFR Part 2 synthetic segregated SUD consent record",
        "consent_id": "SYN-PART2-001",
        "scope": "EXPLICIT_PART2_CONSENT",
    }).encode("utf-8")
    return {
        "FHIR_R4_EHI_BULK_EXPORT": fhir_ndjson,
        "HL7_CDA_R2": cda_xml,
        "DICOM_WAVEFORM_CHUNKED": dicom_waveform,
        "EMR_READ_WRITE_ACCESS_LOG": kr_access_log,
        "PART2_SEGREGATED_SUD": part2_sud,
    }
