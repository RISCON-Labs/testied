#!/usr/bin/env python3
"""FHIR R4 AuditEvent / Provenance / Consent Synthetic Interoperability Adapter.

Operates 100% inside the partner enclave (0 network egress, 0 real PHI):
- Parses a synthetic FHIR R4 Bundle containing AuditEvent, Provenance, and Consent resources.
- Enforces Track C hard-blocks (e.g., 42 CFR Part 2 `ETHUD`/`PSY` security labels or Consent
  restrictions) BEFORE leaf commitment generation.
- Seals partner-local HMAC-SHA256 commitments inside the enclave while exporting ONLY an
  aggregate Merkle tree head (`testied-enclave-tree-head/v1`) externally so no patient-derived
  leaf digest crosses outside the partner boundary.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import clinical_protocol_v1 as cp  # noqa: E402

SCHEMA = "testied-fhir-r4-enclave-adapter/v1"
SUPPORTED_FHIR_TYPES = frozenset({"AuditEvent", "Provenance", "Consent"})
RESTRICTED_SECURITY_CODES = frozenset({"ETHUD", "SUD", "PSY", "SDV", "HIV", "GDIS"})


def _extract_security_codes(resource: Dict[str, Any]) -> List[str]:
    meta = resource.get("meta") or {}
    codes: List[str] = []
    for sec in meta.get("security") or []:
        c = sec.get("code")
        if isinstance(c, str):
            codes.append(c.upper())
    return codes


def build_synthetic_fhir_r4_bundle() -> Dict[str, Any]:
    """Generate a 100% synthetic Synthea-style FHIR R4 Bundle (0 real patient PHI)."""
    return {
        "resourceType": "Bundle",
        "id": "testied-synthetic-fhir-r4-bundle-001",
        "type": "collection",
        "meta": {
            "tag": [
                {"system": "https://testied.risconlabs.com/tags", "code": "SYNTHETIC-DRYLAB-ZERO-PHI"}
            ]
        },
        "entry": [
            {
                "resource": {
                    "resourceType": "Consent",
                    "id": "syn-consent-001",
                    "status": "active",
                    "scope": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/consentscope", "code": "research"}]},
                    "category": [{"coding": [{"system": "http://loinc.org", "code": "59284-0"}]}],
                    "patient": {"reference": "Patient/SYNTHETIC-PT-0001"},
                    "dateTime": "2026-12-19T00:00:00Z",
                    "provision": {"type": "permit"},
                }
            },
            {
                "resource": {
                    "resourceType": "Provenance",
                    "id": "syn-prov-001",
                    "target": [{"reference": "Observation/SYNTHETIC-ECG-0001"}],
                    "recorded": "2026-12-19T00:05:12Z",
                    "agent": [
                        {
                            "type": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/provenance-participant-type", "code": "author"}]},
                            "who": {"reference": "Practitioner/SYNTHETIC-MD-001"},
                        }
                    ],
                    "signature": [
                        {
                            "type": [{"system": "urn:iso-astm:E1762-95:2013", "code": "1.2.840.10065.1.12.1.1"}],
                            "when": "2026-12-19T00:05:12Z",
                            "who": {"reference": "Practitioner/SYNTHETIC-MD-001"},
                        }
                    ],
                }
            },
            {
                "resource": {
                    "resourceType": "AuditEvent",
                    "id": "syn-audit-001",
                    "type": {"system": "http://dicom.nema.org/resources/ontology/DCM", "code": "110110", "display": "Patient Record"},
                    "action": "U",
                    "recorded": "2026-12-19T00:06:00Z",
                    "outcome": "0",
                    "agent": [{"who": {"reference": "Practitioner/SYNTHETIC-MD-001"}, "requestor": True}],
                    "source": {"observer": {"reference": "Device/SYNTHETIC-EHR-GATEWAY-01"}},
                    "entity": [{"what": {"reference": "Observation/SYNTHETIC-ECG-0001"}}],
                }
            },
        ],
    }


def seal_fhir_r4_bundle_in_enclave(
    fhir_bundle: Dict[str, Any],
    *,
    partner_hmac_key: bytes,
    batch_id: str,
    allow_restricted_track_c_skip: bool = False,
) -> Dict[str, Any]:
    """Seal FHIR R4 AuditEvent/Provenance/Consent resources locally inside partner enclave."""
    if fhir_bundle.get("resourceType") != "Bundle":
        raise ValueError("EXPECTED_FHIR_R4_BUNDLE")

    local_commitments: List[Dict[str, Any]] = []
    blocked_track_c: List[Dict[str, Any]] = []
    skipped_unsupported: List[str] = []

    for entry in fhir_bundle.get("entry") or []:
        res = entry.get("resource") or {}
        rtype = res.get("resourceType", "")
        rid = res.get("id", "unknown")
        if rtype not in SUPPORTED_FHIR_TYPES:
            skipped_unsupported.append(f"{rtype}/{rid}")
            continue

        sec_codes = _extract_security_codes(res)
        restricted_hits = sorted(set(sec_codes) & RESTRICTED_SECURITY_CODES)
        if restricted_hits:
            if not allow_restricted_track_c_skip:
                # Delegate directly to Track C hard-block in clinical_protocol_v1
                cat = "PSYCHOTHERAPY_NOTES_164_508_A2" if "PSY" in restricted_hits else "SUD_42_CFR_PART_2_RAW"
                cp.build_leaf_commitment(
                    res,
                    track="TRACK_A2_PARTNER_ENCLAVE_ROOT",
                    record_category=cat,
                    commitment_scheme="HMAC-SHA256-PARTNER-KEYED-V1",
                    partner_hmac_key=partner_hmac_key,
                )
            blocked_track_c.append({"resource": f"{rtype}/{rid}", "security_codes": restricted_hits, "action": "BLOCKED_FROM_TRACK_A"})
            continue

        # Normalize minimal auditable record metadata for HMAC leaf sealing inside partner enclave
        canonical_envelope = {
            "fhir_version": "R4",
            "resourceType": rtype,
            "id": rid,
            "recorded": res.get("recorded") or res.get("dateTime"),
            "status_or_outcome": res.get("status") or res.get("outcome"),
            "resource_sha256_internal": hashlib.sha256(cp.canonical_bytes(res)).hexdigest(),
        }
        comm = cp.build_leaf_commitment(
            canonical_envelope,
            track="TRACK_A2_PARTNER_ENCLAVE_ROOT",
            record_category=f"FHIR_R4_{rtype.upper()}",
            commitment_scheme="HMAC-SHA256-PARTNER-KEYED-V1",
            partner_hmac_key=partner_hmac_key,
        )
        comm["fhir_resource_ref"] = f"{rtype}/{rid}"
        local_commitments.append(comm)

    if not local_commitments:
        raise ValueError("NO_ELIGIBLE_FHIR_R4_RESOURCES_SEALED")

    external_tree_head = cp.export_external_checkpoint_root(local_commitments, batch_id=batch_id)

    return {
        "schema": SCHEMA,
        "relationship": cp.PEER_RELATIONSHIP,
        "fhir_version": "R4",
        "bundle_id": fhir_bundle.get("id"),
        "contains_phi_in_external_export": False,
        "partner_enclave_local_receipt": {
            "sealed_count": len(local_commitments),
            "commitments": [cp.export_witness_commitment(c) for c in local_commitments],
            "blocked_track_c": blocked_track_c,
            "skipped_unsupported": skipped_unsupported,
        },
        "external_checkpoint_export": external_tree_head,
    }


def verify_fhir_enclave_receipt(
    fhir_bundle: Dict[str, Any],
    receipt: Dict[str, Any],
    *,
    partner_hmac_key: bytes,
) -> Dict[str, Any]:
    """Recompute enclave commitments and verify external tree head matches byte-for-byte."""
    rebuilt = seal_fhir_r4_bundle_in_enclave(
        fhir_bundle,
        partner_hmac_key=partner_hmac_key,
        batch_id=receipt["external_checkpoint_export"]["batch_id"],
        allow_restricted_track_c_skip=True,
    )
    expected_head = rebuilt["external_checkpoint_export"]["tree_head_sha256"]
    actual_head = receipt["external_checkpoint_export"]["tree_head_sha256"]
    ok = expected_head == actual_head
    return {
        "valid": ok,
        "schema": SCHEMA,
        "expected_tree_head": expected_head,
        "actual_tree_head": actual_head,
        "sealed_count": rebuilt["partner_enclave_local_receipt"]["sealed_count"],
        "verdict_tiers": {
            "INTEGRITY_VALID": ok,
            "TRUST_VALIDATED": "PARTNER_ENCLAVE_HMAC_REPRODUCED" if ok else "FAILED",
            "POLICY_SATISFIED": "TRACK_C_ENFORCED_TREE_HEAD_ONLY" if ok else "FAILED",
            "EVIDENCE_INCOMPLETE": False if ok else True,
        },
    }


if __name__ == "__main__":
    sample = build_synthetic_fhir_r4_bundle()
    out_p = ROOT / "public/data/verification-corpus/synthetic-fhir-r4-bundle.json"
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(sample, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"ok": True, "out": str(out_p), "entries": len(sample["entry"])}, indent=2))
