#!/usr/bin/env python3
"""Build Machine-Verifiable CISO & Hospital Procurement Readiness Dossier (v0.2.0).

Maps Testied's executable modules, Z3 formal proofs (INV-01..24), and automated test suites
to global hospital procurement frameworks while HONESTLY disclosing external third-party
certifications not yet held (`NOT_YET_CERTIFIED`).
"""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

ROOT = Path(__file__).resolve().parent.parent


def _sha256(rel: str) -> str:
    p = ROOT / rel
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.exists() else "MISSING"


def build_ciso_pack(out_path: Path) -> Dict[str, Any]:
    z3_receipt = json.loads((ROOT / "data/formal/z3-invariants-receipt.json").read_text(encoding="utf-8"))
    residency = json.loads((ROOT / "data/custody/residency_profiles.json").read_text(encoding="utf-8"))

    dossier: Dict[str, Any] = {
        "schema": "testied-ciso-procurement-readiness/v1",
        "version": "0.2.0.0",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attestation_mode": "SELF_ATTESTED_TECHNICAL_CONTROLS_NOT_EXTERNAL_CERTIFICATION",
        "external_certifications_status": {
            "SOC_2_TYPE_II": "NOT_YET_CERTIFIED",
            "ISO_IEC_27001_2022_CERT": "NOT_YET_CERTIFIED",
            "FRANCE_HDS_V2_HOST_CERT": "NOT_YET_CERTIFIED (use Partner-BYOS HDS-certified EEA WORM bucket)",
            "EU_EIDAS2_QTSP_DESIGNATION": "NOT_YET_CERTIFIED (partner selects QTSP TSA)",
            "KR_CSAP_ISMS_P": "NOT_YET_CERTIFIED (use Partner-BYOS domestic compliant storage)",
            "CLINICAL_REGULATORY_CLEARANCES": 0,
        },
        "formal_verification_summary": {
            "z3_version": z3_receipt["z3_version"],
            "proved_invariants_count": z3_receipt["proved_count"],
            "planned_remaining_count": z3_receipt["planned_remaining_count"],
            "all_proved": z3_receipt["all_core_proved"],
        },
        "framework_control_mapping": {
            "US_HIPAA_SECURITY_RULE_2025_2026_NPRM": {
                "encryption_at_rest_and_transit": {
                    "status": "IMPLEMENTED_VERIFIED",
                    "module": "tools/blind_custody_crypto.py",
                    "sha256": _sha256("tools/blind_custody_crypto.py"),
                    "detail": "AES-256-GCM 4MiB chunked AEAD + X25519+ML-KEM-768 (FIPS 203) hybrid KEM; 0 custodian key shares (INV-19).",
                },
                "restore_72h_contingency": {
                    "status": "IMPLEMENTED_VERIFIED",
                    "module": "tools/custody_vault_ts119512.py:export_dr_manifest",
                    "sha256": _sha256("tools/custody_vault_ts119512.py"),
                    "detail": "Hospital self-restores via Shares 1+2 (INV-21) with deterministic <72h DR restore manifest.",
                },
                "no_view_baa_addendum": {
                    "status": "TEMPLATE_READY_FOR_COUNSEL_REVIEW",
                    "document": "docs/NO_VIEW_CO_CUSTODY_ADDENDUM_v1.md",
                    "sha256": _sha256("docs/NO_VIEW_CO_CUSTODY_ADDENDUM_v1.md"),
                },
                "part2_42cfr_segregation": {
                    "status": "IMPLEMENTED_VERIFIED",
                    "module": "tools/clinical_envelope_packer.py",
                    "sha256": _sha256("tools/clinical_envelope_packer.py"),
                    "detail": "Dedicated Part 2 key domain + redisclosure prohibition notice + commingling hard-block (INV-24).",
                },
            },
            "EU_EIDAS2_ETSI_TS_119_511_512_AND_FRANCE_HDS_V2": {
                "etsi_ts_119_512_api": {
                    "status": "IMPLEMENTED_VERIFIED",
                    "profiles": ["WOS", "WTS", "WST-BLIND"],
                    "operations": ["GetPreservationProfile", "PreservePO", "VerifyPO", "RetrievePO", "RenewPO", "HoldPO", "DeletePO", "ExportDRManifest"],
                },
                "eea_residency_and_extraterritorial_gate": {
                    "status": "IMPLEMENTED_VERIFIED",
                    "module": "tools/sovereign_residency_profiles.py",
                    "sha256": _sha256("tools/sovereign_residency_profiles.py"),
                    "supported_profiles": sorted(residency["profiles"].keys()),
                },
            },
            "KR_MOHW_ART23_EXTERNAL_EMR_AND_2026_12_10_READ_AUDIT": {
                "pre_release_read_audit_gate": {
                    "status": "IMPLEMENTED_VERIFIED",
                    "invariant": "INV-22",
                    "detail": "RetrievePO commits & signs CUSTODY_READ_AUDIT with retention >= record retention before releasing 1 byte.",
                },
                "domestic_residency_profile": "KR-MOHW-ART23-2026",
            },
            "MULTI_INSTITUTION_PEER_WITNESSING": {
                "status": "DAEMON_IMPLEMENTED_PENDING_EXTERNAL_PARTNER_DEPLOYMENT",
                "module": "tools/witness_node_server.py",
                "sha256": _sha256("tools/witness_node_server.py"),
                "quorum_policy": "C2SP tlog-cosignature/v1 3-of-4 (INV-06)",
            },
        },
        "software_supply_chain_artifacts": {
            "license": "Apache-2.0",
            "sbom": {"path": "SBOM.spdx.json", "sha256": _sha256("SBOM.spdx.json")},
            "security_policy": {"path": "SECURITY.md", "sha256": _sha256("SECURITY.md")},
            "architecture_spec": {"path": "docs/THIRD_PARTY_CUSTODIAN_ARCHITECTURE_v1.md", "sha256": _sha256("docs/THIRD_PARTY_CUSTODIAN_ARCHITECTURE_v1.md")},
        },
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(dossier, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return dossier


if __name__ == "__main__":
    out = ROOT / "data/procurement/ciso-custody-readiness-v0.2.0.json"
    rep = build_ciso_pack(out)
    print(json.dumps({
        "ok": True,
        "out": str(out),
        "proved_invariants": rep["formal_verification_summary"]["proved_invariants_count"],
        "profiles": rep["framework_control_mapping"]["EU_EIDAS2_ETSI_TS_119_511_512_AND_FRANCE_HDS_V2"]["eea_residency_and_extraterritorial_gate"]["supported_profiles"],
    }, indent=2, ensure_ascii=False))
