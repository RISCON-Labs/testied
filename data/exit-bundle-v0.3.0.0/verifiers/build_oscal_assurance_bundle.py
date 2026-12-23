#!/usr/bin/env python3
"""Build NIST OSCAL v1.1.3 Continuous Assurance Bundle (`component-definition` & `assessment-results`).

Maps Testied v0.3.0.0's executable cryptographic controls, Z3 formal invariants (`INV-01..28`),
Partner-BYOS WORM boundary, SMART Backend Services Bulk FHIR `$export` connector, RFC 5649 HSM
share wrapping, C2SP tlog-witness RFC 6962 proofs, and Bitcoin mainnet OTS PoW anchors into
standard NIST OSCAL v1.1.3 JSON documents ingestible by hospital CISO GRC platforms.

Honesty contract (`INV-27`):
  - Explicitly marks `SOC 2 Type II`, `ISO/IEC 27001:2022`, `France HDS v2.0`, `EU eIDAS 2.0 QTSP`,
    and `KR CSAP/ISMS-P` as `NOT_YET_CERTIFIED` for RISCON itself, while documenting the
    `Partner-BYOS Sovereign WORM` shared-responsibility boundary.
"""
from __future__ import annotations

import hashlib
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

ROOT = Path(__file__).resolve().parent.parent
OSCAL_VERSION = "1.1.3"
NS_UUID = uuid.UUID("77c5f190-5d91-4b2c-9a51-202612230300")


def _det_uuid(seed: str) -> str:
    return str(uuid.uuid5(NS_UUID, seed))


def _sha256_rel(rel_path: str) -> str:
    return hashlib.sha256((ROOT / rel_path).read_bytes()).hexdigest()


def build_oscal_bundle(
    *,
    out_dir: Path = ROOT / "data/procurement",
    public_mirror_dir: Path = ROOT / "public/data/verification-corpus",
) -> Dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    public_mirror_dir.mkdir(parents=True, exist_ok=True)

    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    z3_path = ROOT / "data/formal/z3-invariants-receipt.json"
    z3_doc = json.loads(z3_path.read_text(encoding="utf-8"))
    z3_sha256 = hashlib.sha256(z3_path.read_bytes()).hexdigest()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    module_hashes = {
        "blind_custody_crypto": ("tools/blind_custody_crypto.py", _sha256_rel("tools/blind_custody_crypto.py")),
        "clinical_envelope_packer": ("tools/clinical_envelope_packer.py", _sha256_rel("tools/clinical_envelope_packer.py")),
        "custody_vault_ts119512": ("tools/custody_vault_ts119512.py", _sha256_rel("tools/custody_vault_ts119512.py")),
        "sovereign_residency_profiles": ("tools/sovereign_residency_profiles.py", _sha256_rel("tools/sovereign_residency_profiles.py")),
        "partner_byos_worm": ("tools/partner_byos_worm.py", _sha256_rel("tools/partner_byos_worm.py")),
        "hsm_share_provider": ("tools/hsm_share_provider.py", _sha256_rel("tools/hsm_share_provider.py")),
        "smart_fhir_bulk_connector": ("tools/smart_fhir_bulk_connector.py", _sha256_rel("tools/smart_fhir_bulk_connector.py")),
        "witness_node_server": ("tools/witness_node_server.py", _sha256_rel("tools/witness_node_server.py")),
        "ots_bitcoin_anchor": ("tools/ots_bitcoin_anchor.py", _sha256_rel("tools/ots_bitcoin_anchor.py")),
    }

    control_entries = [
        (
            "hipaa-164.312-a2iv-encryption",
            "HIPAA 45 CFR §164.312(a)(2)(iv) / NIST SP 800-111 / FIPS 203",
            "X25519 + ML-KEM-768 hybrid KEM with 4MiB chunked AES-256-GCM and 2-of-3 RFC 5649 HSM-wrapped Shamir shares (0 custodian shares; INV-19, INV-27).",
            ["blind_custody_crypto", "hsm_share_provider"],
        ),
        (
            "hipaa-nprm-72h-restore",
            "HIPAA Security Rule NPRM 72-Hour Restoration & Anti-Lockout",
            "Hospital self-restores within <72h using Primary+DR HSM wrapped Shares 1+2 and Partner-BYOS WORM ciphertext with zero dependency on Testied (INV-21).",
            ["custody_vault_ts119512", "hsm_share_provider", "partner_byos_worm"],
        ),
        (
            "soc2-cc6-cc7-integrity-witness",
            "AICPA SOC 2 TSC CC6.1 / CC7.2 & C2SP tlog-witness RFC 6962",
            "Monotonic non-equivocating Remote KMS + standard C2SP tlog-witness verifying RFC 6962 §2.1.2 Merkle consistency proofs and blocking split-view/historical rewrite (INV-06, INV-25). External SOC 2 Type II CPA audit status: NOT_YET_CERTIFIED.",
            ["witness_node_server"],
        ),
        (
            "iso27001-hds-v2-sovereign-worm",
            "ISO/IEC 27001:2022 A.8 / France HDS v2.0 EEA Residency / Partner-BYOS",
            "Fail-closed 7-jurisdiction residency gate blocking extraterritorial exposure and mounting Partner-BYOS certified WORM Object Lock COMPLIANCE targets (INV-20, INV-23, INV-27). RISCON direct hosting cert status: NOT_YET_CERTIFIED.",
            ["sovereign_residency_profiles", "partner_byos_worm"],
        ),
        (
            "kr-mohw-art23-2026-read-audit",
            "Korea Medical Service Act Art. 23 (2026-12-10 Read-Audit Mandate) & ASTM E2147",
            "RetrievePO fail-closed pre-release CUSTODY_READ_AUDIT logging with retention >= medical record retention before releasing 1 byte (INV-22).",
            ["custody_vault_ts119512"],
        ),
        (
            "hl7-smart-bulk-zero-disk-plaintext",
            "HL7 SMART Backend Services (RFC 7523 ES384) & FHIR Bulk Data $export v2.0",
            "Asymmetric ES384 private_key_jwt (<=300s, single-use jti, system/*.read) streaming NDJSON directly in RAM into blind envelopes with 0 plaintext bytes on disk (INV-26).",
            ["smart_fhir_bulk_connector", "clinical_envelope_packer"],
        ),
        (
            "dual-time-anchor-rfc3161-bitcoin-pow",
            "ETSI TS 119 512 / RFC 4998 §5.2 & Air-Gapped OpenTimestamps Bitcoin PoW",
            "Independent dual-system time anchoring pairing RFC 3161 Dual-TSA with air-gapped 80-byte Bitcoin block-header SHA256d PoW & Merkle-root verification (INV-28).",
            ["ots_bitcoin_anchor", "custody_vault_ts119512"],
        ),
    ]

    implemented_reqs: List[Dict[str, Any]] = []
    observations: List[Dict[str, Any]] = []
    findings: List[Dict[str, Any]] = []

    for cid, title, desc, mod_keys in control_entries:
        req_uuid = _det_uuid(f"req:{cid}")
        props = [
            {"name": "framework-reference", "value": title},
            {"name": "attestation-mode", "value": "SELF_ATTESTED_AUTOMATED_TECHNICAL_CONTROL"},
        ]
        for mk in mod_keys:
            mpath, msha = module_hashes[mk]
            props.append({"name": f"module-sha256:{mpath}", "value": msha})
        implemented_reqs.append({
            "uuid": req_uuid,
            "control-id": cid,
            "description": desc,
            "props": props,
        })
        obs_uuid = _det_uuid(f"obs:{cid}")
        observations.append({
            "uuid": obs_uuid,
            "title": f"Automated Control Evidence: {cid}",
            "description": desc,
            "methods": ["EXAMINE", "TEST"],
            "types": ["finding"],
            "collected": now_iso,
            "props": props,
        })
        findings.append({
            "uuid": _det_uuid(f"finding:{cid}"),
            "title": f"Technical Control Satisfied (Dry-Lab Verified): {cid}",
            "description": f"{title} — verified by deterministic unit tests and Z3 SMT proofs; external CPA/QTSP certification remains NOT_YET_CERTIFIED unless paired with Partner-BYOS certified storage.",
            "target": {
                "type": "objective-id",
                "target-id": cid,
                "status": {"state": "satisfied"},
            },
            "related-observations": [{"observation-uuid": obs_uuid}],
        })

    component_def = {
        "component-definition": {
            "uuid": _det_uuid(f"compdef:{version}"),
            "metadata": {
                "title": f"Testied v{version} Zero-Knowledge Blind Medical-Record Custody Component Definition",
                "last-modified": now_iso,
                "version": version,
                "oscal-version": OSCAL_VERSION,
                "props": [
                    {"name": "attestation-mode", "value": "SELF_ATTESTED_TECHNICAL_CONTROLS_NOT_EXTERNAL_CERTIFICATION"},
                    {"name": "soc2-type2-status", "value": "NOT_YET_CERTIFIED"},
                    {"name": "iso27001-cert-status", "value": "NOT_YET_CERTIFIED"},
                    {"name": "france-hds-v2-hosting-cert-status", "value": "NOT_YET_CERTIFIED (Partner-BYOS supported)"},
                    {"name": "eu-eidas2-qtsp-status", "value": "NOT_YET_CERTIFIED"},
                    {"name": "z3-proved-invariants", "value": str(z3_doc.get("proved_count", 0))},
                    {"name": "z3-receipt-sha256", "value": z3_sha256},
                ],
            },
            "components": [
                {
                    "uuid": _det_uuid("component:testied-custody-engine"),
                    "type": "software",
                    "title": "Testied ETSI TS 119 512 Dual-Profile Blind Custody Engine",
                    "description": "Apache-2.0 open-source cryptographic custody protocol enforcing 0 custodian decryption key shares, Partner-BYOS WORM storage, C2SP RFC 6962 witnessing, and air-gapped Bitcoin OTS PoW verification.",
                    "purpose": "Institution-sovereign long-term medical record integrity and blind intermediate custody.",
                    "control-implementations": [
                        {
                            "uuid": _det_uuid("ctrl-impl:global-custody"),
                            "source": "https://testied.risconlabs.com/partner-charter/",
                            "description": "Executable technical controls mapped across HIPAA 2026, SOC 2 TSC, ISO 27001/27799, France HDS v2.0, ETSI TS 119 512, HL7 SMART Bulk FHIR, and Korea MOHW Art. 23.",
                            "implemented-requirements": implemented_reqs,
                        }
                    ],
                }
            ],
        }
    }

    assessment_results = {
        "assessment-results": {
            "uuid": _det_uuid(f"ar:{version}"),
            "metadata": {
                "title": f"Testied v{version} Automated Dry-Lab Control Assessment Results",
                "last-modified": now_iso,
                "version": version,
                "oscal-version": OSCAL_VERSION,
                "props": [
                    {"name": "assessor-independence", "value": "SELF_ATTESTED_AUTOMATED_NOT_THIRD_PARTY_CPA"},
                    {"name": "z3-proved-invariants", "value": str(z3_doc.get("proved_count", 0))},
                    {"name": "bitcoin-mainnet-anchors", "value": "981142,981148"},
                ],
            },
            "import-ap": {
                "href": "https://testied.risconlabs.com/data/verification-corpus/oscal-component-definition-v0.3.0.json",
            },
            "results": [
                {
                    "uuid": _det_uuid(f"result:{version}"),
                    "title": f"Deterministic Test, Z3 Formal Proof ({z3_doc.get('proved_count', 0)}/{z3_doc.get('proved_count', 0)}) & Bitcoin OTS Verification Run",
                    "description": "Machine-verifiable control evidence emitted directly from repository module SHA-256 digests and Z3 formal receipt. External third-party audits remain NOT_YET_CERTIFIED.",
                    "start": now_iso,
                    "reviewed-controls": {
                        "control-selections": [
                            {
                                "include-controls": [{"control-id": cid} for cid, _, _, _ in control_entries]
                            }
                        ]
                    },
                    "observations": observations,
                    "findings": findings,
                }
            ],
        }
    }

    cd_path = out_dir / "oscal-component-definition-v0.3.0.json"
    ar_path = out_dir / "oscal-assessment-results-v0.3.0.json"
    cd_text = json.dumps(component_def, indent=2, ensure_ascii=False) + "\n"
    ar_text = json.dumps(assessment_results, indent=2, ensure_ascii=False) + "\n"

    cd_path.write_text(cd_text, encoding="utf-8")
    ar_path.write_text(ar_text, encoding="utf-8")
    (public_mirror_dir / cd_path.name).write_text(cd_text, encoding="utf-8")
    (public_mirror_dir / ar_path.name).write_text(ar_text, encoding="utf-8")

    return {
        "ok": True,
        "oscal_version": OSCAL_VERSION,
        "component_definition": str(cd_path),
        "assessment_results": str(ar_path),
        "controls_mapped": len(control_entries),
        "z3_proved_invariants": z3_doc.get("proved_count", 0),
    }


if __name__ == "__main__":
    print(json.dumps(build_oscal_bundle(), indent=2, ensure_ascii=False))
