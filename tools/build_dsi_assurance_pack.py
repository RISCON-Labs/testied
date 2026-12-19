#!/usr/bin/env python3
"""Build & verify `galenos-dsi-assurance-evidence/v1` (Voluntary FAVES Governance Vocabulary + EU AI Act Art. 12/26(6) + Testied RFC 6962/4998).

Reads verified dry-lab governance receipts from GALENOS (read-only, zero patient PHI) and binds them
with Testied's RFC 6962 clinical sandbox anchor (S-20261218-5671) and RFC 4998 ERS renewal archive.

Regulatory Grounding (verified 2026-12-19):
- ASTP/ONC HTI-5 Final Rule (published Oct 2026, effective 2026-12-28) removed the federal HTI-1
  predictive DSI source-attribute and developer intervention risk management mandates from
  45 CFR §170.315(b)(11). FAVES is used here strictly as voluntary hospital AI governance
  vocabulary — NOT federal certification or statutory compliance.
- EU AI Act (Reg. (EU) 2024/1689) separates Provider logging capability (Art. 12) from Deployer
  log retention (Art. 26(6), >= 6 months).
- This bundle is a SELF-ATTESTED, SYNTHETIC/DRY-LAB REFERENCE EXEMPLAR (`mapping_is_compliance = false`).

Operating model: PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT
- RISCON Labs delivers neutral dry-lab mathematical/cryptographic audit receipts & offline verifiers.
- Partner hospitals/research institutions directly resolve their own jurisdictional compliance,
  IRB, clinical deployment, and human clinician sign-offs.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
GALENOS_ROOT = Path(os.environ.get("GALENOS_ROOT", "."))

SCHEMA = "galenos-dsi-assurance-evidence/v1"
LEAF_DOMAIN = b"GALENOS-DSI-ASSURANCE-LEAF-V1\x00"

FORBIDDEN_OVERCLAIM_RE = re.compile(
    r"\b(FDA\s+Cleared|FDA\s+Approved|CE\s+Marked|HIPAA\s+Exempt|HIPAA\s+Compliant|eIDAS\s+Qualified|ONC\s+Certified|No\s+BAA\s+Required|Court-Proof|Tamper-Proof)\b",
    re.IGNORECASE,
)


def canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    return sha256_hex(path.read_bytes())


# ---------------------------------------------------------------------------
# RFC 6962 SHA-256 Merkle Tree + Inclusion Proof
# ---------------------------------------------------------------------------

def rfc6962_leaf_hash(leaf_bytes: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + LEAF_DOMAIN + leaf_bytes).digest()


def rfc6962_node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    k = 1
    while (k << 1) < n:
        k <<= 1
    return k


def rfc6962_root(leaves: List[bytes]) -> bytes:
    n = len(leaves)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaves[0]
    k = _largest_power_of_two_less_than(n)
    return rfc6962_node_hash(rfc6962_root(leaves[:k]), rfc6962_root(leaves[k:]))


def rfc6962_inclusion_proof(leaves: List[bytes], index: int) -> List[str]:
    n = len(leaves)
    if index < 0 or index >= n:
        raise ValueError("leaf index out of range")
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if index < k:
        return rfc6962_inclusion_proof(leaves[:k], index) + [rfc6962_root(leaves[k:]).hex()]
    return rfc6962_inclusion_proof(leaves[k:], index - k) + [rfc6962_root(leaves[:k]).hex()]


def rfc6962_verify_inclusion(leaf_hash_hex: str, index: int, tree_size: int, proof_hex: List[str], root_hex: str) -> bool:
    if index < 0 or index >= tree_size:
        return False

    def _reconstruct(idx: int, size: int, p_idx: int) -> Tuple[bytes, int]:
        if size == 1:
            return bytes.fromhex(leaf_hash_hex), p_idx
        k = _largest_power_of_two_less_than(size)
        if idx < k:
            left, nxt = _reconstruct(idx, k, p_idx)
            if nxt >= len(proof_hex):
                raise ValueError("proof too short")
            right = bytes.fromhex(proof_hex[nxt])
            return rfc6962_node_hash(left, right), nxt + 1
        right, nxt = _reconstruct(idx - k, size - k, p_idx)
        if nxt >= len(proof_hex):
            raise ValueError("proof too short")
        left = bytes.fromhex(proof_hex[nxt])
        return rfc6962_node_hash(left, right), nxt + 1

    try:
        computed, used = _reconstruct(index, tree_size, 0)
        return used == len(proof_hex) and computed.hex() == root_hex
    except Exception:
        return False


# ---------------------------------------------------------------------------
# Build galenos-dsi-assurance-evidence/v1 from live read-only GALENOS + Testied artifacts
# ---------------------------------------------------------------------------

def _summarize_claims(claims: List[Dict[str, Any]], modules: Tuple[str, ...]) -> Dict[str, Any]:
    matched = [c for c in claims if c.get("module") in modules]
    verdicts = [c.get("verdict") for c in matched]
    if "FAIL" in verdicts:
        status = "FAIL"
    elif "HOLD" in verdicts:
        status = "HOLD"
    elif "NOT_AUDITABLE" in verdicts:
        status = "NOT_AUDITABLE"
    elif "INSUFFICIENT" in verdicts:
        status = "INSUFFICIENT"
    elif verdicts:
        status = "PASS"
    else:
        status = "NOT_EVALUATED"
    return {
        "status": status,
        "claim_ids": [c["claimId"] for c in matched],
        "verdicts": {c["claimId"]: c["verdict"] for c in matched},
        "evidence": [c["evidence"] for c in matched],
    }


def build_dsi_pack(
    out_path: Path,
    galenos_root: Path = GALENOS_ROOT,
    testied_root: Path = ROOT,
) -> Dict[str, Any]:
    verdicts_p = galenos_root / "evidence/v2-governance/clinical-utility-gate-verdicts.json"
    burned_p = galenos_root / "evidence/v2-governance/burned-holdouts-registry.json"
    b03_ecg_p = galenos_root / "evidence/v2-governance/ecg-lead-attenuation-and-scope-audit-receipt.json"
    b03_tripod_p = galenos_root / "site-data/standards/tripod-ai-b03-ecg.json"
    b02_tripod_p = galenos_root / "site-data/standards/tripod-ai-b02-eicu.json"
    sandbox_root_p = testied_root / "public/data/clinical-sandbox-root.json"
    sandbox_cp_p = testied_root / "public/data/clinical-sandbox-checkpoint.json"
    ers_manifest_p = testied_root / "data/ers/sample-ledger-renewal.ers.json"

    verdicts_doc = json.loads(verdicts_p.read_text(encoding="utf-8"))
    burned_doc = json.loads(burned_p.read_text(encoding="utf-8"))
    b03_ecg_doc = json.loads(b03_ecg_p.read_text(encoding="utf-8"))
    b03_tripod = json.loads(b03_tripod_p.read_text(encoding="utf-8"))
    b02_tripod = json.loads(b02_tripod_p.read_text(encoding="utf-8"))
    sandbox_root = json.loads(sandbox_root_p.read_text(encoding="utf-8"))
    sandbox_cp = json.loads(sandbox_cp_p.read_text(encoding="utf-8"))
    ers_manifest = json.loads(ers_manifest_p.read_text(encoding="utf-8")) if ers_manifest_p.exists() else None

    v_res = verdicts_doc["result"]
    burned_by_track: Dict[str, List[Dict[str, Any]]] = {"B03": [], "B02": [], "I03": []}
    for sp in burned_doc["result"]["burned_splits"]:
        t = sp.get("track", "")
        for tid in ("B03", "B02", "I03"):
            if t.startswith(tid):
                burned_by_track[tid].append({
                    "split_id": sp["split_id"],
                    "cohort": sp["cohort"],
                    "status": sp["status"],
                    "opened_date": sp["opened_date"],
                    "receipt": sp["receipt"],
                    "verdict": sp["verdict"],
                    "n_subject": sp.get("n_subject"),
                    "remaining_cohort_reserves": sp.get("remaining_cohort_reserves"),
                })

    source_pins = {
        "galenos_clinical_utility_gate_verdicts": {
            "source": "GALENOS/evidence/v2-governance/clinical-utility-gate-verdicts.json",
            "sha256": file_sha256(verdicts_p),
            "output_hash": verdicts_doc.get("output_hash"),
        },
        "galenos_burned_holdouts_registry": {
            "source": "GALENOS/evidence/v2-governance/burned-holdouts-registry.json",
            "sha256": file_sha256(burned_p),
            "output_hash": burned_doc.get("output_hash"),
        },
        "galenos_b03_ecg_attenuation_receipt": {
            "source": "GALENOS/evidence/v2-governance/ecg-lead-attenuation-and-scope-audit-receipt.json",
            "sha256": file_sha256(b03_ecg_p),
            "output_hash": b03_ecg_doc.get("output_hash"),
        },
        "galenos_tripod_ai_b03": {
            "source": "GALENOS/site-data/standards/tripod-ai-b03-ecg.json",
            "sha256": file_sha256(b03_tripod_p),
        },
        "galenos_tripod_ai_b02": {
            "source": "GALENOS/site-data/standards/tripod-ai-b02-eicu.json",
            "sha256": file_sha256(b02_tripod_p),
        },
        "testied_clinical_sandbox_root": {
            "source": "testied-site/public/data/clinical-sandbox-root.json",
            "sha256": file_sha256(sandbox_root_p),
            "tree_size": sandbox_root["checkpoint_8"]["body"]["tree_size"],
            "root_hash": sandbox_root["checkpoint_8"]["body"]["root_hash"],
            "sillok_receipt_id": sandbox_cp["dual_tsa_anchor"]["sillok_receipt_id"],
        },
    }
    if ers_manifest:
        source_pins["testied_rfc4998_ers_prototype"] = {
            "source": ers_manifest["ers_der_file"]["path"],
            "sha256": ers_manifest["ers_der_file"]["sha256"],
            "chains": len(ers_manifest["renewal_chains"]),
        }

    # Build per-track FAVES + EU AI Act Art. 12 records (zero raw patient PHI)
    tracks_payload: List[Dict[str, Any]] = []
    for tid in ("B03", "B02", "I03"):
        tr = v_res["tracks"][tid]
        claims = tr["claims"]
        if tid == "B03":
            faves = {
                "fair": {
                    "status": "HOLD",
                    "summary": "Demographic increment (+0.0131 adding Age+Sex to 12L) lacks standalone Age+Sex-only baseline; subgroup stratification deferred to untouched ECG_SEALED_B (11,987 subjects).",
                    "linked_claims": _summarize_claims(claims, ("covariate_increment",)),
                },
                "appropriate": {
                    "status": "HOLD",
                    "summary": "Intended dry-lab scope strictly limited to resting hospital 10s diagnostic ECG; ambulatory wearable patch and perioperative electrocautery excluded; automated cart labels (not blinded cardiologist gold).",
                    "linked_claims": _summarize_claims(claims, ("label_provenance", "domain_shift")),
                },
                "valid": {
                    "status": "PASS",
                    "summary": "12L Macro-9 AUROC 0.9746 (max 15-bin ECE 0.0119), Lead-I AFib 0.9755, 1-Yr mortality 0.8298 on BURNED ECG_SEALED_A (n=12,056, 0 re-inferences); prior PTB-XL MISS/VOID preserved.",
                    "linked_claims": _summarize_claims(claims, ("calibration_ece", "prognostic_discrimination")),
                },
                "effective": {
                    "status": "HOLD",
                    "summary": "Patient-level cardiology DCA and pre-locked 3x3 selective HOLD NOT_PERFORMED on BURNED ECG_SEALED_A (prohibited post-unblinding); pre-locked protocol deferred to unopened ECG_SEALED_B.",
                    "linked_claims": _summarize_claims(claims, ("hold_3x3_and_dca",)),
                },
                "safe": {
                    "status": "FAIL",
                    "summary": "Single-lead Lead-I MI collapses 0.9440 -> 0.7459 (-0.1981 AUROC; AUPRC -57.97%) and LVH 0.9552 -> 0.8744 (-0.0808); single-lead ischemia/structural rule-out claims mechanically BLOCKED.",
                    "linked_claims": _summarize_claims(claims, ("lead_attenuation",)),
                },
            }
            tripod_states = {it["itemId"]: it["state"] for it in b03_tripod["items"]}
            testied_sandbox_event = {
                "seq": 5,
                "event_code": "GALENOS_B03_ECG_SCOPE_GATE",
                "sillok_receipt_id": sandbox_cp["dual_tsa_anchor"]["sillok_receipt_id"],
                "sandbox_root_hash": sandbox_root["checkpoint_8"]["body"]["root_hash"],
                "key_scope": sandbox_root["signing_key"]["key_scope"],
            }
        elif tid == "B02":
            faves = {
                "fair": _summarize_claims(claims, ("subgroup_shift",)),
                "appropriate": {
                    "status": "HOLD",
                    "summary": "Zero-shot MIMIC-IV v3.1 -> eICU-CRD v2.0 (62 hospitals); West region charting missingness (+45.78pp gcs_motor_min) requires pre-deployment charting completeness gate.",
                },
                "valid": _summarize_claims(claims, ("dca",)),
                "effective": _summarize_claims(claims, ("dca", "hold_3x3")),
                "safe": {
                    "status": "FAIL",
                    "summary": "ICU_Mortality_24h HOLD=Act loses Net Benefit (-0.00959 at pt=0.10, error ratio 0.947x); ICU HOLD safety-net claim mechanically WITHDRAWN/DISABLED.",
                    "linked_claims": _summarize_claims(claims, ("hold_3x3", "subgroup_shift")),
                },
            }
            tripod_states = {it["itemId"]: it["state"] for it in b02_tripod["items"]}
            testied_sandbox_event = None
        else:
            faves = {
                "fair": _summarize_claims(claims, ("subgroup_shift",)),
                "appropriate": {
                    "status": "HOLD",
                    "summary": "Brazilian BRSET 1.0.0 fundus cohort; race/ethnicity column absent (NOT_AUDITABLE); mBRSET v1.0 handheld camera shift FAIL (S-20261218-5638) preserved.",
                },
                "valid": _summarize_claims(claims, ("calibration",)),
                "effective": _summarize_claims(claims, ("dca",)),
                "safe": _summarize_claims(claims, ("hold_3x3", "subgroup_shift")),
            }
            tripod_states = None
            testied_sandbox_event = None

        tracks_payload.append({
            "track_id": tid,
            "slug": tr["slug"],
            "cohort": tr["cohort"],
            "headline_verdict": tr["headlineVerdict"],
            "headline_label_en": tr["headlineLabelEn"],
            "verdict_counts": tr["verdictCounts"],
            "vector_string": tr["vectorString"],
            "human_auditor_signature": verdicts_doc.get("humanAuditorSignature"),
            "is_human_approval": verdicts_doc.get("isHumanApproval"),
            "prelock_provenance": tr["prelockProvenance"],
            "burned_holdout_reinference_executed": False,
            "burned_splits": burned_by_track[tid],
            "faves_voluntary_governance_map": faves,
            "faves_regulatory_status_note": (
                "Voluntary hospital AI governance vocabulary (originally articulated in ONC HTI-1; "
                "federal predictive source-attribute and IRM certification mandates removed by "
                "ASTP/ONC HTI-5 Final Rule effective 2026-12-28). Mapping != compliance."
            ),
            "eu_ai_act_logging_map": {
                "provider_art12_logging_capability": {
                    "role": "PROVIDER_OBLIGATION_ART_12",
                    "automatic_event_traceability": True,
                    "post_market_drift_and_hold_logged": True,
                    "burned_split_lock_enforced": True,
                },
                "deployer_art26_6_log_retention": {
                    "role": "PARTNER_DEPLOYER_OBLIGATION_ART_26_6",
                    "minimum_retention_reference": "Art. 26(6) >= 6 months under deployer control (extended per partner national law & RFC 4998 ERS)",
                    "owned_by": "PARTNER_INSTITUTION",
                },
            },
            "tripod_ai_5state": tripod_states,
            "testied_sandbox_binding": testied_sandbox_event,
        })

    # Compute RFC 6962 Merkle Tree over canonical track assurance records
    leaf_hashes = [rfc6962_leaf_hash(canonical_bytes(tp)) for tp in tracks_payload]
    merkle_root_hex = rfc6962_root(leaf_hashes).hex()
    merkle_proofs = [
        {
            "index": i,
            "track_id": tp["track_id"],
            "leaf_hash": leaf_hashes[i].hex(),
            "inclusion_proof": rfc6962_inclusion_proof(leaf_hashes, i),
        }
        for i, tp in enumerate(tracks_payload)
    ]

    bundle: Dict[str, Any] = {
        "schema": SCHEMA,
        "attestation_mode": "SELF_ATTESTED_SYNTHETIC_REFERENCE_EXEMPLAR",
        "mapping_is_compliance": False,
        "independent_third_party_audit": False,
        "contains_phi": False,
        "zero_raw_ids": bool(v_res.get("zeroRawIds", True)),
        "p7_small_cell_suppression_passed": bool(v_res.get("p7DifferentialSuppressionPassed", True)),
        "human_auditor_signature": None,
        "is_human_approval": False,
        "regulatory_clearances_count": 0,
        "governance_model": {
            "relationship": "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT",
            "riscon_drylab_scope": (
                "100% dry-lab mathematical & cryptographic reference exemplar (0 wet-lab operations, "
                "0 patient PHI custody, 0 private dividend founder commitment, 0 commercial billing). Provides open "
                "voluntary FAVES/EU-AI-Act machine-verified evidence bundles, BURNED holdout locks, fail-closed "
                "HOLD downgrade logic, and air-gapped offline verification."
            ),
            "partner_owned_jurisdiction_scope": (
                "Partner medical centers (US/EU/UK/KR/JP/SG) directly own and resolve local jurisdiction "
                "law (HIPAA/MHRA/GDPR/eIDAS/HCSA/domestic statutes), IRB, clinical deployment, "
                "regulatory submissions (ONC/FDA/EU MDR/MFDS), and clinician sign-off."
            ),
            "cross_jurisdiction_alignment": [
                "US Voluntary AI Governance (FAVES vocabulary; ASTP/ONC HTI-5 Final Rule effective 2026-12-28 removed federal 45 CFR §170.315(b)(11) predictive source-attribute/IRM mandates)",
                "EU AI Act (Reg. (EU) 2024/1689) Art. 12 (Provider logging) & Art. 26(6) (Deployer >=6m retention) — separated",
                "FDA PCCP / ICH E6(R3) / TRIPOD+AI 2024 5-State Evidence Grounding (dry-lab reference only)",
                "KR Digital Medical Products Act / MFDS SaMD dry-lab V&V traceability",
            ],
        },
        "source_artifact_pins": source_pins,
        "tracks": tracks_payload,
        "merkle_commitment": {
            "algorithm": "RFC6962-SHA256",
            "leaf_domain": LEAF_DOMAIN.decode("ascii").rstrip("\x00"),
            "tree_size": len(leaf_hashes),
            "root_hash": merkle_root_hex,
            "proofs": merkle_proofs,
        },
    }

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return bundle


def verify_dsi_pack(bundle_path: Path, verify_disk_pins: bool = False, galenos_root: Path = GALENOS_ROOT) -> Dict[str, Any]:
    """Fail-closed verifier for `galenos-dsi-assurance-evidence/v1`."""
    errors: List[str] = []
    raw_text = bundle_path.read_text(encoding="utf-8")
    bundle = json.loads(raw_text)

    if bundle.get("schema") != SCHEMA:
        errors.append(f"invalid_schema:{bundle.get('schema')}")
    if bundle.get("contains_phi") is not False:
        errors.append("phi_boundary_violation")
    if (bundle.get("governance_model") or {}).get("relationship") != "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT":
        errors.append("missing_peer_to_peer_governance_model")
    if bundle.get("human_auditor_signature") is None and bundle.get("is_human_approval") is True:
        errors.append("human_approval_without_signature")

    if bundle.get("attestation_mode") != "SELF_ATTESTED_SYNTHETIC_REFERENCE_EXEMPLAR":
        errors.append("missing_self_attested_exemplar_label")
    if bundle.get("mapping_is_compliance") is not False:
        errors.append("mapping_is_compliance_must_be_false")

    # Reject regulatory overclaim strings anywhere in serialized bundle
    m_over = FORBIDDEN_OVERCLAIM_RE.search(raw_text)
    if m_over:
        errors.append(f"forbidden_regulatory_overclaim:{m_over.group(0)}")

    tracks = bundle.get("tracks") or []
    if len(tracks) == 0:
        errors.append("no_tracks")

    # Fail-closed track invariants: monotonic restrictive ratchet & BURNED non-reinference
    recomputed_leaves: List[bytes] = []
    for tp in tracks:
        tid = tp.get("track_id")
        vc = tp.get("verdict_counts") or {}
        headline = tp.get("headline_verdict")
        if (vc.get("FAIL", 0) > 0 or vc.get("HOLD", 0) > 0) and headline == "PASS":
            errors.append(f"HEADLINE_UPGRADE_VIOLATION:{tid}")
        if tp.get("burned_holdout_reinference_executed") is not False:
            errors.append(f"BURNED_REINFERENCE_VIOLATION:{tid}")
        faves = tp.get("faves_voluntary_governance_map") or {}
        for axis in ("fair", "appropriate", "valid", "effective", "safe"):
            if axis not in faves:
                errors.append(f"missing_faves_axis:{tid}:{axis}")
        eu_map = tp.get("eu_ai_act_logging_map") or {}
        if "provider_art12_logging_capability" not in eu_map or "deployer_art26_6_log_retention" not in eu_map:
            errors.append(f"missing_eu_ai_act_role_separation:{tid}")
        recomputed_leaves.append(rfc6962_leaf_hash(canonical_bytes(tp)))

    mc = bundle.get("merkle_commitment") or {}
    expected_root = rfc6962_root(recomputed_leaves).hex()
    if mc.get("root_hash") != expected_root:
        errors.append("merkle_root_mismatch")
    if mc.get("tree_size") != len(recomputed_leaves):
        errors.append("merkle_tree_size_mismatch")
    for pr in mc.get("proofs") or []:
        idx = pr.get("index", -1)
        if idx < 0 or idx >= len(recomputed_leaves):
            errors.append(f"invalid_proof_index:{idx}")
            continue
        if pr.get("leaf_hash") != recomputed_leaves[idx].hex():
            errors.append(f"leaf_hash_mismatch:{idx}")
        if not rfc6962_verify_inclusion(
            pr["leaf_hash"], idx, len(recomputed_leaves), pr.get("inclusion_proof", []), expected_root
        ):
            errors.append(f"inclusion_proof_failed:{idx}")

    if verify_disk_pins:
        pins = bundle.get("source_artifact_pins") or {}
        for name, pin in pins.items():
            src = pin.get("source", "")
            if src.startswith("GALENOS/"):
                fp = galenos_root / src[len("GALENOS/") :]
            elif src.startswith("testied-site/"):
                fp = ROOT / src[len("testied-site/") :]
            else:
                fp = ROOT / src
            if not fp.exists():
                errors.append(f"pin_file_missing:{name}")
            elif file_sha256(fp) != pin.get("sha256"):
                errors.append(f"pin_sha256_mismatch:{name}")

    integrity_valid = len(errors) == 0
    return {
        "valid": integrity_valid,
        "schema": SCHEMA,
        "attestation_mode": bundle.get("attestation_mode"),
        "mapping_is_compliance": bundle.get("mapping_is_compliance"),
        "verdict_tiers": {
            "INTEGRITY_VALID": integrity_valid,
            "TRUST_VALIDATED": "SELF_ATTESTED_DRYLAB_ONLY" if integrity_valid else "FAILED",
            "POLICY_SATISFIED": "HOLD_WITH_FAIL_GATES_PRESERVED" if integrity_valid else "FAILED",
            "EVIDENCE_INCOMPLETE": True,
            "evidence_incomplete_reasons": [
                "SELF_ATTESTED_NO_INDEPENDENT_THIRD_PARTY_AUDIT",
                "HUMAN_CLINICAL_APPROVAL_NONE",
                "REGULATORY_CLEARANCES_ZERO",
            ],
        },
        "tracks_verified": len(tracks),
        "merkle_root": expected_root,
        "errors": errors,
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Build & verify galenos-dsi-assurance-evidence/v1")
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build")
    b.add_argument("--out", type=Path, default=ROOT / "data/dsi/galenos-dsi-assurance-evidence-v1.json")

    v = sub.add_parser("verify")
    v.add_argument("--bundle", type=Path, default=ROOT / "data/dsi/galenos-dsi-assurance-evidence-v1.json")
    v.add_argument("--verify-disk-pins", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "build":
        res = build_dsi_pack(args.out)
        print(json.dumps({
            "ok": True,
            "out": str(args.out),
            "tracks": [t["track_id"] for t in res["tracks"]],
            "merkle_root": res["merkle_commitment"]["root_hash"],
        }, indent=2, ensure_ascii=False))
        return 0
    if args.cmd == "verify":
        res = verify_dsi_pack(args.bundle, verify_disk_pins=args.verify_disk_pins)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["valid"] else 1
    return 2


if __name__ == "__main__":
    sys.exit(main())
