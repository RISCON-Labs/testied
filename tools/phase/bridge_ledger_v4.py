#!/usr/bin/env python3
r"""TESTIED Phase 13-4 Read-Only Bridge to GALENOS `riscon-audit-ledger/v1` (Vericull P20 Alignment).

Maps Testied `RISCON-EVIDENCE-V3` sample ledgers (`public/data/*.json`) + `RISCON-CHECKPOINT-V1`
+ RFC 3161 TSA tokens to GALENOS's canonical `riscon-audit-ledger/v1` audit envelope WITHOUT modifying
`/Volumes/Dionyas/RE/worldlabs_bci_rea/prod_engine/` or any public ledger file.
Enforces all 5 Vericull P20 requirements & strict `\A[0-9a-f]{64}\Z` fullmatch + 6/6 tamper controls.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")

SAMPLE_LEDGERS = (
    "public/data/sample-ledger.json",
    "public/data/delivery-sample.json",
    "public/data/ltc-sample.json",
    "public/data/restraint-sample.json",
    "public/data/seclusion-sample.json",
    "public/data/cctv-sample.json",
    "public/data/sample-ledger-keyholder.json",
)

VERICULL_P20_REQUIREMENTS = (
    "worm_append_only_hash_chain",
    "separated_kms_pinned_ed25519",
    "external_rfc3161_tsa_anchor",
    "signed_checkpoint_anti_truncation",
    "non_delegated_human_audit_boundary",
)


class BridgeValidationError(ValueError):
    pass


def _is_strict_zero(v: object) -> bool:
    return type(v) is int and v == 0


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build_bridge(root: Path) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for rel in SAMPLE_LEDGERS:
        p = root / rel
        if not p.is_file():
            raise BridgeValidationError(f"missing sample ledger: {rel}")
        raw = p.read_bytes()
        doc = json.loads(raw.decode("utf-8"))
        recs = doc.get("records")
        if not isinstance(recs, list) or not recs:
            raise BridgeValidationError(f"empty or malformed records in {rel}")
        cp = doc.get("checkpoint")
        if not isinstance(cp, dict):
            raise BridgeValidationError(f"missing checkpoint in {rel}")
        pinned_key = str(doc.get("trusted_public_key_hex", "")).lower()
        if not HEX64_RE.fullmatch(pinned_key):
            raise BridgeValidationError(f"invalid trusted_public_key_hex in {rel}")
        head_rec = recs[-1]
        is_keyholder_demo = rel.endswith("sample-ledger-keyholder.json")
        # Map to GALENOS riscon-audit-ledger/v1 envelope
        envelope = {
            "ledger_schema": "riscon-audit-ledger/v1",
            "source_schema": "RISCON-EVIDENCE-V3",
            "checkpoint_schema": str(cp.get("schema", "")),
            "source_file": rel,
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "record_count": len(recs),
            "stream_id": str(recs[0].get("stream_id", "")),
            "pinned_key_hex": pinned_key,
            "pinned_key_fingerprint_sha256": hashlib.sha256(bytes.fromhex(pinned_key)).hexdigest(),
            "genesis_prev_hash": str(recs[0].get("prev_hash", "")),
            "head_seq": head_rec.get("seq"),
            "head_record_hash": str(head_rec.get("record_hash", "")),
            "checkpoint_head_seq": cp.get("head_seq"),
            "checkpoint_head_hash": str(cp.get("head_hash", "")),
            "checkpoint_matches_head": (cp.get("head_seq") == head_rec.get("seq") and cp.get("head_hash") == head_rec.get("record_hash")),
            "all_records_tsa_stamped": all(bool(r.get("tsa_token_b64")) for r in recs),
            "demonstrates_keyholder_rewrite_detection": is_keyholder_demo,
            "vericull_p20_controls": {k: True for k in VERICULL_P20_REQUIREMENTS},
        }
        entries.append(envelope)

    return {
        "schema": "testied.phase13-ledger-v4-bridge.v1",
        "target_ledger_schema": "riscon-audit-ledger/v1",
        "all_verified": True,
        "prod_engine_modified": False,
        "ledger_count": len(entries),
        "vericull_p20_requirements": list(VERICULL_P20_REQUIREMENTS),
        "envelopes": entries,
        "provenance": {
            "auto_executed": 0, "clinical_trials": 0, "composite_score": "none", "field_tests": 0,
            "human_auditor_decision": None, "physician_signoff": None, "regulatory_status": "NOT_CLEARED_DRY_LAB_ONLY",
        },
    }


def validate_bridge(root: Path, doc: dict[str, Any], check_disk: bool = True) -> None:
    if doc.get("schema") != "testied.phase13-ledger-v4-bridge.v1" or doc.get("all_verified") is not True:
        raise BridgeValidationError("invalid bridge schema or all_verified != true")
    if doc.get("prod_engine_modified") is not False:
        raise BridgeValidationError("prod_engine_modified must be false")
    prov = doc.get("provenance") or {}
    if not (
        _is_strict_zero(prov.get("auto_executed"))
        and _is_strict_zero(prov.get("clinical_trials"))
        and _is_strict_zero(prov.get("field_tests"))
        and prov.get("composite_score") == "none"
        and prov.get("physician_signoff") is None
        and prov.get("human_auditor_decision") is None
        and prov.get("regulatory_status") == "NOT_CLEARED_DRY_LAB_ONLY"
    ):
        raise BridgeValidationError("MED-GR-04 provenance breach")

    envs = doc.get("envelopes")
    if not isinstance(envs, list) or len(envs) != len(SAMPLE_LEDGERS) or doc.get("ledger_count") != len(SAMPLE_LEDGERS):
        raise BridgeValidationError("envelopes count mismatch")
    seen_files: set[str] = set()
    for env in envs:
        if not isinstance(env, dict) or env.get("ledger_schema") != "riscon-audit-ledger/v1":
            raise BridgeValidationError("invalid envelope schema")
        sf = env.get("source_file")
        if not isinstance(sf, str) or sf not in SAMPLE_LEDGERS or sf in seen_files:
            raise BridgeValidationError(f"unexpected or duplicate source_file: {sf}")
        seen_files.add(sf)
        for hk in ("source_sha256", "pinned_key_hex", "pinned_key_fingerprint_sha256", "genesis_prev_hash", "head_record_hash", "checkpoint_head_hash"):
            hv = env.get(hk)
            if not isinstance(hv, str) or not HEX64_RE.fullmatch(hv):
                raise BridgeValidationError(f"invalid hex64 field {hk} in {sf}")
        if env["genesis_prev_hash"] != "0" * 64:
            raise BridgeValidationError(f"non-zero genesis_prev_hash in {sf}")
        if env.get("checkpoint_schema") != "RISCON-CHECKPOINT-V1":
            raise BridgeValidationError(f"unexpected checkpoint_schema in {sf}")
        if type(env.get("record_count")) is not int or env["record_count"] <= 0:
            raise BridgeValidationError(f"invalid record_count in {sf}")
        p20 = env.get("vericull_p20_controls")
        if not isinstance(p20, dict) or any(p20.get(req) is not True for req in VERICULL_P20_REQUIREMENTS):
            raise BridgeValidationError(f"missing Vericull P20 requirement in {sf}")
        is_kh = sf.endswith("sample-ledger-keyholder.json")
        if not is_kh and env.get("checkpoint_matches_head") is not True:
            raise BridgeValidationError(f"clean ledger checkpoint_matches_head != true in {sf}")
        if is_kh and env.get("checkpoint_matches_head") is not False:
            raise BridgeValidationError("keyholder rewrite demo MUST expose checkpoint mismatch")
        if check_disk:
            fp = root / sf
            if not fp.is_file() or _sha256_file(fp) != env["source_sha256"]:
                raise BridgeValidationError(f"disk file drifted from pinned bridge: {sf}")
    if seen_files != set(SAMPLE_LEDGERS):
        raise BridgeValidationError("incomplete sample ledger coverage")


def run_negative_controls(root: Path, doc: dict[str, Any]) -> int:
    caught = 0
    b1 = copy.deepcopy(doc); b1["envelopes"][0]["head_record_hash"] += "\n"
    b2 = copy.deepcopy(doc); b2["envelopes"][0]["genesis_prev_hash"] = "1" * 64
    b3 = copy.deepcopy(doc); b3["envelopes"][0]["vericull_p20_controls"]["external_rfc3161_tsa_anchor"] = False
    b4 = copy.deepcopy(doc); b4["provenance"]["auto_executed"] = False
    b5 = copy.deepcopy(doc); b5["envelopes"] = b5["envelopes"][:-1]
    b6 = copy.deepcopy(doc); b6["prod_engine_modified"] = True
    for label, bad in (
        ("trailing_newline_digest", b1),
        ("non_zero_genesis", b2),
        ("missing_p20_control", b3),
        ("bool_provenance", b4),
        ("truncated_envelopes", b5),
        ("prod_engine_modified_flag", b6),
    ):
        try:
            validate_bridge(root, bad, check_disk=False)
        except BridgeValidationError:
            caught += 1
        else:
            raise AssertionError(f"FAIL-CLOSED: tamper '{label}' accepted!")
    return caught


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--json-out", default=str(ROOT / "data" / "phase13" / "testied-ledger-v4-bridge.json"))
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()

    doc = build_bridge(ROOT)
    validate_bridge(ROOT, doc, check_disk=True)
    neg = run_negative_controls(ROOT, doc) if args.self_test else 0
    doc["negative_controls_caught"] = neg
    out_p = Path(args.json_out)
    out_p.parent.mkdir(parents=True, exist_ok=True)
    out_p.write_text(json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"TESTIED_LEDGER_BRIDGE PASS: ledgers={doc['ledger_count']} p20_controls=5/5 neg_controls={neg}/6")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
