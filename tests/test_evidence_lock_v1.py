#!/usr/bin/env python3
"""Phase 1 Evidence Lock Verification Suite (30 Clean + 30 Tampered/Missing + 3-Run Determinism).

Verifies `tools/evidence_lock_v1.py` offline against a freshly built Testied Independent Exit Bundle:
  - 30 distinct clean evidence lock records -> 30/30 PASS (0 false rejects)
  - 30 distinct tampered / missing / parser-differential / scope-bypass vectors -> 30/30 BLOCK (0 false passes)
  - 3 independent full runs on identical inputs -> 100% identical verdicts, error codes, and lock SHA-256s
"""
from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_exit_bundle as beb  # noqa: E402
import evidence_lock_v1 as elock  # noqa: E402

WORKFLOW_BYTES = b"testied-evidence-lock-workflow/v1|offline-exit-bundle|deterministic"
ENV_DESCRIPTOR = {
    "verifier_id": "testied-evidence-lock",
    "verifier_version": "1.0.0",
    "runtime_mode": "offline_airgapped",
}
SCOPE_OBJ = {
    "engagement_id": "testied-exit-bundle-phase1",
    "authorization_ref": "TESTIED-OFFLINE-SELF-AUDIT-V1",
    "enforcement_mode": "machine_enforced",
    "allowed_targets": [
        "evidence/",
        "corpus/",
        "formal/",
        "governance/",
        "rulepacks-non-authoritative/",
        "trust-anchors/",
        "verifiers/",
    ],
}
SCOPE_BYTES = json.dumps(SCOPE_OBJ, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _make_clean_cases(bundle_dir: Path):
    """Build 30 distinct valid evidence-lock records spanning real Exit Bundle artifacts."""
    manifest = json.loads((bundle_dir / "MANIFEST.json").read_text(encoding="utf-8"))
    all_files = [item["path"] for item in manifest["files"]]
    # Exclude the negative corpus file used as control_ref + select 30 clean artifacts (or span slices)
    neg_ctrl_path = "corpus/neg01-tampered-ward-ledger.json"
    neg_ctrl_sha = elock.sha256_bytes((bundle_dir / neg_ctrl_path).read_bytes())
    neg_lock = elock.build_evidence_lock(
        bundle_dir,
        neg_ctrl_path,
        WORKFLOW_BYTES,
        SCOPE_BYTES,
        ENV_DESCRIPTOR,
        metadata={"case_id": "NEG-CTRL-01", "role": "equivalent_negative_control"},
        verdict="BLOCK",
        reason=["TAMPERED_NEGATIVE_CONTROL"],
    )
    # Tamper expected raw_sha256 to clean sample-ledger digest so verifier dynamically proves rejection
    neg_lock["raw_sha256"] = elock.sha256_bytes((bundle_dir / "evidence/sample-ledger.json").read_bytes())
    neg_lock["lock_sha256"] = elock.compute_lock_digest(neg_lock)
    control_ref = {
        "control_id": "neg01-tampered-ward-ledger",
        "control_path": neg_ctrl_path,
        "control_raw_sha256": neg_ctrl_sha,
        "expected_verdict": "BLOCK",
        "observed_verdict": "BLOCK",
        "control_lock_record": neg_lock,
    }

    # Filter out negative corpus files and files that legitimately mention Track-C regulatory marker strings
    clean_pool = []
    for rel in all_files:
        if rel.startswith("corpus/neg"):
            continue
        raw = (bundle_dir / rel).read_bytes()
        if rel.lower().endswith(".json") or raw.lstrip().startswith((b"{", b"[")):
            try:
                parsed = elock.strict_json_loads(raw)
                if elock.contains_track_c_marker(parsed) is not None:
                    continue
            except elock.EvidenceLockError:
                continue
        else:
            try:
                if elock.contains_track_c_marker(raw.decode("utf-8")) is not None:
                    continue
            except UnicodeDecodeError:
                pass
        clean_pool.append(rel)

    assert len(clean_pool) >= 15, f"Expected >=15 clean bundle artifacts, got {len(clean_pool)}"

    cases = []
    idx = 0
    while len(cases) < 30:
        rel = clean_pool[idx % len(clean_pool)]
        raw = (bundle_dir / rel).read_bytes()
        pass_num = idx // len(clean_pool)
        span_len = min(24, len(raw))
        span_off = min(pass_num * 16, max(0, len(raw) - span_len))
        meta = {
            "case_id": f"CLEAN-{len(cases) + 1:02d}",
            "artifact_path": rel,
            "byte_len": len(raw),
            "slice_round": pass_num,
        }
        rec = elock.build_evidence_lock(
            bundle_dir,
            rel,
            WORKFLOW_BYTES,
            SCOPE_BYTES,
            ENV_DESCRIPTOR,
            metadata=meta,
            control_ref=control_ref,
            quote_spans=[(span_off, span_len)],
            verdict="PASS",
            reason=["VERIFIED_OFFLINE_CLEAN"],
        )
        cases.append((meta["case_id"], rec))
        idx += 1
    return cases


def _make_tampered_cases(bundle_dir: Path, base_clean_record: dict):
    """Build 30 distinct tampered, missing, scope-bypass, and parser-differential negative vectors."""
    wf_sha = elock.sha256_bytes(WORKFLOW_BYTES)
    env_sha = elock.compute_environment_sha256(ENV_DESCRIPTOR)

    def _clone(rec=None):
        return copy.deepcopy(rec if rec is not None else base_clean_record)

    def _rehash(rec):
        rec["lock_sha256"] = elock.compute_lock_digest(rec)
        return rec

    vectors = []

    # 1. 1-byte raw disk tamper (copy artifact to evidence/tampered_01.json, lock original, flip 1 byte)
    t01 = bundle_dir / "evidence/tampered_01.json"
    orig_bytes = (bundle_dir / "evidence/sample-ledger.json").read_bytes()
    t01.write_bytes(orig_bytes)
    r01 = elock.build_evidence_lock(
        bundle_dir, "evidence/tampered_01.json", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T01"}, control_ref=base_clean_record["control_ref"], quote_spans=[(0, 16)],
    )
    t01.write_bytes(orig_bytes[:-1] + (b" " if orig_bytes[-1:] != b" " else b"\n"))
    vectors.append(("T01_raw_1byte_tail_flip", r01, wf_sha, SCOPE_BYTES, env_sha, "raw_sha256_mismatch"))

    # 2. Whitespace-only JSON reformat (same semantic JSON, different raw bytes) -> MUST fail raw_sha256
    t02 = bundle_dir / "evidence/tampered_02.json"
    t02.write_bytes(b'{"a":1,"b":2}')
    r02 = elock.build_evidence_lock(
        bundle_dir, "evidence/tampered_02.json", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T02"}, control_ref=base_clean_record["control_ref"], quote_spans=[(0, 8)],
    )
    t02.write_bytes(b'{ "a": 1, "b": 2 }')
    vectors.append(("T02_whitespace_reformat_raw_drift", r02, wf_sha, SCOPE_BYTES, env_sha, "raw_sha256_mismatch"))

    # 3. Verbatim quote 1-byte tamper (even after re-hashing lock_sha256)
    r03 = _clone()
    qhex = r03["quotes"][0]["quote_hex"]
    flipped = ("%02x" % (int(qhex[:2], 16) ^ 0x01)) + qhex[2:]
    r03["quotes"][0]["quote_hex"] = flipped
    vectors.append(("T03_quote_verbatim_1byte_drift", _rehash(r03), wf_sha, SCOPE_BYTES, env_sha, "quote_0_verbatim_bytes_mismatch"))

    # 4. Quote SHA-256 mismatch
    r04 = _clone()
    r04["quotes"][0]["quote_sha256"] = "0" * 64
    vectors.append(("T04_quote_sha256_mismatch", _rehash(r04), wf_sha, SCOPE_BYTES, env_sha, "quote_0_sha256_mismatch"))

    # 5. Quote out-of-bounds span
    r05 = _clone()
    r05["quotes"][0]["offset"] = 99_999_999
    vectors.append(("T05_quote_out_of_bounds", _rehash(r05), wf_sha, SCOPE_BYTES, env_sha, "quote_0_out_of_bounds"))

    # 6. Quote negative offset
    r06 = _clone()
    r06["quotes"][0]["offset"] = -1
    vectors.append(("T06_quote_negative_offset", _rehash(r06), wf_sha, SCOPE_BYTES, env_sha, "quote_0_invalid_span"))

    # 7. Quote bool masquerading as int (Python isinstance(True, int) trap!)
    r07 = _clone()
    r07["quotes"][0]["length"] = True
    vectors.append(("T07_quote_bool_int_trap", _rehash(r07), wf_sha, SCOPE_BYTES, env_sha, "quote_0_invalid_span"))

    # 8. Missing workflow_sha256
    r08 = _clone()
    r08.pop("workflow_sha256")
    vectors.append(("T08_missing_workflow_sha256", _rehash(r08), wf_sha, SCOPE_BYTES, env_sha, "workflow_sha256_mismatch"))

    # 9. Workflow snapshot drift (verifier expects updated workflow)
    vectors.append(("T09_workflow_snapshot_drift", _clone(), elock.sha256_bytes(b"drifted-workflow"), SCOPE_BYTES, env_sha, "workflow_sha256_mismatch"))

    # 10. Missing scope_sha256
    r10 = _clone()
    r10.pop("scope_sha256")
    vectors.append(("T10_missing_scope_sha256", _rehash(r10), wf_sha, SCOPE_BYTES, env_sha, "scope_sha256_mismatch"))

    # 11. Human-only scope (enforcement_mode != machine_enforced, Decepticon #1686 class)
    human_scope = json.dumps({
        "engagement_id": "human-only",
        "authorization_ref": "EMAIL-OK",
        "enforcement_mode": "human_display_only",
        "allowed_targets": ["evidence/"],
    }).encode("utf-8")
    vectors.append(("T11_human_only_scope_denied", _clone(), wf_sha, human_scope, env_sha, "scope_not_machine_enforced"))

    # 12. Wildcard scope target ("*") denied
    wild_scope = json.dumps({
        "engagement_id": "wild",
        "authorization_ref": "AUTH-1",
        "enforcement_mode": "machine_enforced",
        "allowed_targets": ["*"],
    }).encode("utf-8")
    vectors.append(("T12_wildcard_scope_denied", _clone(), wf_sha, wild_scope, env_sha, "scope_invalid_target_entry"))

    # 13. Artifact outside allowed machine scope prefix
    narrow_scope = json.dumps({
        "engagement_id": "narrow",
        "authorization_ref": "AUTH-2",
        "enforcement_mode": "machine_enforced",
        "allowed_targets": ["formal/"],
    }, sort_keys=True, separators=(",", ":")).encode("utf-8")
    r13 = _clone()
    r13["scope_sha256"] = elock.sha256_bytes(narrow_scope)
    vectors.append(("T13_artifact_out_of_scope", _rehash(r13), wf_sha, narrow_scope, env_sha, "artifact_out_of_machine_scope"))

    # 14. Environment pin drift
    vectors.append(("T14_environment_pin_drift", _clone(), wf_sha, SCOPE_BYTES, elock.sha256_bytes(b"other-env"), "environment_sha256_mismatch"))

    # 15. Metadata mutated without updating metadata_sha256
    r15 = _clone()
    r15["metadata"]["tampered"] = True
    vectors.append(("T15_metadata_tampered", _rehash(r15), wf_sha, SCOPE_BYTES, env_sha, "metadata_sha256_mismatch"))

    # 16. Metadata removed
    r16 = _clone()
    r16.pop("metadata")
    vectors.append(("T16_metadata_missing", _rehash(r16), wf_sha, SCOPE_BYTES, env_sha, "metadata_missing_or_invalid"))

    # 17. control_ref missing on PASS verdict
    r17 = _clone()
    r17["control_ref"] = None
    vectors.append(("T17_control_ref_missing_for_pass", _rehash(r17), wf_sha, SCOPE_BYTES, env_sha, "control_ref_missing_for_pass"))

    # 18. control_ref observed_verdict is PASS instead of BLOCK (broken negative control)
    r18 = _clone()
    r18["control_ref"]["observed_verdict"] = "PASS"
    vectors.append(("T18_control_ref_not_rejected", _rehash(r18), wf_sha, SCOPE_BYTES, env_sha, "control_ref_must_be_rejected_negative_control"))

    # 19. control_ref file digest mismatch
    r19 = _clone()
    r19["control_ref"]["control_raw_sha256"] = "f" * 64
    vectors.append(("T19_control_ref_sha_mismatch", _rehash(r19), wf_sha, SCOPE_BYTES, env_sha, "control_ref_file_sha256_mismatch"))

    # 20. Missing artifact file on disk
    r20 = _clone()
    r20["artifact_path"] = "evidence/nonexistent-999.json"
    vectors.append(("T20_missing_artifact_file", _rehash(r20), wf_sha, SCOPE_BYTES, env_sha, "raw_read_error:"))

    # 21. Path traversal attempt ("../MANIFEST.json")
    r21 = _clone()
    r21["artifact_path"] = "evidence/../MANIFEST.json"
    vectors.append(("T21_path_traversal_dotdot", _rehash(r21), wf_sha, SCOPE_BYTES, env_sha, "unsafe_path_segment:.."))

    # 22. Absolute path escape attempt
    r22 = _clone()
    r22["artifact_path"] = "/etc/hosts"
    vectors.append(("T22_absolute_path_escape", _rehash(r22), wf_sha, SCOPE_BYTES, env_sha, "invalid_relative_path"))

    # 23. Symlink escape inside allowed folder (O_NOFOLLOW defense)
    sym_path = bundle_dir / "evidence/symlink_escape.json"
    sym_path.symlink_to(bundle_dir / "MANIFEST.json")
    r23 = _clone()
    r23["artifact_path"] = "evidence/symlink_escape.json"
    vectors.append(("T23_symlink_escape_nofollow", _rehash(r23), wf_sha, SCOPE_BYTES, env_sha, "raw_read_error:"))

    # 24. Unauthorized verdict enum drift (e.g. "APPROVED" outside PASS/HOLD/BLOCK)
    r24 = _clone()
    r24["verdict"] = "APPROVED"
    vectors.append(("T24_verdict_enum_drift", _rehash(r24), wf_sha, SCOPE_BYTES, env_sha, "verdict_enum_invalid"))

    # 25. Empty reason list
    r25 = _clone()
    r25["reason"] = []
    vectors.append(("T25_empty_reason_list", _rehash(r25), wf_sha, SCOPE_BYTES, env_sha, "reason_invalid"))

    # 26. Schema version drift
    r26 = _clone()
    r26["schema"] = "testied-evidence-lock/v999"
    vectors.append(("T26_schema_mismatch", _rehash(r26), wf_sha, SCOPE_BYTES, env_sha, "schema_mismatch"))

    # 27. Lock digest tampered (without matching compute_lock_digest)
    r27 = _clone()
    r27["lock_sha256"] = "a" * 64
    vectors.append(("T27_lock_sha256_tampered", r27, wf_sha, SCOPE_BYTES, env_sha, "lock_sha256_mismatch"))

    # 28. JSON duplicate-key parser differential attack
    t28 = bundle_dir / "evidence/dup_key.json"
    t28.write_bytes(b'{"status":"safe","status":"tampered"}')
    r28 = elock.build_evidence_lock(
        bundle_dir, "evidence/dup_key.json", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T28"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T28_json_duplicate_key_rejected", r28, wf_sha, SCOPE_BYTES, env_sha, "duplicate_json_key:status"))

    # 29. Track-C JSON Unicode escape bypass attempt (\u0034\u0032_CFR_PART_2) -> MUST fail closed post-decode!
    t29 = bundle_dir / "evidence/trackc_unicode_bypass.json"
    t29.write_bytes(b'{"tags":["\\u0034\\u0032_CFR_PART_2"],"note":"escaped"}')
    r29 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_unicode_bypass.json", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T29"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T29_trackc_unicode_escape_blocked", r29, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    # 30. Track-C fullwidth NFKC homoglyph bypass attempt ("４２_CFR_PART_2") -> MUST fail closed post-NFKC!
    t30 = bundle_dir / "evidence/trackc_nfkc_bypass.json"
    t30.write_bytes('{"tags":["\uff14\uff12_CFR_PART_2"]}'.encode("utf-8"))
    r30 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_nfkc_bypass.json", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T30"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T30_trackc_nfkc_homoglyph_blocked", r30, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    # 31. Track-C uppercase .JSON extension bypass (regression for Kimi K3.1 cross-audit HIGH)
    t31 = bundle_dir / "evidence/trackc_upper.JSON"
    t31.write_bytes(b'{"note":"42 CFR Part 2"}')
    r31 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_upper.JSON", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T31"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T31_uppercase_json_ext_trackc_blocked", r31, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    # 32. Track-C zero-width U+200B Cf bypass (regression for DeepSeek-V4-Pro cross-audit MEDIUM)
    t32 = bundle_dir / "evidence/trackc_zwsp.json"
    t32.write_bytes('{"tags":["42\u200b_CFR_PART_2"]}'.encode("utf-8"))
    r32 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_zwsp.json", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T32"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T32_zero_width_u200b_trackc_blocked", r32, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    # 33. Self-referential control_ref pointing at clean artifact itself (regression for Kimi K3.1 MEDIUM)
    r33 = _clone()
    r33["control_ref"]["control_path"] = r33["artifact_path"]
    r33["control_ref"]["control_raw_sha256"] = r33["raw_sha256"]
    vectors.append(("T33_self_referential_control_ref_denied", _rehash(r33), wf_sha, SCOPE_BYTES, env_sha, "control_ref_self_reference_denied"))

    # 34. Fake control_lock_record that actually passes instead of failing closed (anti-self-claim)
    r34 = _clone()
    clean_other = elock.build_evidence_lock(
        bundle_dir, "evidence/delivery-sample.json", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T34-fake-ctrl"}, verdict="BLOCK", reason=["SELF_DECLARED_ONLY"],
    )
    r34["control_ref"] = {
        "control_id": "fake-passing-ctrl",
        "control_path": "evidence/delivery-sample.json",
        "control_raw_sha256": clean_other["raw_sha256"],
        "expected_verdict": "BLOCK",
        "observed_verdict": "BLOCK",
        "control_lock_record": clean_other,
    }
    vectors.append(("T34_fake_passing_control_lock_denied", _rehash(r34), wf_sha, SCOPE_BYTES, env_sha, "control_ref_negative_control_unexpectedly_passed"))

    # 35. UTF-8 BOM + JSON Unicode escape in non-.json extension (regression for Kimi R2 HIGH 1)
    t35 = bundle_dir / "evidence/trackc_bom.txt"
    t35.write_bytes(b'\xef\xbb\xbf{"note":"\\u0034\\u0032_CFR_PART_2"}')
    r35 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_bom.txt", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T35"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T35_utf8_bom_escaped_json_txt_blocked", r35, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    # 36. Unicode Variation Selector U+FE00 (Mn category) Track-C bypass (regression for Kimi R2 HIGH 2)
    t36 = bundle_dir / "evidence/trackc_vs.json"
    t36.write_bytes('{"note":"psychotherapy\ufe00_notes"}'.encode("utf-8"))
    r36 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_vs.json", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T36"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T36_variation_selector_mn_trackc_blocked", r36, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:psychotherapy_notes"))

    # 37. Garbage/malformed control_lock_record {"artifact_path": ...} (regression for Kimi R2 MEDIUM)
    r37 = _clone()
    r37["control_ref"]["control_lock_record"] = {"artifact_path": r37["control_ref"]["control_path"]}
    vectors.append(("T37_garbage_control_lock_record_denied", _rehash(r37), wf_sha, SCOPE_BYTES, env_sha, "control_ref_lock_record_verdict_must_be_block"))

    # 38. UTF-16 (BOM) escaped JSON in non-.json file (regression for Kimi R3 HIGH)
    t38 = bundle_dir / "evidence/trackc_utf16.txt"
    t38.write_bytes('{"note":"\\u0034\\u0032_CFR_PART_2"}'.encode("utf-16"))
    r38 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_utf16.txt", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T38"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T38_utf16_bom_escaped_json_blocked", r38, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    # 39. BOM-less UTF-16LE escaped JSON in non-.json file
    t39 = bundle_dir / "evidence/trackc_utf16le.bin"
    t39.write_bytes('{"note":"\\u0034\\u0032_CFR_PART_2"}'.encode("utf-16-le"))
    r39 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_utf16le.bin", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T39"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T39_utf16le_bomless_escaped_json_blocked", r39, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    # 40. UTF-32 (BOM) escaped JSON in non-.json file
    t40 = bundle_dir / "evidence/trackc_utf32.dat"
    t40.write_bytes('{"note":"\\u0034\\u0032_CFR_PART_2"}'.encode("utf-32"))
    r40 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_utf32.dat", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T40"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T40_utf32_bom_escaped_json_blocked", r40, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    # 41. Non-ASCII BOM-less UTF-16LE JSON in non-.json file (Kimi final-pass counterexample verified blocked)
    t41 = bundle_dir / "evidence/trackc_utf16le_nonascii.txt"
    t41.write_bytes('{"note":"é","classification":"42 CFR Part 2"}'.encode("utf-16-le"))
    r41 = elock.build_evidence_lock(
        bundle_dir, "evidence/trackc_utf16le_nonascii.txt", WORKFLOW_BYTES, SCOPE_BYTES, ENV_DESCRIPTOR,
        metadata={"case": "T41"}, control_ref=base_clean_record["control_ref"],
    )
    vectors.append(("T41_utf16le_nonascii_blocked", r41, wf_sha, SCOPE_BYTES, env_sha, "track_c_hard_block:42_cfr_part_2"))

    assert len(vectors) == 41, f"Expected 41 negative vectors, got {len(vectors)}"
    return vectors


class TestEvidenceLockPhase1(unittest.TestCase):
    def test_phase1_30_clean_30_tampered_and_3run_determinism(self):
        wf_sha = elock.sha256_bytes(WORKFLOW_BYTES)
        env_sha = elock.compute_environment_sha256(ENV_DESCRIPTOR)

        with tempfile.TemporaryDirectory() as td:
            bundle_dir = Path(td) / "exit-bundle"
            built = beb.build_exit_bundle(bundle_dir)
            self.assertTrue(built["ok"])

            clean_cases = _make_clean_cases(bundle_dir)
            tampered_cases = _make_tampered_cases(bundle_dir, clean_cases[0][1])

            run_snapshots = []
            for run_idx in range(3):
                snap = []
                # 30/30 Clean MUST PASS
                for cid, rec in clean_cases:
                    res = elock.verify_evidence_lock(
                        rec, bundle_dir,
                        expected_workflow_sha256=wf_sha,
                        scope_bytes=SCOPE_BYTES,
                        expected_environment_sha256=env_sha,
                    )
                    self.assertTrue(res["valid"], f"[run {run_idx}] {cid} failed: {res['errors']}")
                    self.assertEqual(res["verdict"], "PASS")
                    snap.append((cid, res["valid"], res["verdict"], tuple(res["errors"]), res["lock_sha256"]))

                # 30/30 Tampered/Missing/Bypass MUST BLOCK
                for tid, rec, w_s, sc_b, e_s, expected_err in tampered_cases:
                    res = elock.verify_evidence_lock(
                        rec, bundle_dir,
                        expected_workflow_sha256=w_s,
                        scope_bytes=sc_b,
                        expected_environment_sha256=e_s,
                    )
                    self.assertFalse(res["valid"], f"[run {run_idx}] {tid} FALSE PASS!")
                    self.assertEqual(res["verdict"], "BLOCK")
                    self.assertTrue(
                        any(expected_err in err for err in res["errors"]),
                        f"[run {run_idx}] {tid} missing '{expected_err}' in {res['errors']}",
                    )
                    snap.append((tid, res["valid"], res["verdict"], tuple(res["errors"]), res["lock_sha256"]))

                run_snapshots.append(snap)

            # 100% 3-run determinism across all 71 vectors (30 clean + 41 tampered/bypass)
            self.assertEqual(len(run_snapshots[0]), 71)
            self.assertEqual(run_snapshots[0], run_snapshots[1])
            self.assertEqual(run_snapshots[1], run_snapshots[2])

    def test_length_prefixed_lock_digest_no_delimiter_collision(self):
        base = {
            "schema": elock.SCHEMA_ID,
            "artifact_path": "a",
            "workflow_sha256": "b:c",
            "scope_sha256": "0" * 64,
            "raw_sha256": "0" * 64,
            "metadata_sha256": "0" * 64,
            "environment_sha256": "0" * 64,
            "control_ref": None,
            "quotes": [],
            "verdict": "HOLD",
            "reason": ["TEST"],
        }
        shifted = copy.deepcopy(base)
        shifted["artifact_path"] = "a:b"
        shifted["workflow_sha256"] = "c"
        self.assertNotEqual(elock.compute_lock_digest(base), elock.compute_lock_digest(shifted))

    def test_negative_trace_expiry_and_environment_binding(self):
        env_sha = elock.compute_environment_sha256(ENV_DESCRIPTOR)
        trace = {
            "schema": elock.NEG_TRACE_SCHEMA_ID,
            "environment_sha256": env_sha,
            "target_revision": "rev-abc123",
            "expires_at_epoch_s": 2_000_000_000,
            "observation": "No bypass observed under strict O_NOFOLLOW policy",
        }
        ok = elock.verify_negative_trace(
            trace, expected_environment_sha256=env_sha,
            expected_target_revision="rev-abc123", current_epoch_s=1_900_000_000,
        )
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["verdict"], "HOLD")

        expired = elock.verify_negative_trace(
            trace, expected_environment_sha256=env_sha,
            expected_target_revision="rev-abc123", current_epoch_s=2_000_000_001,
        )
        self.assertFalse(expired["valid"])
        self.assertIn("negative_trace_expired", expired["errors"])

        wrong_rev = elock.verify_negative_trace(
            trace, expected_environment_sha256=env_sha,
            expected_target_revision="rev-new999", current_epoch_s=1_900_000_000,
        )
        self.assertFalse(wrong_rev["valid"])
        self.assertIn("negative_trace_revision_mismatch", wrong_rev["errors"])

        wrong_env = elock.verify_negative_trace(
            trace, expected_environment_sha256="1" * 64,
            expected_target_revision="rev-abc123", current_epoch_s=1_900_000_000,
        )
        self.assertFalse(wrong_env["valid"])
        self.assertIn("negative_trace_environment_mismatch", wrong_env["errors"])

    def test_exit_bundle_reproduce_script_passes_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            bundle_dir = Path(td) / "exit-bundle"
            beb.build_exit_bundle(bundle_dir)
            proc = subprocess.run(
                ["bash", str(bundle_dir / "REPRODUCE.sh")],
                capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            self.assertIn("EVIDENCE_LOCK_V1_OK:", proc.stdout)
            self.assertIn("EXIT_BUNDLE_ALL_CHECKS_PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
