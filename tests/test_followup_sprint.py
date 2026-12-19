#!/usr/bin/env python3
"""Tests for Follow-up Sprint deliverables:
  1. Real OpenSSL 4.1.0 Ed25519 + ML-DSA-65 (FIPS 204) + SLH-DSA-SHA2-128s (FIPS 205) hybrid signing
  2. Dual-unforgeability adversarial tamper tests (1-byte payload, Ed25519-only break, ML-DSA-only break, key swap)
  3. Partner Rulepack Conformance Validator across US/KR/EU/JP/SG + INV-12 strictest-ceiling resolution
"""
import base64
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import pqc_hybrid_signer as pqc  # noqa: E402
import rulepack_conformance as rc  # noqa: E402


class TestPqcHybridSigner(unittest.TestCase):
    def test_real_ed25519_mldsa65_slhdsa_roundtrip_and_dual_unforgeability(self):
        payload = b"testied-all-medical-records-checkpoint-v0.1.5.0"
        kp = pqc.generate_hybrid_keypair(include_slh_dsa=True)
        rec = pqc.sign_hybrid(payload, kp, key_scope="DEMO-KEY-NOT-FOR-PRODUCTION")
        self.assertEqual(rec["signatures"]["ed25519"]["signature_bytes"], 64)
        self.assertEqual(rec["signatures"]["ml_dsa_65"]["signature_bytes"], 3309)
        self.assertEqual(rec["signatures"]["slh_dsa_sha2_128s"]["signature_bytes"], 7856)

        ok = pqc.verify_hybrid(payload, rec)
        self.assertTrue(ok["valid"], msg=ok["errors"])
        self.assertEqual(ok["algorithms_verified"], ["ed25519", "ml_dsa_65", "slh_dsa_sha2_128s"])

        # 1. Payload 1-byte tamper MUST fail ALL algorithms
        bad_payload = pqc.verify_hybrid(payload + b"x", rec)
        self.assertFalse(bad_payload["valid"])
        self.assertIn("payload_sha256_mismatch", bad_payload["errors"])

        # 2. Tamper ONLY Ed25519 signature (ML-DSA-65 remains intact) -> MUST fail closed
        rec_bad_ed = copy.deepcopy(rec)
        ed_raw = bytearray(base64.b64decode(rec_bad_ed["signatures"]["ed25519"]["signature_b64"]))
        ed_raw[0] ^= 0x01
        rec_bad_ed["signatures"]["ed25519"]["signature_b64"] = base64.b64encode(bytes(ed_raw)).decode("ascii")
        v_ed = pqc.verify_hybrid(payload, rec_bad_ed)
        self.assertFalse(v_ed["valid"])
        self.assertIn("ed25519_signature_invalid", v_ed["errors"])

        # 3. Tamper ONLY ML-DSA-65 signature (Ed25519 remains intact) -> MUST fail closed (INV-09)
        rec_bad_ml = copy.deepcopy(rec)
        ml_raw = bytearray(base64.b64decode(rec_bad_ml["signatures"]["ml_dsa_65"]["signature_b64"]))
        ml_raw[10] ^= 0x01
        rec_bad_ml["signatures"]["ml_dsa_65"]["signature_b64"] = base64.b64encode(bytes(ml_raw)).decode("ascii")
        v_ml = pqc.verify_hybrid(payload, rec_bad_ml)
        self.assertFalse(v_ml["valid"])
        self.assertIn("ml_dsa_65_signature_invalid", v_ml["errors"])

        # 4. Cross-key substitution (verify with another ML-DSA-65 public key) -> MUST fail
        other_kp = pqc.generate_hybrid_keypair(include_slh_dsa=False)
        v_swap = pqc.verify_hybrid(payload, rec, trusted_mldsa65_pub_pem=other_kp["ml_dsa_65"]["public_key_pem"])
        self.assertFalse(v_swap["valid"])
        self.assertIn("ml_dsa_65_pubkey_fingerprint_mismatch", v_swap["errors"])

    def test_public_demo_pqc_receipt_verifies_offline(self):
        rec_p = ROOT / "public/data/pqc/pqc-hybrid-demo-receipt.json"
        rec = json.loads(rec_p.read_text(encoding="utf-8"))
        payload = (ROOT / "public/data/clinical-sandbox-root.json").read_bytes()
        ver = pqc.verify_hybrid(payload, rec)
        self.assertTrue(ver["valid"], msg=ver["errors"])
        self.assertEqual(rec["key_scope"], "DEMO-KEY-NOT-FOR-PRODUCTION")


class TestRulepackConformanceAndPrecedence(unittest.TestCase):
    def test_all_repo_rulepacks_and_skeletons_conform(self):
        packs = sorted((ROOT / "rules").rglob("*.json"))
        self.assertGreaterEqual(len(packs), 5)
        for p in packs:
            res = rc.validate_rulepack_conformance(p)
            self.assertTrue(res["valid"], msg=f"{p}: {res['errors']}")

    def test_strictest_ceiling_wins_inv12(self):
        r = rc.resolve_strictest_ceiling(federal_max_hours=24, state_max_hours=12, hospital_policy_max_hours=8)
        self.assertTrue(r["resolved"])
        self.assertEqual(r["effective_max_hours"], 8.0)
        self.assertEqual(r["governing_source"], "hospital_policy")
        empty = rc.resolve_strictest_ceiling()
        self.assertFalse(empty["resolved"])
        self.assertEqual(empty["verdict_tier"], "EVIDENCE_INCOMPLETE")

    def test_overclaim_rulepack_rejected(self):
        bad = {
            "schema": rc.REQUIRED_SCHEMA,
            "rulepack_id": "bad-pack",
            "authority_status": "NON_AUTHORITATIVE_REFERENCE",
            "jurisdiction": "US",
            "statute_ref": "HIPAA Compliant guarantee",
            "verified_date_utc": "2026-12-19",
            "ownership_boundary": rc.REQUIRED_OWNERSHIP,
            "relationship": rc.REQUIRED_RELATIONSHIP,
            "record_types": ["ALL"],
            "modes": {"M1": {}},
        }
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.json"
            p.write_text(json.dumps(bad), encoding="utf-8")
            res = rc.validate_rulepack_conformance(p)
            self.assertFalse(res["valid"])
            self.assertIn("forbidden_regulatory_overclaim_detected", res["errors"])


if __name__ == "__main__":
    unittest.main()
