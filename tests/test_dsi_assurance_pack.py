#!/usr/bin/env python3
"""Unit & fail-closed invariant tests for galenos-dsi-assurance-evidence/v1."""
import copy
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_dsi_assurance_pack as dsi  # noqa: E402


class TestDsiAssurancePack(unittest.TestCase):
    BUNDLE = ROOT / "data/dsi/galenos-dsi-assurance-evidence-v1.json"

    def test_live_bundle_verifies_with_disk_pins(self):
        has_galenos = bool(os.environ.get("GALENOS_ROOT"))
        res = dsi.verify_dsi_pack(self.BUNDLE, verify_disk_pins=has_galenos)
        self.assertTrue(res["valid"], msg=f"Unexpected errors: {res['errors']}")
        self.assertEqual(res["tracks_verified"], 3)
        self.assertEqual(res["attestation_mode"], "SELF_ATTESTED_SYNTHETIC_REFERENCE_EXEMPLAR")
        self.assertFalse(res["mapping_is_compliance"])
        self.assertTrue(res["verdict_tiers"]["INTEGRITY_VALID"])
        self.assertEqual(res["verdict_tiers"]["TRUST_VALIDATED"], "SELF_ATTESTED_DRYLAB_ONLY")
        self.assertTrue(res["verdict_tiers"]["EVIDENCE_INCOMPLETE"])

    def test_headline_upgrade_from_hold_to_pass_blocked(self):
        b = json.loads(self.BUNDLE.read_text(encoding="utf-8"))
        # Attempt to conceal B03 Lead-I MI FAIL by upgrading headline to PASS
        b["tracks"][0]["headline_verdict"] = "PASS"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "forged.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            res = dsi.verify_dsi_pack(p)
            self.assertFalse(res["valid"])
            self.assertIn("HEADLINE_UPGRADE_VIOLATION:B03", res["errors"])
            self.assertIn("merkle_root_mismatch", res["errors"])

    def test_burned_reinference_flag_blocked(self):
        b = json.loads(self.BUNDLE.read_text(encoding="utf-8"))
        b["tracks"][0]["burned_holdout_reinference_executed"] = True
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "burned-viol.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            res = dsi.verify_dsi_pack(p)
            self.assertFalse(res["valid"])
            self.assertIn("BURNED_REINFERENCE_VIOLATION:B03", res["errors"])

    def test_regulatory_overclaim_wording_blocked(self):
        b = json.loads(self.BUNDLE.read_text(encoding="utf-8"))
        b["tracks"][0]["faves_voluntary_governance_map"]["valid"]["summary"] += " (FDA Cleared)"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "overclaim.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            res = dsi.verify_dsi_pack(p)
            self.assertFalse(res["valid"])
            self.assertTrue(any(e.startswith("forbidden_regulatory_overclaim:") for e in res["errors"]))
        b2 = json.loads(self.BUNDLE.read_text(encoding="utf-8"))
        b2["tracks"][0]["faves_voluntary_governance_map"]["valid"]["summary"] += " (HIPAA Compliant)"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "overclaim2.json"
            p.write_text(json.dumps(b2), encoding="utf-8")
            res2 = dsi.verify_dsi_pack(p)
            self.assertFalse(res2["valid"])
            self.assertTrue(any(e.startswith("forbidden_regulatory_overclaim:") for e in res2["errors"]))

    def test_human_approval_without_signature_blocked(self):
        b = json.loads(self.BUNDLE.read_text(encoding="utf-8"))
        b["is_human_approval"] = True
        b["human_auditor_signature"] = None
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "fake-approval.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            res = dsi.verify_dsi_pack(p)
            self.assertFalse(res["valid"])
            self.assertIn("human_approval_without_signature", res["errors"])

    def test_merkle_inclusion_proof_tamper_rejected(self):
        b = json.loads(self.BUNDLE.read_text(encoding="utf-8"))
        # Flip one hex digit in inclusion proof for B03
        pr = b["merkle_commitment"]["proofs"][0]["inclusion_proof"][0]
        b["merkle_commitment"]["proofs"][0]["inclusion_proof"][0] = ("0" if pr[0] != "0" else "1") + pr[1:]
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad-proof.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            res = dsi.verify_dsi_pack(p)
            self.assertFalse(res["valid"])
            self.assertIn("inclusion_proof_failed:0", res["errors"])

    def test_peer_to_peer_governance_enforced(self):
        b = json.loads(self.BUNDLE.read_text(encoding="utf-8"))
        self.assertEqual(b["governance_model"]["relationship"], "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT")
        self.assertFalse(b["contains_phi"])
        self.assertEqual(b["regulatory_clearances_count"], 0)
        b["governance_model"]["relationship"] = "VENDOR_CLIENT_BAA"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad-gov.json"
            p.write_text(json.dumps(b), encoding="utf-8")
            res = dsi.verify_dsi_pack(p)
            self.assertFalse(res["valid"])
            self.assertIn("missing_peer_to_peer_governance_model", res["errors"])


if __name__ == "__main__":
    unittest.main()
