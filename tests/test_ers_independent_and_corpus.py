#!/usr/bin/env python3
"""Independent 2nd-implementation (asn1crypto) RFC 4998 ERS cross-verification
and public positive/negative verification corpus tests."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PUB = ROOT / "public"
sys.path.insert(0, str(ROOT / "tools"))

import verify_ers_independent as ind  # noqa: E402
import build_dsi_assurance_pack as dsi  # noqa: E402
import build_verification_corpus as cor  # noqa: E402


class TestIndependentErsAndCorpus(unittest.TestCase):
    MANIFEST_PATH = PUB / "data/verification-corpus/corpus-manifest.json"

    def test_positive_ers_vectors_pass_independent_asn1crypto_verifier(self):
        manifest = json.loads(self.MANIFEST_PATH.read_text(encoding="utf-8"))
        for vec in manifest["positive_vectors"]:
            if vec["type"] != "RFC4998_ERS":
                continue
            res = ind.verify_ers_independent(
                PUB / vec["ledger"].lstrip("/"),
                PUB / vec["ers"].lstrip("/"),
            )
            self.assertTrue(res["valid"], msg=f"{vec['id']} failed: {res['errors']}")
            self.assertEqual(res["verdict_tiers"]["INTEGRITY_VALID"], vec["expected_integrity_valid"])
            self.assertEqual(res["verdict_tiers"]["TRUST_VALIDATED"], vec["expected_trust_validated"])
            self.assertEqual(res["verdict_tiers"]["POLICY_SATISFIED"], vec["expected_policy_satisfied"])
            self.assertEqual(res["verdict_tiers"]["EVIDENCE_INCOMPLETE"], vec["expected_evidence_incomplete"])

    def test_negative_ers_vectors_rejected_by_independent_verifier(self):
        manifest = json.loads(self.MANIFEST_PATH.read_text(encoding="utf-8"))
        for vec in manifest["negative_vectors"]:
            if vec["type"] != "RFC4998_ERS":
                continue
            kwargs = {}
            if "wrong_digicert_ca" in vec:
                kwargs["digicert_ca"] = PUB / vec["wrong_digicert_ca"].lstrip("/")
            res = ind.verify_ers_independent(
                PUB / vec["ledger"].lstrip("/"),
                PUB / vec["ers"].lstrip("/"),
                **kwargs,
            )
            self.assertFalse(res["valid"], msg=f"Negative vector {vec['id']} unexpectedly passed!")
            self.assertFalse(res["verdict_tiers"]["INTEGRITY_VALID"])
            self.assertTrue(len(res["errors"]) >= 1)

    def test_positive_and_negative_dsi_vectors(self):
        manifest = json.loads(self.MANIFEST_PATH.read_text(encoding="utf-8"))
        for vec in manifest["positive_vectors"]:
            if vec["type"] != "GALENOS_DSI_EXEMPLAR":
                continue
            res = dsi.verify_dsi_pack(PUB / vec["bundle"].lstrip("/"))
            self.assertTrue(res["valid"], msg=res["errors"])
            self.assertEqual(res["merkle_root"], vec["merkle_root"])
        for vec in manifest["negative_vectors"]:
            if vec["type"] != "GALENOS_DSI_EXEMPLAR":
                continue
            res = dsi.verify_dsi_pack(PUB / vec["bundle"].lstrip("/"))
            self.assertFalse(res["valid"], msg=f"Negative DSI vector {vec['id']} unexpectedly passed!")

    def test_public_corpus_has_zero_leaks_or_hospital_names(self):
        files = []
        for sub in ("data/ers", "data/dsi", "data/keys/tsa", "data/verification-corpus"):
            files.extend(p for p in (PUB / sub).rglob("*") if p.is_file())
        leaks = cor.scan_public_files(files)
        self.assertEqual(leaks, [], msg=f"Public allowlist leak scan failed: {leaks}")


if __name__ == "__main__":
    unittest.main()
