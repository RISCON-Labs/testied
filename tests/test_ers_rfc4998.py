#!/usr/bin/env python3
"""Unit & tamper-detection tests for Testied RFC 4998 ERS renewal prototype."""
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import ers_rfc4998 as ers  # noqa: E402


class TestErsRfc4998(unittest.TestCase):
    def test_sample_ledger_ers_verifies_offline(self):
        res = ers.verify_ers_bundle(
            ROOT / "public/data/sample-ledger.json",
            ROOT / "data/ers/sample-ledger-renewal.ers",
        )
        self.assertTrue(res["valid"], msg=f"Unexpected errors: {res['errors']}")
        self.assertEqual(res["chains_verified"], 2)
        self.assertEqual(res["algorithms"], ["sha256", "sha384"])
        self.assertEqual(len(res["errors"]), 0)

    def test_delivery_ledger_ers_verifies_offline(self):
        res = ers.verify_ers_bundle(
            ROOT / "public/data/delivery-sample.json",
            ROOT / "data/ers/delivery-sample-renewal.ers",
        )
        self.assertTrue(res["valid"], msg=f"Unexpected errors: {res['errors']}")
        self.assertEqual(res["chains_verified"], 2)
        self.assertEqual(res["algorithms"], ["sha256", "sha384"])

    def test_1byte_source_ledger_tamper_fails_both_chains(self):
        orig = (ROOT / "public/data/sample-ledger.json").read_text(encoding="utf-8")
        tampered = orig.replace("No fall, no injury", "No fall, no injurx")
        self.assertNotEqual(orig, tampered)
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tampered.json"
            p.write_text(tampered, encoding="utf-8")
            res = ers.verify_ers_bundle(p, ROOT / "data/ers/sample-ledger-renewal.ers")
            self.assertFalse(res["valid"])
            self.assertIn("chain0_ats1_missing_leaf:source_ledger_bytes", res["errors"])
            self.assertIn("chain1_ats0_missing_leaf:source_ledger_bytes_sha384", res["errors"])

    def test_tampered_historical_freetsa_record_token_detected(self):
        ledger = json.loads((ROOT / "public/data/sample-ledger.json").read_text(encoding="utf-8"))
        # Flip one base64 char inside record 1's FreeTSA token
        tok = ledger["records"][0]["tsa_token_b64"]
        flipped = ("A" if tok[20] != "A" else "B")
        ledger["records"][0]["tsa_token_b64"] = tok[:20] + flipped + tok[21:]
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "tampered-rec.json"
            p.write_text(json.dumps(ledger), encoding="utf-8")
            res = ers.verify_ers_bundle(p, ROOT / "data/ers/sample-ledger-renewal.ers")
            self.assertFalse(res["valid"])
            self.assertTrue(any("missing_record_token:seq=1" in e for e in res["errors"]))

    def test_tampered_ers_der_rejected(self):
        raw = bytearray((ROOT / "data/ers/sample-ledger-renewal.ers").read_bytes())
        raw[-10] ^= 0x01
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.ers"
            p.write_bytes(bytes(raw))
            res = ers.verify_ers_bundle(ROOT / "public/data/sample-ledger.json", p)
            self.assertFalse(res["valid"])

    def test_partial_hashtree_lexicographic_order_invariance(self):
        a = ers.digest_bytes("sha256", b"alpha")
        b = ers.digest_bytes("sha256", b"beta")
        c = ers.digest_bytes("sha256", b"gamma")
        r1 = ers.rfc4998_reduce_hashtree("sha256", [[a, b, c]])
        r2 = ers.rfc4998_reduce_hashtree("sha256", [[c, a, b]])
        self.assertEqual(r1, r2)

    def test_preservation_at_risk_threshold_triggers(self):
        # Using a very large warn_days threshold guarantees PRESERVATION_AT_RISK triggers deterministically
        chk = ers.check_cert_expiry_risk(ROOT / "data/keys/tsa/digicert_root_g4.pub.pem", warn_days=365 * 50)
        self.assertTrue(chk["ok"])
        self.assertEqual(chk["status"], "PRESERVATION_AT_RISK")

    def test_manifest_declares_peer_to_peer_boundary(self):
        m = json.loads((ROOT / "data/ers/sample-ledger-renewal.ers.json").read_text(encoding="utf-8"))
        self.assertEqual(m["governance_model"]["relationship"], "PEER_TO_PEER_CO_PROTOCOL_NOT_VENDOR_CLIENT")
        self.assertEqual(m["ers_der_file"]["openssl_asn1parse_ok"], True)
        self.assertEqual(m["renewal_chains"][0]["renewal_type"], "INITIAL_PLUS_TIMESTAMP_RENEWAL_RFC4998_S5_2")
        self.assertEqual(m["renewal_chains"][0]["stamps"][1]["role"], "TIMESTAMP_RENEWAL_RFC4998_S5_2")
        self.assertEqual(m["trust_and_revocation_disclosure"]["tsa_qualification_scope"], "PUBLIC_RFC3161_NON_QUALIFIED_NOT_EIDAS_QTSP")
        self.assertFalse(m["trust_and_revocation_disclosure"]["renewal_cures_unverified_initial_revocation"])


if __name__ == "__main__":
    unittest.main()
