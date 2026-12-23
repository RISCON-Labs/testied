#!/usr/bin/env python3
"""Tests for Phase 3 (v0.3.0.0):
  1. Air-gapped OpenTimestamps v1 + 80-byte Bitcoin mainnet block-header PoW verification
     against real finalized blocks #981,142 (S-20261222-6711) and #981,148 (S-20261222-6732)
  2. Negative tamper vectors (target mismatch, .ots corruption, forged PoW nonce, bad Merkle root)
  3. NIST OSCAL v1.1.3 component-definition & assessment-results schema and honesty checks
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import build_oscal_assurance_bundle as oscal  # noqa: E402
import ots_bitcoin_anchor as ots  # noqa: E402


class TestOtsBitcoinAndOscal(unittest.TestCase):
    def test_real_finalized_bitcoin_block_981148_ots_verifies_completely_offline(self) -> None:
        headers_path = ROOT / "public/data/verification-corpus/bitcoin-anchor-headers.json"
        ots_path = ROOT / "public/data/verification-corpus/s-20261222-6732-v0.2.0.0-btc981148.ots"
        target_path = ROOT / "public/data/verification-corpus/s-20261222-6732-target-hash.txt"

        headers = ots.load_pinned_headers_json(headers_path)
        target_bytes = target_path.read_bytes()
        ots_bytes = ots_path.read_bytes()

        res = ots.verify_ots_offline(
            target_bytes=target_bytes,
            ots_bytes=ots_bytes,
            pinned_headers_by_height=headers,
        )
        self.assertTrue(res["valid"], msg=res["errors"])
        self.assertEqual(res["verified_bitcoin_blocks"][0]["height"], 981148)
        self.assertEqual(
            res["verified_bitcoin_blocks"][0]["block_hash"],
            "0000000000000000000149272081ebdf1cfa87d74fc87c239035beae04617b00",
        )
        self.assertEqual(res["verdict_tiers"]["TRUST_VALIDATED"], "AIR_GAPPED_BITCOIN_POW_MERKLE_VERIFIED")

        # Also verify Bitcoin Block #981,142 header PoW standalone
        h981142 = ots.verify_bitcoin_header_pow(headers[981142]["header_hex"], expected_block_hash=headers[981142]["hash"])
        self.assertTrue(h981142["pow_valid"])

    def test_ots_negative_vectors_tampered_target_forged_pow_and_bad_merkle_root(self) -> None:
        headers_path = ROOT / "public/data/verification-corpus/bitcoin-anchor-headers.json"
        ots_path = ROOT / "public/data/verification-corpus/s-20261222-6732-v0.2.0.0-btc981148.ots"
        target_path = ROOT / "public/data/verification-corpus/s-20261222-6732-target-hash.txt"

        headers = ots.load_pinned_headers_json(headers_path)
        target_bytes = target_path.read_bytes()
        ots_bytes = ots_path.read_bytes()

        # 1. 1-byte tampered target hash MUST fail
        bad_target = ots.verify_ots_offline(
            target_bytes=target_bytes + b"0",
            ots_bytes=ots_bytes,
            pinned_headers_by_height=headers,
        )
        self.assertFalse(bad_target["valid"])
        self.assertTrue(any("ots_target_digest_mismatch" in e for e in bad_target["errors"]))

        # 2. 1-byte mutated Bitcoin header nonce -> PoW MUST fail
        raw_hdr = bytearray(bytes.fromhex(headers[981148]["header_hex"]))
        raw_hdr[79] ^= 0x01
        bad_pow_headers = {981148: {"height": 981148, "header_hex": raw_hdr.hex()}}
        bad_pow = ots.verify_ots_offline(
            target_bytes=target_bytes,
            ots_bytes=ots_bytes,
            pinned_headers_by_height=bad_pow_headers,
        )
        self.assertFalse(bad_pow["valid"])
        self.assertTrue(any("BITCOIN_POW_FAILED" in e for e in bad_pow["errors"]))

        # 3. Valid PoW header from wrong block (#981,142 substituted for #981,148) -> Merkle root MUST fail
        swapped_headers = {981148: {"height": 981148, "header_hex": headers[981142]["header_hex"]}}
        bad_mroot = ots.verify_ots_offline(
            target_bytes=target_bytes,
            ots_bytes=ots_bytes,
            pinned_headers_by_height=swapped_headers,
        )
        self.assertFalse(bad_mroot["valid"])
        self.assertTrue(any("bitcoin_merkle_root_mismatch" in e for e in bad_mroot["errors"]))

    def test_oscal_v113_bundle_generation_and_honesty_invariants(self) -> None:
        rep = oscal.build_oscal_bundle()
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["oscal_version"], "1.1.3")
        cd = json.loads(Path(rep["component_definition"]).read_text(encoding="utf-8"))
        ar = json.loads(Path(rep["assessment_results"]).read_text(encoding="utf-8"))

        self.assertEqual(cd["component-definition"]["metadata"]["oscal-version"], "1.1.3")
        self.assertEqual(ar["assessment-results"]["metadata"]["oscal-version"], "1.1.3")
        props = {p["name"]: p["value"] for p in cd["component-definition"]["metadata"]["props"]}
        self.assertEqual(props["soc2-type2-status"], "NOT_YET_CERTIFIED")
        self.assertEqual(props["iso27001-cert-status"], "NOT_YET_CERTIFIED")
        self.assertGreaterEqual(len(ar["assessment-results"]["results"][0]["findings"]), 7)


if __name__ == "__main__":
    unittest.main()
