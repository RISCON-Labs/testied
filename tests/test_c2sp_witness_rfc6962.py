#!/usr/bin/env python3
"""Tests for Phase 1 (v0.3.0.0): Standard C2SP tlog-witness wire protocol,
RFC 6962 §2.1.2 Merkle consistency proof generation/verification, 409 text/x.tlog.size,
422 historical-rewrite-under-growth rejection, and 403 untrusted log rejection.
"""
from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import tlog_witness_protocol as tw  # noqa: E402
import verify_witness_federation as vwf  # noqa: E402
import witness_node_server as wns  # noqa: E402


class TestC2SPWitnessRFC6962(unittest.TestCase):
    def test_rfc6962_consistency_proofs_across_many_sizes_and_tamper_rejection(self) -> None:
        leaves = [tw.rfc6962_leaf_hash(f"clinical-record-{i}".encode()) for i in range(25)]
        sizes = [0, 1, 2, 3, 4, 5, 7, 8, 9, 13, 16, 21, 25]
        roots = {s: tw.rfc6962_mth(leaves[:s]) for s in sizes}

        for i, m in enumerate(sizes):
            for n in sizes[i:]:
                proof = tw.prove_rfc6962_consistency(leaves, m, n)
                self.assertLessEqual(len(proof), 63)
                self.assertTrue(
                    tw.verify_rfc6962_consistency(m, roots[m], n, roots[n], proof),
                    msg=f"valid proof failed for {m}->{n}",
                )
                if 0 < m < n:
                    # Flip 1 bit in proof -> MUST fail
                    bad_proof = list(proof)
                    b0 = bytearray(bad_proof[0])
                    b0[0] ^= 0x01
                    bad_proof[0] = bytes(b0)
                    self.assertFalse(tw.verify_rfc6962_consistency(m, roots[m], n, roots[n], bad_proof))

                    # Mutate historical leaf 0 while growing -> MUST fail against true old_root
                    mut_leaves = list(leaves[:n])
                    mut_leaves[0] = tw.rfc6962_leaf_hash(b"TAMPERED-LEAF-0")
                    mut_root = tw.rfc6962_mth(mut_leaves)
                    mut_proof = tw.prove_rfc6962_consistency(mut_leaves, m, n)
                    self.assertFalse(tw.verify_rfc6962_consistency(m, roots[m], n, mut_root, mut_proof))

    def test_3_of_4_c2sp_ascii_wire_federation_consistency_409_422_and_403(self) -> None:
        origin = "testied.risconlabs.com/custody-log/v0.3"
        log_key_name = "testied.risconlabs.com/log-v0.3"
        log_priv = Ed25519PrivateKey.generate()
        log_pub = tw.ed25519_pubkey_bytes(log_priv)

        orgs = [
            ("w1", "witness.amc-a.example/v1", "Partner AMC A"),
            ("w2", "witness.amc-b.example/v1", "Partner AMC B"),
            ("w3", "witness.consortium.example/v1", "Academic Consortium C"),
            ("w4", "witness.riscon.example/v1", "RISCON Dry-Lab"),
        ]
        servers = []
        urls = []
        slots = []
        with tempfile.TemporaryDirectory() as td:
            for sid, wname, org in orgs:
                priv = Ed25519PrivateKey.generate()
                pub = tw.ed25519_pubkey_bytes(priv)
                slot = tw.WitnessSlot(sid, wname, "PARTNER_HOSPITAL_SLOT", org, pub, tw.c2sp_key_hash_v1(wname, 0x04, pub))
                store = wns.PersistentWitnessStore(
                    Path(td) / f"{sid}.sqlite3",
                    slot,
                    priv,
                    trusted_logs={origin: (log_key_name, log_pub)},
                )
                srv = wns.create_witness_http_server("127.0.0.1", 0, store)
                th = threading.Thread(target=srv.serve_forever, daemon=True)
                th.start()
                servers.append(srv)
                urls.append(f"http://127.0.0.1:{srv.server_address[1]}")
                slots.append(slot)

            try:
                rep = vwf.run_federation_conformance_probe(urls[:3], slots, origin, log_key_name, log_priv)
                self.assertTrue(rep["bootstrap_quorum_valid"])
                self.assertTrue(rep["growth_quorum_valid"])
                self.assertEqual(rep["independence_status"], "INDEPENDENT_MULTI_INSTITUTION_QUORUM")
                self.assertTrue(rep["stale_old_size_409_ok"])
                self.assertTrue(rep["historical_rewrite_under_growth_blocked_422"])

                # Same-size split-view equivocation at size=7 -> HTTP 409 + text/x.tlog.size "7\n"
                fake_root_7 = tw.rfc6962_mth([tw.rfc6962_leaf_hash(f"fake-{i}".encode()) for i in range(7)])
                split_note = tw.sign_log_checkpoint_note(origin, 7, fake_root_7, log_key_name, log_priv)
                split_req = tw.format_c2sp_add_checkpoint_request(7, [], split_note)
                code_sv, ctype_sv, body_sv = vwf._post_c2sp(urls[0], split_req)
                self.assertEqual(code_sv, 409)
                self.assertIn("text/x.tlog.size", ctype_sv)
                self.assertEqual(body_sv, "7\n")

                # Forged/wrong log key -> HTTP 403 Forbidden
                rogue_priv = Ed25519PrivateKey.generate()
                rogue_note = tw.sign_log_checkpoint_note(origin, 8, fake_root_7, log_key_name, rogue_priv)
                rogue_req = tw.format_c2sp_add_checkpoint_request(7, [], rogue_note)
                code_403, _, _ = vwf._post_c2sp(urls[0], rogue_req)
                self.assertEqual(code_403, 403)
            finally:
                for s in servers:
                    s.shutdown()
                    s.server_close()


if __name__ == "__main__":
    unittest.main()
