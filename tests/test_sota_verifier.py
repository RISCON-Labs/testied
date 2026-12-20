#!/usr/bin/env python3
"""Unit & Wycheproof-strictness parity tests for tools/sota/testied_fast_verifier.c."""
from __future__ import annotations

import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools" / "sota"))

import run_testied_sota_eval as sota  # noqa: E402

ALL_8_SMALL_ORDER_HEX = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]


class TestSotaFastVerifier(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bins = sota.compile_binaries()

    def test_all_8_small_order_and_noncanonical_pubkeys_rejected_across_all_3_engines(self):
        extra_bad = ALL_8_SMALL_ORDER_HEX + [
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # y == p
            "0100000000000000000000000000000000000000000000000000000000000080",  # -0
        ]
        with tempfile.TemporaryDirectory() as td:
            for idx, pub_hex in enumerate(extra_bad):
                blob, _ = sota.generate_tblk1(seed=9000 + idx, num_records=32, num_keys=4)
                # Patch record 13's pubkey and recompute Merkle root in header
                ba = bytearray(blob)
                # Walk records to find record 13
                off = 48
                leaves = []
                for i in range(32):
                    rec_hash = bytes(ba[off + 48 : off + 80])
                    if i == 13:
                        ba[off + 80 : off + 112] = bytes.fromhex(pub_hex)
                    pub = bytes(ba[off + 80 : off + 112])
                    sig = bytes(ba[off + 112 : off + 176])
                    plen = struct.unpack_from("<I", ba, off + 176)[0]
                    leaves.append(hashlib.sha256(b"\x00" + rec_hash + pub + sig).digest())
                    off += 180 + plen
                ba[16:48] = sota.rfc6962_root(leaves)
                p = Path(td) / f"bad_{idx}.tblk"
                p.write_bytes(bytes(ba))
                for eng in ("candidate", "go_batch", "go", "openssl"):
                    r = sota.run_engine(self.bins[eng], p, 1, go_single_thread=(eng in ("go", "go_batch")))
                    self.assertFalse(r["valid"], f"{eng} falsely accepted {pub_hex}")
                    self.assertEqual(r["fail_index"], 13, f"{eng} wrong index on {pub_hex}: {r}")
                    self.assertEqual(r["error_code"], "SMALL_ORDER_OR_NONCANONICAL_PUBKEY", f"{eng}: {r}")

    def test_lowest_fail_index_when_forged_sig_precedes_small_order_pubkey(self):
        with tempfile.TemporaryDirectory() as td:
            blob, _ = sota.generate_tblk1(seed=9999, num_records=64, num_keys=8)
            ba = bytearray(blob)
            off = 48
            leaves = []
            for i in range(64):
                rec_hash = bytes(ba[off + 48 : off + 80])
                if i == 11:
                    ba[off + 112 + 5] ^= 0x10  # forged sig at lower index 11
                if i == 47:
                    ba[off + 80 : off + 112] = bytes.fromhex(ALL_8_SMALL_ORDER_HEX[4])  # small-order at higher index 47
                pub = bytes(ba[off + 80 : off + 112])
                sig = bytes(ba[off + 112 : off + 176])
                plen = struct.unpack_from("<I", ba, off + 176)[0]
                leaves.append(hashlib.sha256(b"\x00" + rec_hash + pub + sig).digest())
                off += 180 + plen
            ba[16:48] = sota.rfc6962_root(leaves)
            p = Path(td) / "dual_order.tblk"
            p.write_bytes(bytes(ba))
            for eng in ("candidate", "go_batch", "go", "openssl"):
                r = sota.run_engine(self.bins[eng], p, 1, go_single_thread=(eng in ("go", "go_batch")))
                self.assertFalse(r["valid"])
                self.assertEqual(r["fail_index"], 11, f"{eng} must find lowest fail_index=11, got {r}")
                self.assertEqual(r["error_code"], "ED25519_SIG_INVALID", f"{eng}: {r}")


if __name__ == "__main__":
    unittest.main()
