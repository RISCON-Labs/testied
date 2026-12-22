#!/usr/bin/env python3
"""Unit & adversarial tests for Testied v0.2.0 Blind Custody Crypto (Phase 1)."""
import base64
import secrets
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import blind_custody_crypto as bcc  # noqa: E402


class TestBlindCustodyCrypto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kp = bcc.generate_recipient_kem_keypair()

    def test_hybrid_x25519_mlkem768_wrap_unwrap_and_tamper_rejection(self):
        dek = secrets.token_bytes(32)
        po_id = "PO-20261222-TEST01"
        kem = bcc.hybrid_kem_wrap_dek(
            dek,
            x25519_pub_pem=self.kp["x25519"]["public_key_pem"],
            mlkem768_pub_pem=self.kp["ml_kem_768"]["public_key_pem"],
            po_id=po_id,
        )
        recovered = bcc.hybrid_kem_unwrap_dek(
            kem,
            x25519_priv_pem=self.kp["x25519"]["private_key_pem"],
            mlkem768_priv_pem=self.kp["ml_kem_768"]["private_key_pem"],
            po_id=po_id,
        )
        self.assertEqual(recovered, dek)

        # Wrong po_id (AAD binding mismatch) MUST fail closed
        with self.assertRaises(bcc.BlindCustodyCryptoError):
            bcc.hybrid_kem_unwrap_dek(
                kem,
                x25519_priv_pem=self.kp["x25519"]["private_key_pem"],
                mlkem768_priv_pem=self.kp["ml_kem_768"]["private_key_pem"],
                po_id="PO-20261222-OTHER",
            )

        # 1-bit flip in ML-KEM-768 ciphertext MUST fail closed
        bad_kem = dict(kem)
        ml_ct = bytearray(base64.b64decode(kem["mlkem768_ciphertext_b64"]))
        ml_ct[17] ^= 0x01
        bad_kem["mlkem768_ciphertext_b64"] = base64.b64encode(bytes(ml_ct)).decode("ascii")
        with self.assertRaises(bcc.BlindCustodyCryptoError):
            bcc.hybrid_kem_unwrap_dek(
                bad_kem,
                x25519_priv_pem=self.kp["x25519"]["private_key_pem"],
                mlkem768_priv_pem=self.kp["ml_kem_768"]["private_key_pem"],
                po_id=po_id,
            )

    def test_chunked_aes256gcm_roundtrip_and_reorder_truncation_detection(self):
        dek = secrets.token_bytes(32)
        po_id = "PO-20261222-CHUNK01"
        pt = b"SYNTHETIC-DICOM-WAVEFORM-" * 500  # ~12.5 KiB -> 4 chunks at 4096 B
        ct, meta = bcc.encrypt_chunked_payload(pt, dek=dek, po_id=po_id, chunk_size=4096)
        self.assertEqual(meta["chunk_count"], 4)

        ok, errs = bcc.verify_ciphertext_framing_blind(ct, meta)
        self.assertTrue(ok, msg=errs)
        self.assertEqual(bcc.decrypt_chunked_payload(ct, dek=dek, po_id=po_id), pt)

        # 1-bit flip in ciphertext detected by BOTH blind verification and AEAD decryption
        tampered = bytearray(ct)
        tampered[-10] ^= 0x80
        ok2, errs2 = bcc.verify_ciphertext_framing_blind(bytes(tampered), meta)
        self.assertFalse(ok2)
        self.assertIn("ciphertext_sha384_mismatch", errs2)
        self.assertIn("chunk_merkle_root_sha384_mismatch", errs2)
        with self.assertRaises(bcc.BlindCustodyCryptoError):
            bcc.decrypt_chunked_payload(bytes(tampered), dek=dek, po_id=po_id)

        # Truncation detected
        with self.assertRaises(bcc.BlindCustodyCryptoError):
            bcc.decrypt_chunked_payload(ct[:-32], dek=dek, po_id=po_id)

    def test_shamir_2of3_recovery_all_pairs_and_inv19_custodian_limit(self):
        dek = secrets.token_bytes(32)
        shares, policy = bcc.shamir_split_secret(dek, threshold_k=2, total_shares_n=3, custodian_held_shares=0)
        self.assertEqual(policy["custodian_held_shares"], 0)
        self.assertEqual(len(shares), 3)

        # All 3 pairs (1,2), (1,3), (2,3) recover exact DEK
        for i, j in ((0, 1), (0, 2), (1, 2)):
            rec = bcc.shamir_recover_secret([shares[i], shares[j]], threshold_policy=policy)
            self.assertEqual(rec, dek)

        # Single share MUST fail closed (< k)
        with self.assertRaises(bcc.BlindCustodyCryptoError):
            bcc.shamir_recover_secret([shares[0]], threshold_policy=policy)

        # Tampered share commitment MUST fail closed
        bad_s = dict(shares[0])
        raw = bytearray(base64.b64decode(bad_s["share_b64"]))
        raw[0] ^= 0xFF
        bad_s["share_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(bcc.BlindCustodyCryptoError):
            bcc.shamir_recover_secret([bad_s, shares[1]], threshold_policy=policy)

        # INV-19: custodian_held_shares >= threshold_k MUST be blocked
        with self.assertRaises(bcc.BlindCustodyCryptoError):
            bcc.shamir_split_secret(dek, threshold_k=2, total_shares_n=3, custodian_held_shares=2)


if __name__ == "__main__":
    unittest.main()
