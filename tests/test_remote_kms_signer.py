#!/usr/bin/env python3
"""Tests for Testied Separated Remote Key-Custody Signing Service (tools/remote_kms_signer.py)."""
from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import remote_kms_signer as rkms  # noqa: E402


def _h(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


class TestRemoteKMSSigningService(unittest.TestCase):
    def _make_req(
        self,
        *,
        tenant_id: str = "hosp-alpha",
        ledger_id: str = "icu-01",
        seq: int = 0,
        prev_hash: str = rkms.ZERO_HASH,
        rec_hash: str = "",
        scheme: str = "HMAC_SHA256_ENCLAVE_SALTED",
        purpose: str = "RECORD_SIGNING",
        ts: str = "2026-12-20T01:00:00Z",
        include_pqc: bool = False,
    ):
        return {
            "tenant_id": tenant_id,
            "ledger_id": ledger_id,
            "seq": seq,
            "prev_record_hash": prev_hash,
            "record_hash": rec_hash or _h(f"{tenant_id}:{ledger_id}:{seq}"),
            "commitment_scheme": scheme,
            "key_purpose": purpose,
            "timestamp_utc": ts,
            "include_pqc_hybrid": include_pqc,
        }

    def test_monotonic_chain_and_offline_log_verification(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "kms.sqlite3"
            backend = rkms.LocalSoftwareKeyBackend(seed_material=b"unit-test-seed-1")
            svc = rkms.RemoteKMSSigningService(db, backend)
            try:
                h0, h1, h2 = _h("rec0"), _h("rec1"), _h("rec2")
                r0 = svc.sign_hash_extension(self._make_req(seq=0, prev_hash=rkms.ZERO_HASH, rec_hash=h0, ts="2026-12-20T01:00:00Z"))
                r1 = svc.sign_hash_extension(self._make_req(seq=1, prev_hash=h0, rec_hash=h1, ts="2026-12-20T01:01:00Z"))
                r2 = svc.sign_hash_extension(self._make_req(seq=2, prev_hash=h1, rec_hash=h2, ts="2026-12-20T01:02:00Z"))

                self.assertEqual([r0["log_seq"], r1["log_seq"], r2["log_seq"]], [1, 2, 3])
                self.assertEqual(r0["backend"]["backend_class"], "SOFTWARE_KEY_BACKEND_NOT_FIPS_HSM")
                self.assertFalse(r0["backend"]["fips_140_3_validated"])

                for r in (r0, r1, r2):
                    vr = rkms.verify_remote_signing_receipt(r)
                    self.assertTrue(vr["valid"], vr)

                # Idempotent exact retry returns identical receipt without appending
                r1_dup = svc.sign_hash_extension(self._make_req(seq=1, prev_hash=h0, rec_hash=h1, ts="2026-12-20T01:01:00Z"))
                self.assertTrue(r1_dup["idempotent_replay"])
                self.assertEqual(r1_dup["signature_ed25519_b64"], r1["signature_ed25519_b64"])
                self.assertEqual(r1_dup["log_seq"], r1["log_seq"])

                bundle = svc.export_signing_log_bundle()
                ver = rkms.verify_remote_signing_log(bundle)
                self.assertTrue(ver["valid"], ver)
                self.assertEqual(ver["log_size"], 3)
                self.assertEqual(ver["signed_extensions"], 3)
                self.assertEqual(ver["equivocation_alerts_in_log"], 0)
            finally:
                svc.close()

    def test_hospital_fork_rewrite_rollback_gap_and_ts_regression_rejected_and_logged(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "kms.sqlite3"
            backend = rkms.LocalSoftwareKeyBackend(seed_material=b"unit-test-seed-2")
            svc = rkms.RemoteKMSSigningService(db, backend, max_clock_skew_sec=5.0)
            try:
                h0, h1 = _h("orig0"), _h("orig1")
                svc.sign_hash_extension(self._make_req(seq=0, prev_hash=rkms.ZERO_HASH, rec_hash=h0, ts="2026-12-20T01:00:00Z"))
                svc.sign_hash_extension(self._make_req(seq=1, prev_hash=h0, rec_hash=h1, ts="2026-12-20T01:01:00Z"))

                # 1) Hospital tries to re-sign seq=1 with altered record_hash (history rewrite)
                with self.assertRaises(rkms.RemoteKMSError) as cm1:
                    svc.sign_hash_extension(self._make_req(seq=1, prev_hash=h0, rec_hash=_h("altered1"), ts="2026-12-20T01:01:00Z"))
                self.assertEqual(cm1.exception.code, "FORK_EQUIVOCATION_REJECTED")

                # 2) Hospital tries to fork seq=2 from seq=0 instead of seq=1
                with self.assertRaises(rkms.RemoteKMSError) as cm2:
                    svc.sign_hash_extension(self._make_req(seq=2, prev_hash=h0, rec_hash=_h("fork2"), ts="2026-12-20T01:02:00Z"))
                self.assertEqual(cm2.exception.code, "BRANCH_FORK_REJECTED")

                # 3) Hospital tries to skip seq=2 and sign seq=3
                with self.assertRaises(rkms.RemoteKMSError) as cm3:
                    svc.sign_hash_extension(self._make_req(seq=3, prev_hash=h1, rec_hash=_h("skip3"), ts="2026-12-20T01:03:00Z"))
                self.assertEqual(cm3.exception.code, "GAP_SKIP_REJECTED")

                # 4) Hospital tries to roll back timestamp by 120s on seq=2
                with self.assertRaises(rkms.RemoteKMSError) as cm4:
                    svc.sign_hash_extension(self._make_req(seq=2, prev_hash=h1, rec_hash=_h("backts2"), ts="2026-12-20T00:59:00Z"))
                self.assertEqual(cm4.exception.code, "TIMESTAMP_ROLLBACK_REJECTED")

                # All 4 attacks must be durably recorded as signed EQUIVOCATION_ALERT entries!
                bundle = svc.export_signing_log_bundle()
                ver = rkms.verify_remote_signing_log(bundle)
                self.assertTrue(ver["valid"], ver)
                self.assertEqual(ver["signed_extensions"], 2)
                self.assertEqual(ver["equivocation_alerts_in_log"], 4)
                self.assertEqual(len(bundle["equivocation_alerts"]), 4)
            finally:
                svc.close()

    def test_zero_phi_boundary_key_purpose_and_pqc_hybrid_cosign(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "kms.sqlite3"
            backend = rkms.LocalSoftwareKeyBackend(seed_material=b"unit-test-seed-3", enable_pqc_hybrid=True)
            svc = rkms.RemoteKMSSigningService(db, backend)
            try:
                # Reject extra raw PHI field
                bad_phi = self._make_req(seq=0)
                bad_phi["patient_name"] = "Jane Doe"
                with self.assertRaises(rkms.RemoteKMSError) as cm_phi:
                    svc.sign_hash_extension(bad_phi)
                self.assertEqual(cm_phi.exception.code, "UNEXPECTED_REQUEST_FIELDS")

                # Reject plaintext PHI hash scheme
                with self.assertRaises(rkms.RemoteKMSError) as cm_scheme:
                    svc.sign_hash_extension(self._make_req(seq=0, scheme="PLAINTEXT_PHI_SHA256"))
                self.assertEqual(cm_scheme.exception.code, "DISALLOWED_COMMITMENT_SCHEME")

                # Reject cross-purpose SIGNING_LOG_ATTESTATION request on /sign
                with self.assertRaises(rkms.RemoteKMSError) as cm_purp:
                    svc.sign_hash_extension(self._make_req(seq=0, purpose="SIGNING_LOG_ATTESTATION"))
                self.assertEqual(cm_purp.exception.code, "DISALLOWED_KEY_PURPOSE")

                # Real Ed25519 + ML-DSA-65 hybrid co-signature
                r0 = svc.sign_hash_extension(self._make_req(seq=0, include_pqc=True))
                self.assertIsNotNone(r0["pqc_hybrid_receipt"])
                self.assertTrue(rkms.verify_remote_signing_receipt(r0)["valid"])
                self.assertTrue(rkms.verify_remote_signing_log(svc.export_signing_log_bundle())["valid"])
            finally:
                svc.close()

    def test_tamper_detection_on_exported_log_and_crash_restart_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "kms.sqlite3"
            seed = b"unit-test-seed-4"
            h0, h1 = _h("p0"), _h("p1")

            svc1 = rkms.RemoteKMSSigningService(db, rkms.LocalSoftwareKeyBackend(seed_material=seed))
            svc1.sign_hash_extension(self._make_req(seq=0, prev_hash=rkms.ZERO_HASH, rec_hash=h0))
            svc1.close()

            # Reopen fresh service instance against persisted SQLite WAL DB
            svc2 = rkms.RemoteKMSSigningService(db, rkms.LocalSoftwareKeyBackend(seed_material=seed))
            try:
                # Re-signing seq=0 with a different hash after restart MUST still fail
                with self.assertRaises(rkms.RemoteKMSError) as cm:
                    svc2.sign_hash_extension(self._make_req(seq=0, prev_hash=rkms.ZERO_HASH, rec_hash=_h("evil0")))
                self.assertEqual(cm.exception.code, "FORK_EQUIVOCATION_REJECTED")

                # Extending seq=1 from persisted head succeeds
                svc2.sign_hash_extension(self._make_req(seq=1, prev_hash=h0, rec_hash=h1, ts="2026-12-20T01:01:00Z"))
                bundle = svc2.export_signing_log_bundle()
                self.assertTrue(rkms.verify_remote_signing_log(bundle)["valid"])

                # Tamper exported log entry record_hash -> offline verifier MUST reject
                tampered = copy.deepcopy(bundle)
                tampered["entries"][0]["record_hash"] = _h("tampered")
                res = rkms.verify_remote_signing_log(tampered)
                self.assertFalse(res["valid"])
                self.assertTrue(any("log_hash_mismatch" in e for e in res["errors"]))
            finally:
                svc2.close()

    def test_loopback_http_server_and_client_end_to_end(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "http_kms.sqlite3"
            backend = rkms.LocalSoftwareKeyBackend(seed_material=b"unit-test-http-seed")
            svc = rkms.RemoteKMSSigningService(
                db, backend, tenant_tokens={"hosp-beta": "tok-beta-secret-0123456789"}
            )
            srv = rkms.RemoteKMSHTTPServer(svc, host="127.0.0.1", port=0)
            srv.start()
            try:
                # Unauthorized tenant rejected with 401
                bad_cli = rkms.RemoteKMSClient(srv.base_url, bearer_token="wrong-token")
                st_unauth, body_unauth = bad_cli.sign_hash(self._make_req(tenant_id="hosp-beta", seq=0))
                self.assertEqual(st_unauth, 401)
                self.assertEqual(body_unauth["error"], "UNAUTHORIZED_TENANT")

                # Authorized hospital client signs seq=0 -> seq=1 over loopback HTTP
                cli = rkms.RemoteKMSClient(srv.base_url, bearer_token="tok-beta-secret-0123456789")
                h0, h1 = _h("http0"), _h("http1")
                st0, r0 = cli.sign_hash(self._make_req(tenant_id="hosp-beta", seq=0, prev_hash=rkms.ZERO_HASH, rec_hash=h0))
                self.assertEqual(st0, 200, r0)
                st1, r1 = cli.sign_hash(self._make_req(tenant_id="hosp-beta", seq=1, prev_hash=h0, rec_hash=h1, ts="2026-12-20T01:02:00Z"))
                self.assertEqual(st1, 200, r1)

                # Fork attempt over HTTP rejected with 409
                st_fork, err_fork = cli.sign_hash(self._make_req(tenant_id="hosp-beta", seq=1, prev_hash=h0, rec_hash=_h("http-evil")))
                self.assertEqual(st_fork, 409)
                self.assertEqual(err_fork["error"], "FORK_EQUIVOCATION_REJECTED")

                # Fetch & verify complete signing log offline
                log_bundle = cli.fetch_signing_log()
                ver = rkms.verify_remote_signing_log(log_bundle)
                self.assertTrue(ver["valid"], ver)
                self.assertEqual(ver["signed_extensions"], 2)
                self.assertEqual(ver["equivocation_alerts_in_log"], 1)
            finally:
                srv.stop()
                svc.close()

    def test_hsm_and_cloud_kms_adapters_fail_closed_without_hardware_or_sdk(self):
        with self.assertRaises(rkms.RemoteKMSError) as cm1:
            rkms.PKCS11HSMBackend(module_path="/nonexistent/libpkcs11.so", token_label="hosp-hsm", key_uri_map={"RECORD_SIGNING": "pkcs11:object=k1"})
        self.assertEqual(cm1.exception.code, "HSM_MODULE_NOT_FOUND")

        ckms = rkms.CloudKMSBackend(provider="aws-kms", key_resource_map={"RECORD_SIGNING": "arn:aws:kms:us-east-1:000000000000:key/demo"})
        self.assertTrue(ckms.key_id("RECORD_SIGNING").startswith("aws-kms:"))
        with self.assertRaises(rkms.RemoteKMSError) as cm2:
            ckms.sign_ed25519("RECORD_SIGNING", b"hello")
        self.assertEqual(cm2.exception.code, "CLOUD_KMS_SDK_REQUIRED")


if __name__ == "__main__":
    unittest.main()
