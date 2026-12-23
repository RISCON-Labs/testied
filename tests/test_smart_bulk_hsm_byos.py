#!/usr/bin/env python3
"""Tests for Phase 2 (v0.3.0.0):
  1. HL7 SMART Backend Services (ES384 private_key_jwt) + FHIR Bulk $export zero-disk-plaintext pipeline
  2. RFC 5649 AES-256-KWP HSM share wrapping & <72h self-restore / Primary-HSM-loss failover
  3. Partner-BYOS Sovereign WORM COMPLIANCE lock enforcement & honest certification boundary (INV-27)
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import blind_custody_crypto as bcc  # noqa: E402
import clinical_envelope_packer as cep  # noqa: E402
import hsm_share_provider as hsp  # noqa: E402
import partner_byos_worm as byos  # noqa: E402
import pqc_hybrid_signer as pqc  # noqa: E402
import smart_fhir_bulk_connector as smart  # noqa: E402


class TestSmartBulkHsmAndByos(unittest.TestCase):
    def test_end_to_end_smart_bulk_export_hsm_wrap_byos_worm_and_72h_restore(self) -> None:
        client_id = "urn:uuid:11111111-2222-4333-8444-555555555555"
        client_priv, jwk = smart.generate_es384_client_keypair()
        registered = {client_id: {"kid": jwk["kid"], "public_key": client_priv.public_key()}}

        ndjson_by_type = {
            "Patient": (json.dumps({"resourceType": "Patient", "id": "SYN-001", "active": True}) + "\n").encode("utf-8"),
            "Observation": (json.dumps({"resourceType": "Observation", "id": "SYN-OBS-1", "status": "final"}) + "\n").encode("utf-8"),
            "AuditEvent": (json.dumps({"resourceType": "AuditEvent", "id": "SYN-AUD-1", "action": "R"}) + "\n").encode("utf-8"),
        }
        srv = smart.create_mock_smart_fhir_bulk_server(
            "127.0.0.1",
            0,
            registered_clients=registered,
            ndjson_by_type=ndjson_by_type,
        )
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"

        try:
            kem_keys = bcc.generate_recipient_kem_keypair()
            sender_pqc = pqc.generate_hybrid_keypair(include_slh_dsa=False)

            res = smart.fetch_bulk_fhir_and_pack_blind(
                fhir_base_url=f"{base}/fhir",
                client_id=client_id,
                kid=jwk["kid"],
                client_priv_key=client_priv,
                tenant_id="partner-amc-eu-01",
                jurisdiction_profile="EU-EEA-EIDAS2-HDS-V2",
                storage_zone="eu-eea-france-hds",
                recipient_kem_keys=kem_keys,
                sender_pqc_keys=sender_pqc,
                retention_years=20,
            )
            self.assertEqual(res["disk_plaintext_bytes_written"], 0)
            self.assertEqual(res["exported_resource_counts"], {"AuditEvent": 1, "Observation": 1, "Patient": 1})

            env = res["envelope"]
            ct = res["ciphertext_bytes"]
            raw_shares = res["raw_shares"]

            # Blind verify with ZERO decryption keys
            blind_v = cep.verify_custody_envelope_blind(env, ct)
            self.assertTrue(blind_v["valid"], msg=blind_v["errors"])

            # Wrap Shares 1, 2, 3 into 3 distinct RFC 5649 AES-256-KWP HSM slots (0 custodian slots)
            hsm_primary = hsp.SoftwareHsmSlotEmulator(
                hsp.HsmSlotDescriptor("pkcs11:token=hosp-primary;object=kek1", "HOSPITAL_PRIMARY_HSM", "PKCS11_V3_1", "Partner AMC")
            )
            hsm_dr = hsp.SoftwareHsmSlotEmulator(
                hsp.HsmSlotDescriptor("pkcs11:token=hosp-dr;object=kek2", "HOSPITAL_DR_HSM", "PKCS11_V3_1", "Partner AMC")
            )
            hsm_fiduciary = hsp.SoftwareHsmSlotEmulator(
                hsp.HsmSlotDescriptor("kmip://fiduciary.example/kek3", "INDEPENDENT_FIDUCIARY_ESCROW", "KMIP_V2_1", "Independent Fiduciary")
            )
            wrapped = hsp.wrap_threshold_shares_to_hsms(raw_shares, [hsm_primary, hsm_dr, hsm_fiduciary], po_id=env["po_id"])

            with tempfile.TemporaryDirectory() as td:
                td_p = Path(td)
                paths = hsp.persist_wrapped_shares_safe(td_p / "wrapped_shares", wrapped)
                self.assertEqual(len(paths), 3)
                # Ensure no raw share_b64 ever touched disk
                for p in paths:
                    obj = json.loads(p.read_text(encoding="utf-8"))
                    self.assertNotIn("share_b64", obj)
                    self.assertFalse(obj["custodian_can_unwrap"])

                # Deposit ciphertext into Partner-BYOS HDS v2.0 Certified EEA WORM Target
                cfg = byos.ByosTargetConfig(
                    provider_type="S3_OBJECT_LOCK_COMPLIANCE",
                    bucket_or_container="partner-amc-paris-hds-worm",
                    jurisdiction_profile="EU-EEA-EIDAS2-HDS-V2",
                    storage_zone="eu-eea-france-hds",
                    partner_owner_org="Partner EU Academic Medical Center",
                    partner_certifications=["FRANCE_HDS_V2_HOST_CERT", "ISO_IEC_27001_2022"],
                )
                worm = byos.LocalByosWormAdapter(td_p / "byos_worm", cfg)
                meta = worm.put_worm_object(
                    env["po_id"],
                    ct,
                    retention_until_utc=env["retention_and_hold"]["retention_until_utc"],
                    jurisdiction_profile="EU-EEA-EIDAS2-HDS-V2",
                    storage_zone="eu-eea-france-hds",
                )
                self.assertEqual(meta["cloud_headers"]["x-amz-object-lock-mode"], "COMPLIANCE")

                # Honest INV-27 certification boundary: RISCON holds 0 hosting certs, Partner-BYOS provides certified WORM
                att = worm.attest_certification_boundary()
                self.assertFalse(att["riscon_holds_external_hosting_cert"])
                self.assertTrue(att["partner_byos_provides_certified_worm"])
                self.assertFalse(att["custodian_holds_decryption_key"])

                # Overwrite & premature shred MUST fail closed (INV-20)
                with self.assertRaises(byos.ByosWormError):
                    worm.put_worm_object(
                        env["po_id"],
                        ct,
                        retention_until_utc=env["retention_and_hold"]["retention_until_utc"],
                        jurisdiction_profile="EU-EEA-EIDAS2-HDS-V2",
                        storage_zone="eu-eea-france-hds",
                    )
                with self.assertRaises(byos.ByosWormError):
                    worm.crypto_shred_object(env["po_id"], now_utc="2030-01-01T00:00:00Z", all_7_guards_passed=True)

                # <72h Hospital Self-Restore from BYOS WORM + (Primary HSM + DR HSM) with ZERO Testied involvement
                ct_from_worm = worm.get_worm_object(env["po_id"])
                tp = env["encryption"]["threshold_policy"]
                dek_hosp = hsp.recover_dek_from_hsm_wrapped_shares(wrapped, [hsm_primary, hsm_dr], po_id=env["po_id"], threshold_policy=tp)
                pt_hosp = bcc.decrypt_chunked_payload(ct_from_worm, dek=dek_hosp, po_id=env["po_id"])
                self.assertEqual(
                    hashlib.sha384(pt_hosp).hexdigest(),
                    res["plaintext_sha384_for_test_verification_only"],
                )

                # Failover Restore simulating Primary HSM loss: (DR HSM + Fiduciary HSM)
                dek_failover = hsp.recover_dek_from_hsm_wrapped_shares(wrapped, [hsm_dr, hsm_fiduciary], po_id=env["po_id"], threshold_policy=tp)
                self.assertEqual(dek_failover, dek_hosp)

                # Custodian/rogue HSM CANNOT unwrap -> fail closed
                rogue_hsm = hsp.SoftwareHsmSlotEmulator(
                    hsp.HsmSlotDescriptor("pkcs11:token=hosp-primary;object=kek1", "HOSPITAL_PRIMARY_HSM", "PKCS11_V3_1", "Rogue")
                )
                with self.assertRaises(hsp.HsmProviderError):
                    rogue_hsm.unwrap_share(wrapped[0], expected_po_id=env["po_id"])

                # Post-retention expiry + all 7 guards -> verifiable crypto-shred succeeds
                shred = worm.crypto_shred_object(env["po_id"], now_utc="2047-01-01T00:00:00Z", all_7_guards_passed=True)
                self.assertEqual(shred["status"], "CRYPTO_SHREDDED")
                self.assertGreater(shred["zeroized_bytes"], 0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_smart_security_rejections_replay_jti_patient_scope_and_custodian_hsm(self) -> None:
        client_id = "urn:uuid:aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        client_priv, jwk = smart.generate_es384_client_keypair()
        registered = {client_id: {"kid": jwk["kid"], "public_key": client_priv.public_key()}}
        srv = smart.create_mock_smart_fhir_bulk_server("127.0.0.1", 0, registered_clients=registered, ndjson_by_type={})
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        tok_ep = f"http://127.0.0.1:{srv.server_address[1]}/oauth/token"

        try:
            # 1. Valid ES384 assertion works once, replay of same jti MUST fail with 401
            jwt1 = smart.build_es384_client_assertion(
                client_id=client_id, kid=jwk["kid"], token_endpoint=tok_ep, priv_key=client_priv, jti="fixed-jti-001"
            )
            form = urllib.parse.urlencode({
                "grant_type": "client_credentials",
                "client_assertion_type": smart.JWT_BEARER_ASSERTION_TYPE,
                "client_assertion": jwt1,
                "scope": "system/*.read",
            }).encode("utf-8")
            with urllib.request.urlopen(urllib.request.Request(tok_ep, data=form, method="POST"), timeout=5) as resp:
                self.assertEqual(resp.status, 200)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(urllib.request.Request(tok_ep, data=form, method="POST"), timeout=5)
            self.assertEqual(ctx.exception.code, 401)

            # 2. User-context patient/*.read scope MUST fail with 400
            jwt2 = smart.build_es384_client_assertion(
                client_id=client_id, kid=jwk["kid"], token_endpoint=tok_ep, priv_key=client_priv
            )
            form_bad_scope = urllib.parse.urlencode({
                "grant_type": "client_credentials",
                "client_assertion_type": smart.JWT_BEARER_ASSERTION_TYPE,
                "client_assertion": jwt2,
                "scope": "patient/*.read",
            }).encode("utf-8")
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(urllib.request.Request(tok_ep, data=form_bad_scope, method="POST"), timeout=5)
            self.assertEqual(ctx2.exception.code, 400)

            # 3. Lifetime > 300s MUST be rejected client-side
            with self.assertRaises(smart.SmartBackendAuthError):
                smart.build_es384_client_assertion(
                    client_id=client_id, kid=jwk["kid"], token_endpoint=tok_ep, priv_key=client_priv, lifetime_sec=600
                )

            # 4. Custodian-controlled HSM slot MUST be rejected fail-closed
            with self.assertRaises(hsp.HsmProviderError):
                hsp.SoftwareHsmSlotEmulator(
                    hsp.HsmSlotDescriptor("pkcs11:token=custodian", "HOSPITAL_PRIMARY_HSM", "PKCS11_V3_1", "RISCON", is_custodian_controlled=True)
                )

            # 5. Cross-zone BYOS EU-EEA target on US zone MUST be rejected (INV-23)
            with self.assertRaises(byos.ByosWormError):
                byos.ByosTargetConfig(
                    provider_type="S3_OBJECT_LOCK_COMPLIANCE",
                    bucket_or_container="illegal-us-bucket",
                    jurisdiction_profile="EU-EEA-EIDAS2-HDS-V2",
                    storage_zone="us-sovereign-east",
                    partner_owner_org="Partner",
                    partner_certifications=["SOC_2"],
                ).validate()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
