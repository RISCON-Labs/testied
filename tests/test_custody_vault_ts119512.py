#!/usr/bin/env python3
"""Lifecycle & adversarial tests for Phase 3 ETSI TS 119 512 Blind Custody Vault
and Multi-Institution HTTP C2SP Witness Server."""
import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import blind_custody_crypto as bcc  # noqa: E402
import clinical_envelope_packer as cep  # noqa: E402
import custody_vault_ts119512 as cv  # noqa: E402
import pqc_hybrid_signer as pqc  # noqa: E402
import tlog_witness_protocol as tw  # noqa: E402
import witness_node_server as wns  # noqa: E402


class TestBlindCustodyVaultTS119512(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kem_kp = bcc.generate_recipient_kem_keypair()
        cls.pqc_kp = pqc.generate_hybrid_keypair(include_slh_dsa=False)
        cls.vault_kp = pqc.generate_hybrid_keypair(include_slh_dsa=False)
        cls.fixtures = cep.build_synthetic_clinical_fixtures()

    def test_full_ts119512_lifecycle_read_audit_hold_renew_dr_and_crypto_shred(self):
        with tempfile.TemporaryDirectory() as td:
            vault = cv.BlindCustodyVault(Path(td) / "vault", vault_pqc_keys=self.vault_kp)
            prof = vault.get_preservation_profile("WST-BLIND")
            self.assertEqual(prof["etsi_storage_model"], "WithStorage")
            self.assertFalse(prof["custodian_holds_decryption_key"])

            env, ct, shares = cep.pack_clinical_custody_envelope(
                self.fixtures["EMR_READ_WRITE_ACCESS_LOG"],
                tenant_id="syn-kr-amc",
                jurisdiction_profile="KR-MOHW-ART23-2026",
                storage_zone="kr-domestic-seoul-primary",
                record_class="EMR_READ_WRITE_ACCESS_LOG",
                recipient_kem_pub=self.kem_kp,
                signer_pqc_keys=self.pqc_kp,
                retention_years=10,
                chunk_size=1024,
            )
            po_id = env["po_id"]

            # 1. PreservePO + WORM overwrite protection
            rcpt = vault.preserve_po(env, ct)
            self.assertEqual(rcpt["status"], "ACTIVE_WORM_LOCKED")
            with self.assertRaises(cv.CustodyVaultError):
                vault.preserve_po(env, ct)

            # 2. VerifyPO (blind, zero decryption)
            ver = vault.verify_po(po_id)
            self.assertTrue(ver["valid"], msg=ver.get("errors"))

            # 3. RetrievePO — INV-22 fail-closed if read-audit commit fails
            with self.assertRaises(cv.CustodyVaultError):
                vault.retrieve_po(
                    po_id,
                    requester_id="md-001",
                    role="ATTENDING_MD",
                    purpose="CLINICAL_AUDIT",
                    legal_basis="KR_MOHW_ART23",
                    simulate_audit_failure=True,
                )
            # Valid RetrievePO commits read-audit with retention >= record retention
            got_ct, got_env, read_audit = vault.retrieve_po(
                po_id,
                requester_id="md-001",
                role="ATTENDING_MD",
                purpose="CLINICAL_AUDIT",
                legal_basis="KR_MOHW_ART23",
            )
            self.assertEqual(got_ct, ct)
            self.assertEqual(read_audit["retention_until_utc"], env["retention_and_hold"]["retention_until_utc"])

            # 4. RenewPO (zero-decryption ciphertext SHA-512 + PQC renewal)
            ren = vault.renew_po(po_id)
            self.assertEqual(ren["renewal_index"], 1)

            # 5. ExportDRManifest (<72h HIPAA NPRM DR restore plan)
            dr = vault.export_dr_manifest("syn-kr-amc")
            self.assertEqual(dr["active_object_count"], 1)
            self.assertTrue(dr["hospital_self_restore_capable_without_testied"])
            self.assertEqual(dr["rto_target_hours"], 72)

            # 6. HoldPO & DeletePO fail-closed checks (unexpired + active legal hold)
            vault.hold_po(po_id, hold_action="PLACE", hold_id="LIT-2026-001", authority_id="him-legal-01")
            with self.assertRaises(cv.CustodyVaultError) as ctx_unexp:
                vault.delete_po(
                    po_id,
                    authority_id="him-legal-01",
                    partner_destruction_authorized=True,
                    replica_inventory_complete=True,
                    now_utc="2027-01-01T00:00:00Z",
                )
            self.assertIn("RETENTION_NOT_EXPIRED", str(ctx_unexp.exception))
            self.assertIn("ACTIVE_LITIGATION_HOLD_FRCP_37E", str(ctx_unexp.exception))

            # Even after retention expiry (2040), active hold STILL blocks deletion (INV-20)
            with self.assertRaises(cv.CustodyVaultError) as ctx_hold:
                vault.delete_po(
                    po_id,
                    authority_id="him-legal-01",
                    partner_destruction_authorized=True,
                    replica_inventory_complete=True,
                    now_utc="2040-01-01T00:00:00Z",
                )
            self.assertIn("ACTIVE_LITIGATION_HOLD_FRCP_37E", str(ctx_hold.exception))

            # Release hold -> post-expiry verifiable crypto-shredding succeeds (INV-24)
            vault.hold_po(po_id, hold_action="RELEASE", hold_id="LIT-2026-001", authority_id="him-legal-01")
            tomb = vault.delete_po(
                po_id,
                authority_id="him-legal-01",
                partner_destruction_authorized=True,
                replica_inventory_complete=True,
                now_utc="2040-01-01T00:00:00Z",
            )
            self.assertTrue(tomb["all_replicas_kem_zeroized"])
            ver_after = vault.verify_po(po_id)
            self.assertTrue(ver_after["valid"])
            self.assertEqual(ver_after["status"], "CRYPTO_SHREDDED")
            self.assertFalse(ver_after["ciphertext_present"])

            # Verify entire custody read/write audit log chain integrity
            chain_ok, total_logs = vault.verify_audit_log_chain()
            self.assertTrue(chain_ok)
            self.assertGreaterEqual(total_logs, 6)


class TestMultiInstitutionWitnessHttpServer(unittest.TestCase):
    def test_3_of_4_independent_http_witness_quorum_and_equivocation_409(self):
        orgs = ["org-hospital-alpha", "org-hospital-beta", "org-academic-consortium", "org-riscon-drylab"]
        servers = []
        slots = []
        ports = []
        with tempfile.TemporaryDirectory() as td:
            try:
                for i, org in enumerate(orgs):
                    priv = Ed25519PrivateKey.generate()
                    pub = tw.ed25519_pubkey_bytes(priv)
                    name = f"witness-{i+1}.peer.local"
                    kid = tw.c2sp_key_hash_v1(name, 0x04, pub)
                    slot = tw.WitnessSlot(f"slot-{i+1}", name, "PARTNER_HOSPITAL_SLOT", org, pub, kid)
                    store = wns.PersistentWitnessStore(Path(td) / f"w{i}.sqlite3", slot, priv)
                    srv = wns.create_witness_http_server("127.0.0.1", 0, store)
                    th = threading.Thread(target=srv.serve_forever, daemon=True)
                    th.start()
                    servers.append(srv)
                    slots.append(slot)
                    ports.append(srv.server_address[1])

                # Submit checkpoint to 3 distinct institutional HTTP witnesses
                origin = "testied.risconlabs.com/custody-peer"
                root1 = "11" * 32
                cosigs = []
                for port in ports[:3]:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{port}/add-checkpoint",
                        data=json.dumps({
                            "origin": origin,
                            "tree_size": 42,
                            "root_hash_hex": root1,
                            "timestamp_sec": 1766400000,
                        }).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    resp = json.loads(urllib.request.urlopen(req, timeout=5).read().decode("utf-8"))
                    cosigs.append(resp)

                ver = tw.verify_quorum_checkpoint(
                    origin=origin,
                    tree_size=42,
                    root_hash_hex=root1,
                    cosignatures=cosigs,
                    trusted_slots=slots,
                    quorum_threshold=3,
                )
                self.assertTrue(ver["valid"], msg=ver["errors"])
                self.assertEqual(ver["deployment_independence_status"], "INDEPENDENT_MULTI_INSTITUTION_QUORUM")

                # Split-view equivocation at tree_size=42 with different root MUST return HTTP 409
                bad_req = urllib.request.Request(
                    f"http://127.0.0.1:{ports[0]}/add-checkpoint",
                    data=json.dumps({
                        "origin": origin,
                        "tree_size": 42,
                        "root_hash_hex": "22" * 32,
                        "timestamp_sec": 1766400010,
                    }).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req, timeout=5)
                self.assertEqual(ctx.exception.code, 409)
            finally:
                for srv in servers:
                    srv.shutdown()
                    srv.server_close()


if __name__ == "__main__":
    unittest.main()
