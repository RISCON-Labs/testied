#!/usr/bin/env python3
"""Unit & fail-closed policy tests for Phase 2 Universal Clinical Packer & Sovereign Residency."""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import blind_custody_crypto as bcc  # noqa: E402
import clinical_envelope_packer as cep  # noqa: E402
import pqc_hybrid_signer as pqc  # noqa: E402
import sovereign_residency_profiles as srp  # noqa: E402


class TestClinicalPackerAndResidency(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kem_kp = bcc.generate_recipient_kem_keypair()
        cls.pqc_kp = pqc.generate_hybrid_keypair(include_slh_dsa=False)
        cls.fixtures = cep.build_synthetic_clinical_fixtures()

    def test_all_5_clinical_record_classes_pack_verify_blind_and_decrypt(self):
        cases = [
            ("FHIR_R4_EHI_BULK_EXPORT", "US-HIPAA-NO-VIEW", "us-sovereign-east", None),
            ("HL7_CDA_R2", "EU-EEA-EIDAS2-HDS-V2", "eu-eea-france-hds", None),
            ("DICOM_WAVEFORM_CHUNKED", "JP-3M2G-ISMAP", "jp-tokyo-sovereign", None),
            ("EMR_READ_WRITE_ACCESS_LOG", "KR-MOHW-ART23-2026", "kr-domestic-seoul-primary", None),
            ("PART2_SEGREGATED_SUD", "US-HIPAA-NO-VIEW", "us-sovereign-east", "PART2-DOM-001"),
        ]
        for rclass, prof, zone, p2_dom in cases:
            with self.subTest(record_class=rclass):
                pt = self.fixtures[rclass]
                env, ct, shares = cep.pack_clinical_custody_envelope(
                    pt,
                    tenant_id="syn-amc-01",
                    jurisdiction_profile=prof,
                    storage_zone=zone,
                    record_class=rclass,
                    recipient_kem_pub=self.kem_kp,
                    signer_pqc_keys=self.pqc_kp,
                    part2_key_domain_id=p2_dom,
                    chunk_size=2048,
                )
                ver = cep.verify_custody_envelope_blind(env, ct)
                self.assertTrue(ver["valid"], msg=ver["errors"])
                self.assertFalse(env["contains_plaintext_phi"])
                self.assertFalse(env["custodian_holds_decryption_key"])

                # Hospital decrypts via hybrid KEM AND via 2-of-3 Shamir shares (DR self-restore)
                dek_kem = bcc.hybrid_kem_unwrap_dek(
                    env["encryption"],
                    x25519_priv_pem=self.kem_kp["x25519"]["private_key_pem"],
                    mlkem768_priv_pem=self.kem_kp["ml_kem_768"]["private_key_pem"],
                    po_id=env["po_id"],
                )
                dek_shamir = bcc.shamir_recover_secret(
                    [shares[0], shares[1]], threshold_policy=env["encryption"]["threshold_policy"]
                )
                self.assertEqual(dek_kem, dek_shamir)
                self.assertEqual(bcc.decrypt_chunked_payload(ct, dek=dek_shamir, po_id=env["po_id"]), pt)

    def test_cross_zone_residency_and_extraterritorial_exposure_blocked(self):
        # France HDS v2.0 / EU-EEA profile MUST reject US storage zone
        with self.assertRaises(srp.ResidencyViolationError):
            cep.pack_clinical_custody_envelope(
                self.fixtures["HL7_CDA_R2"],
                tenant_id="syn-eu-01",
                jurisdiction_profile="EU-EEA-EIDAS2-HDS-V2",
                storage_zone="us-sovereign-east",
                record_class="HL7_CDA_R2",
                recipient_kem_pub=self.kem_kp,
                signer_pqc_keys=self.pqc_kp,
            )
        # Extraterritorial exposure MUST be blocked on EU-EEA-EIDAS2-HDS-V2
        with self.assertRaises(srp.ResidencyViolationError):
            cep.pack_clinical_custody_envelope(
                self.fixtures["HL7_CDA_R2"],
                tenant_id="syn-eu-01",
                jurisdiction_profile="EU-EEA-EIDAS2-HDS-V2",
                storage_zone="eu-eea-france-hds",
                record_class="HL7_CDA_R2",
                recipient_kem_pub=self.kem_kp,
                signer_pqc_keys=self.pqc_kp,
                target_extraterritorial_exposed=True,
            )

    def test_unsegregated_42cfr_part2_commingling_blocked(self):
        with self.assertRaises(PermissionError) as ctx:
            cep.pack_clinical_custody_envelope(
                self.fixtures["PART2_SEGREGATED_SUD"],
                tenant_id="syn-us-01",
                jurisdiction_profile="US-HIPAA-NO-VIEW",
                storage_zone="us-sovereign-east",
                record_class="FHIR_R4_EHI_BULK_EXPORT",
                recipient_kem_pub=self.kem_kp,
                signer_pqc_keys=self.pqc_kp,
            )
        self.assertIn("PART2_UNSEGREGATED_COMMINGLING_BLOCKED", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
