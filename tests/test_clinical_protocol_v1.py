#!/usr/bin/env python3
"""Unit & adversarial invariant tests for Testied Clinical Protocol v1:
  - Salted / Partner-Keyed HMAC commitments & Track A/B/C boundaries
  - Append-only clinical amendments & Historical/Current dual views
  - FRCP 37(e) Legal Hold x Crypto-Shredding gate
  - Partner-owned multi-jurisdiction rulepacks (US 42 CFR §482.13 & KR Annex 7)
"""
import secrets
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import clinical_protocol_v1 as cp  # noqa: E402


class TestCommitmentsAndTracks(unittest.TestCase):
    def test_plaintext_hash_blocked_for_patient_derived_tracks(self):
        rec = {"lab": "K+", "value": 4.2}
        with self.assertRaises(PermissionError) as ctx:
            cp.build_leaf_commitment(
                rec,
                track="TRACK_A2_PARTNER_ENCLAVE_ROOT",
                record_category="LAB_RESULT",
                commitment_scheme="PLAINTEXT-SHA256",
            )
        self.assertIn("PLAINTEXT_HASH_FORBIDDEN_FOR_PATIENT_DERIVED", str(ctx.exception))

    def test_track_c_blocked_from_track_a(self):
        for cat in ("PSYCHOTHERAPY_NOTES_164_508_A2", "SUD_42_CFR_PART_2_RAW", "GENOMIC_RAW_FASTQ_BAM_VCF"):
            with self.assertRaises(PermissionError) as ctx:
                cp.build_leaf_commitment(
                    {"synthetic": True},
                    track="TRACK_A2_PARTNER_ENCLAVE_ROOT",
                    record_category=cat,
                    commitment_scheme="HMAC-SHA256-PARTNER-KEYED-V1",
                    partner_hmac_key=secrets.token_bytes(32),
                )
            self.assertIn("TRACK_C_FORBIDDEN_ON_TRACK_A", str(ctx.exception))

    def test_partner_hmac_and_salted_commitments_strip_opening_material_on_export(self):
        key = secrets.token_bytes(32)
        c1 = cp.build_leaf_commitment(
            {"lab": "K+", "value": 4.2},
            track="TRACK_A2_PARTNER_ENCLAVE_ROOT",
            record_category="EHR_AUDIT_EVENT",
            commitment_scheme="HMAC-SHA256-PARTNER-KEYED-V1",
            partner_hmac_key=key,
        )
        c2 = cp.build_leaf_commitment(
            {"lab": "K+", "value": 4.2},
            track="TRACK_A2_PARTNER_ENCLAVE_ROOT",
            record_category="EHR_AUDIT_EVENT",
            commitment_scheme="SALTED-SHA256-256BIT-V1",
        )
        c3 = cp.build_leaf_commitment(
            {"lab": "K+", "value": 4.2},
            track="TRACK_A2_PARTNER_ENCLAVE_ROOT",
            record_category="EHR_AUDIT_EVENT",
            commitment_scheme="SALTED-SHA256-256BIT-V1",
        )
        self.assertNotEqual(c2["commitment_digest"], c3["commitment_digest"])
        self.assertTrue(c1["salting_is_not_hipaa_deidentification"])
        self.assertEqual(c1["jurisdiction_clearance_owner"], "PARTNER_INSTITUTION")
        exported = cp.export_witness_commitment(c2)
        self.assertNotIn("_partner_local_salt_hex", exported)
        self.assertEqual(exported["relationship"], cp.PEER_RELATIONSHIP)
        self.assertEqual(exported["external_transmission_scope"], "PARTNER_LOG_ONLY_TREE_HEAD_CHECKPOINT_EXTERNAL")
        head = cp.export_external_checkpoint_root([c1, c2], batch_id="BATCH-SYN-1")
        self.assertFalse(head["contains_individual_patient_commitments"])
        self.assertEqual(head["external_transmission_scope"], "TREE_HEAD_CHECKPOINT_ONLY")
        self.assertEqual(head["leaf_count"], 2)


class TestAmendmentDualViews(unittest.TestCase):
    def test_full_amendment_lifecycle_and_dual_view_reconstruction(self):
        led = cp.AmendmentLedger()
        e1 = led.append(
            event_id="EV-001",
            event_type="ORIGINAL",
            record_id="REC-SYN-100",
            content={"dose_mg": 10, "drug": "SyntheticDrugA"},
            author_role="ATTENDING_MD",
            effective_at_utc="2026-12-19T01:00:00Z",
            recorded_at_utc="2026-12-19T01:02:00Z",
        )
        e2 = led.append(
            event_id="EV-002",
            event_type="CORRECTION",
            record_id="REC-SYN-100",
            content={"dose_mg": 5, "drug": "SyntheticDrugA"},
            author_role="ATTENDING_MD",
            effective_at_utc="2026-12-19T01:00:00Z",
            recorded_at_utc="2026-12-19T01:15:00Z",
            reason_code="TRANSCRIPTION_ERROR",
            target_event_id="EV-001",
            target_event_digest=e1["event_digest"],
        )
        led.append(
            event_id="EV-003",
            event_type="ADDENDUM",
            record_id="REC-SYN-100",
            content={"note": "Patient tolerated 5 mg without adverse event."},
            author_role="ATTENDING_MD",
            effective_at_utc="2026-12-19T02:00:00Z",
            recorded_at_utc="2026-12-19T02:01:00Z",
            target_event_id="EV-002",
            target_event_digest=e2["event_digest"],
        )
        led.append(
            event_id="EV-004",
            event_type="AMENDMENT_DENIED",
            record_id="REC-SYN-100",
            content={"denial_reason": "Clinical dose verified by BCMA barcode scan."},
            author_role="HIM_PRIVACY_OFFICE",
            effective_at_utc="2026-12-20T10:00:00Z",
            recorded_at_utc="2026-12-20T10:00:00Z",
            target_event_id="EV-002",
        )
        led.append(
            event_id="EV-005",
            event_type="STATEMENT_OF_DISAGREEMENT",
            record_id="REC-SYN-100",
            content={"statement": "Patient requests disagreement statement appended per §164.526."},
            author_role="PATIENT_REPRESENTATIVE",
            effective_at_utc="2026-12-21T10:00:00Z",
            recorded_at_utc="2026-12-21T10:00:00Z",
            target_event_id="EV-002",
        )

        views = led.reconstruct_views()
        self.assertTrue(views["chain_valid"])
        self.assertEqual(len(views["historical_evidence_view"]["REC-SYN-100"]), 5)
        cur = views["current_clinical_view"]["REC-SYN-100"]
        self.assertEqual(cur["status"], "ACTIVE_AMENDED")
        self.assertEqual(cur["active_content"]["dose_mg"], 5)
        self.assertEqual(len(cur["addenda"]), 1)
        self.assertEqual(len(cur["statements_of_disagreement"]), 1)
        self.assertIn("EV-001", cur["superseded_event_ids"])

    def test_entered_in_error_clears_clinical_view_but_preserves_history(self):
        led = cp.AmendmentLedger()
        e1 = led.append(
            event_id="EV-1",
            event_type="ORIGINAL",
            record_id="REC-WRONG-PT",
            content={"note": "Charted on wrong patient"},
            author_role="RN",
            effective_at_utc="2026-12-19T01:00:00Z",
            recorded_at_utc="2026-12-19T01:00:00Z",
        )
        led.append(
            event_id="EV-2",
            event_type="ENTERED_IN_ERROR",
            record_id="REC-WRONG-PT",
            content={"retracted": True},
            author_role="HIM_OFFICER",
            effective_at_utc="2026-12-19T01:10:00Z",
            recorded_at_utc="2026-12-19T01:10:00Z",
            reason_code="WRONG_PATIENT_CHART",
            target_event_id="EV-1",
            target_event_digest=e1["event_digest"],
        )
        views = led.reconstruct_views()
        cur = views["current_clinical_view"]["REC-WRONG-PT"]
        self.assertEqual(cur["status"], "ENTERED_IN_ERROR_RETRACTED")
        self.assertIsNone(cur["active_content"])
        self.assertEqual(cur["error_tombstone"]["historical_events_preserved"], 2)

    def test_tampered_original_content_detected(self):
        led = cp.AmendmentLedger()
        led.append(
            event_id="EV-1",
            event_type="ORIGINAL",
            record_id="REC-1",
            content={"dose_mg": 10},
            author_role="MD",
            effective_at_utc="2026-12-19T01:00:00Z",
            recorded_at_utc="2026-12-19T01:00:00Z",
        )
        led.events[0]["content"]["dose_mg"] = 999
        ok, errs = led.verify_chain()
        self.assertFalse(ok)
        self.assertIn("content_digest_mismatch:1", errs)

    def test_orphan_amendment_rejected(self):
        led = cp.AmendmentLedger()
        with self.assertRaises(ValueError):
            led.append(
                event_id="EV-99",
                event_type="CORRECTION",
                record_id="REC-MISSING",
                content={"x": 1},
                author_role="MD",
                effective_at_utc="2026-12-19T01:00:00Z",
                recorded_at_utc="2026-12-19T01:00:00Z",
                target_event_id="EV-DOES-NOT-EXIST",
            )


class TestLegalHoldAndCryptoShredding(unittest.TestCase):
    def test_permanent_record_never_auto_shredded(self):
        res = cp.evaluate_destruction_gate(
            retention_expired=True,
            permanent_record=True,
            litigation_hold=False,
            regulatory_hold=False,
            active_preservation_obligation=False,
            partner_destruction_authorized=True,
            replica_inventory_complete=True,
        )
        self.assertFalse(res["destroy_allowed"])
        self.assertIn("PERMANENT_RECORD_EXEMPT_FROM_AUTO_SHRED", res["blockers"])

    def test_active_litigation_hold_blocks_destruction(self):
        res = cp.evaluate_destruction_gate(
            retention_expired=True,
            permanent_record=False,
            litigation_hold=True,
            regulatory_hold=False,
            active_preservation_obligation=False,
            partner_destruction_authorized=True,
            replica_inventory_complete=True,
        )
        self.assertFalse(res["destroy_allowed"])
        self.assertIn("ACTIVE_LITIGATION_HOLD_FRCP_37E", res["blockers"])

    def test_destruction_allowed_only_when_all_7_conditions_hold(self):
        res = cp.evaluate_destruction_gate(
            retention_expired=True,
            permanent_record=False,
            litigation_hold=False,
            regulatory_hold=False,
            active_preservation_obligation=False,
            partner_destruction_authorized=True,
            replica_inventory_complete=True,
        )
        self.assertTrue(res["destroy_allowed"])
        self.assertEqual(res["blockers"], [])


class TestPartnerJurisdictionRulePacks(unittest.TestCase):
    US_PACK = ROOT / "rules/us/cms/42cfr482_13.json"
    KR_PACK = ROOT / "rules/kr/mohw/medical_act_annex7.json"

    def test_us_482_13_violent_age_brackets_and_1h_face_to_face(self):
        pack = cp.load_rulepack(self.US_PACK)
        # Child (age 7) violent restraint: 1h ceiling, 1h face-to-face required
        ok_ep = {
            "mode": "VIOLENT_SELF_DESTRUCTIVE",
            "patient_age_years": 7,
            "is_prn_or_standing_order": False,
            "order_id": "ORD-SYN-1",
            "ordering_practitioner_role": "MD",
            "clinical_justification": "Imminent self-harm risk",
            "less_restrictive_alternatives_tried": ["Verbal de-escalation", "Quiet room"],
            "start_time_utc": "2026-12-19T01:00:00Z",
            "end_time_utc": "2026-12-19T01:45:00Z",
            "face_to_face_eval_time_utc": "2026-12-19T01:35:00Z",
        }
        res_ok = cp.evaluate_restraint_episode_against_rulepack(ok_ep, pack)
        self.assertFalse(res_ok["has_gaps"], msg=res_ok["compliance_gaps"])
        self.assertEqual(res_ok["age_bracket_max_hours"], 1)

        # Adolescent (age 15) exceeding 2h + late face-to-face (75m) + PRN prohibited + death report missing
        bad_ep = dict(
            ok_ep,
            patient_age_years=15,
            is_prn_or_standing_order=True,
            end_time_utc="2026-12-19T03:30:00Z",
            face_to_face_eval_time_utc="2026-12-19T02:15:00Z",
            death_trigger="DEATH_WITHIN_24H_AFTER_REMOVAL",
        )
        res_bad = cp.evaluate_restraint_episode_against_rulepack(bad_ep, pack)
        codes = {g["code"] for g in res_bad["compliance_gaps"]}
        self.assertIn("PRN_OR_STANDING_ORDER_PROHIBITED", codes)
        self.assertIn("ORDER_DURATION_EXCEEDS_STATUTORY_LIMIT", codes)
        self.assertIn("LATE_FACE_TO_FACE_EVALUATION", codes)
        self.assertIn("MISSING_STATUTORY_DEATH_REPORT", codes)
        self.assertEqual(res_bad["age_bracket_max_hours"], 2)

    def test_us_482_13_non_violent_delegates_to_hospital_policy(self):
        pack = cp.load_rulepack(self.US_PACK)
        self.assertEqual(pack["authority_status"], "NON_AUTHORITATIVE_REFERENCE")
        self.assertEqual(
            pack["modes"]["NON_VIOLENT_NON_SELF_DESTRUCTIVE"]["statute_clause"],
            "42 CFR §482.13(e)(8)(iii)",
        )
        ep_missing_policy = {
            "mode": "NON_VIOLENT_NON_SELF_DESTRUCTIVE",
            "patient_age_years": 74,
            "is_prn_or_standing_order": False,
            "order_id": "ORD-SYN-2",
            "ordering_practitioner_role": "MD",
            "clinical_justification": "Prevent endotracheal self-extubation in ICU",
            "less_restrictive_alternatives_tried": ["Bedside sitter", "Tube securement"],
            "start_time_utc": "2026-12-19T01:00:00Z",
            "end_time_utc": "2026-12-19T12:00:00Z",
        }
        # Without partner hospital_policy_max_hours, engine MUST report incomplete instead of fabricating a federal 24h cap
        res_missing = cp.evaluate_restraint_episode_against_rulepack(ep_missing_policy, pack)
        self.assertTrue(res_missing["has_gaps"])
        self.assertEqual(res_missing["verdict_tier"], "EVIDENCE_INCOMPLETE")
        self.assertIn("HOSPITAL_POLICY_PARAMETER_UNSUPPLIED", {g["code"] for g in res_missing["compliance_gaps"]})

        # With partner-supplied hospital_policy_max_hours=24, episode within 11h satisfies partner policy
        ep_with_policy = dict(ep_missing_policy, hospital_policy_max_hours=24)
        res_ok = cp.evaluate_restraint_episode_against_rulepack(ep_with_policy, pack)
        self.assertFalse(res_ok["has_gaps"], msg=res_ok["compliance_gaps"])
        self.assertEqual(res_ok["ceiling_source"], "PARTNER_HOSPITAL_POLICY")
        self.assertEqual(res_ok["effective_max_hours"], 24.0)
        self.assertIsNone(res_ok["age_bracket_max_hours"])
        self.assertEqual(res_ok["verdict_tier"], "POLICY_SATISFIED")

        # Exceeding partner policy ceiling (e.g. hospital policy=8h, duration=11h) records hospital-policy gap
        ep_exceed = dict(ep_missing_policy, hospital_policy_max_hours=8)
        res_exceed = cp.evaluate_restraint_episode_against_rulepack(ep_exceed, pack)
        self.assertTrue(res_exceed["has_gaps"])
        self.assertIn("ORDER_DURATION_EXCEEDS_HOSPITAL_POLICY_LIMIT", {g["code"] for g in res_exceed["compliance_gaps"]})

    def test_kr_annex7_runs_on_same_partner_rulepack_engine(self):
        pack = cp.load_rulepack(self.KR_PACK)
        ep = {
            "mode": "STANDARD_ANNEX7",
            "patient_age_years": 81,
            "is_prn_or_standing_order": False,
            "order_id": "ORD-KR-1",
            "ordering_practitioner_role": "MD",
            "clinical_justification": "낙상 및 자해 위험 방지",
            "less_restrictive_alternatives_tried": ["침상 높이 하강", "30분 순회"],
            "guardian_consent_recorded": False,  # missing -> must seal as explicit gap!
            "start_time_utc": "2026-12-19T01:00:00Z",
            "end_time_utc": "2026-12-19T01:31:00Z",
        }
        res = cp.evaluate_restraint_episode_against_rulepack(ep, pack)
        codes = {g["code"] for g in res["compliance_gaps"]}
        self.assertIn("MISSING_REQUIRED_FIELD:guardian_consent_recorded", codes)
        self.assertEqual(res["ownership_boundary"], cp.PARTNER_RULEPACK_OWNERSHIP)


if __name__ == "__main__":
    unittest.main()
