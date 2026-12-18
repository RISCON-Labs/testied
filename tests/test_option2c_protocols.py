#!/usr/bin/env python3
"""Comprehensive tests for Option 2C Core Protocols:
  1. Z3 SMT formal safety proofs (INV-01..06 proved + non-vacuous, INV-07..16 NOT_YET_PROVED)
  2. C2SP tlog-witness 3-of-4 quorum cosigner + split-view/rollback/replay/rotation + <=60s SLA
  3. FHIR R4 AuditEvent/Provenance/Consent synthetic enclave adapter + Track C blocking
  4. Independent Exit Bundle standalone execution in isolated clean directory
"""
import copy
import json
import secrets
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import verify_invariants_z3 as z3v  # noqa: E402
import tlog_witness_protocol as tw  # noqa: E402
import fhir_r4_adapter as fhir  # noqa: E402
import build_exit_bundle as eb  # noqa: E402


class TestZ3FormalInvariants(unittest.TestCase):
    def test_inv01_to_inv06_proved_and_non_vacuous(self):
        rep = z3v.run_all_z3_proofs()
        self.assertTrue(rep["all_core_proved"])
        self.assertEqual(rep["proved_count"], 6)
        self.assertEqual(rep["planned_remaining_count"], 10)
        for inv in rep["proved_invariants"]:
            self.assertEqual(inv["status"], "FORMALLY_VERIFIED_Z3_MODEL", msg=inv)
            self.assertTrue(inv["negation_unsat"], msg=inv)
            self.assertTrue(inv["mutated_guard_sat_non_vacuous"], msg=inv)
        for p in rep["planned_invariants"]:
            self.assertEqual(p["status"], "NOT_YET_PROVED")


class TestC2spWitnessAndMicroBatch(unittest.TestCase):
    def _make_4_witnesses(self, distinct_orgs: bool = False):
        orgs = (
            ["org-riscon", "org-partner-a", "org-partner-b", "org-observer"]
            if distinct_orgs
            else ["riscon-single-operator"] * 4
        )
        pairs = [
            tw.make_slot_and_node(f"slot-{i+1}", f"witness-{i+1}.testied.local", "PARTNER_HOSPITAL_SLOT", orgs[i])
            for i in range(4)
        ]
        return [p[0] for p in pairs], [p[1] for p in pairs]

    def test_3of4_quorum_single_operator_marked_honestly_as_simulation(self):
        slots, nodes = self._make_4_witnesses(distinct_orgs=False)
        root = "aa" * 32
        cosigs = [n.cosign("testied.risconlabs.com/drylab", 10, root, 1766100000) for n in nodes[:3]]
        ver = tw.verify_quorum_checkpoint(
            origin="testied.risconlabs.com/drylab",
            tree_size=10,
            root_hash_hex=root,
            cosignatures=cosigs,
            trusted_slots=slots,
            quorum_threshold=3,
        )
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["deployment_independence_status"], "PROTOCOL_VERIFIED_SINGLE_OPERATOR_SIMULATION")
        self.assertEqual(ver["verdict_tiers"]["TRUST_VALIDATED"], "SINGLE_OPERATOR_SIMULATION_NOT_INDEPENDENT")
        self.assertTrue(ver["verdict_tiers"]["EVIDENCE_INCOMPLETE"])

    def test_multi_institution_quorum_reaches_independent_status(self):
        slots, nodes = self._make_4_witnesses(distinct_orgs=True)
        root = "bb" * 32
        cosigs = [n.cosign("testied.risconlabs.com/peer", 10, root, 1766100000) for n in nodes[:3]]
        ver = tw.verify_quorum_checkpoint(
            origin="testied.risconlabs.com/peer",
            tree_size=10,
            root_hash_hex=root,
            cosignatures=cosigs,
            trusted_slots=slots,
            quorum_threshold=3,
        )
        self.assertTrue(ver["valid"])
        self.assertEqual(ver["deployment_independence_status"], "INDEPENDENT_MULTI_INSTITUTION_QUORUM")
        self.assertFalse(ver["verdict_tiers"]["EVIDENCE_INCOMPLETE"])

    def test_split_view_rollback_stale_replay_quorum_shortfall_and_rotation(self):
        slots, nodes = self._make_4_witnesses(distinct_orgs=True)
        origin = "testied.risconlabs.com/peer"
        r1 = "11" * 32
        r2 = "22" * 32
        c1 = [n.cosign(origin, 10, r1, 1766100000) for n in nodes]

        # Split-view equivocation at same size=10 with different root MUST fail on every honest witness
        with self.assertRaises(PermissionError) as ctx:
            nodes[0].cosign(origin, 10, r2, 1766100010)
        self.assertIn("SPLIT_VIEW_EQUIVOCATION_REJECTED", str(ctx.exception))

        # Rollback to smaller size=9 MUST fail
        with self.assertRaises(PermissionError) as ctx2:
            nodes[0].cosign(origin, 9, r2, 1766100020)
        self.assertIn("ROLLBACK_REJECTED", str(ctx2.exception))

        # Stale timestamp replay MUST fail
        with self.assertRaises(PermissionError) as ctx3:
            nodes[0].cosign(origin, 11, r2, 1766099999)
        self.assertIn("REPLAY_STALE_TIMESTAMP_REJECTED", str(ctx3.exception))

        # Quorum shortfall (only 2-of-4) MUST fail
        ver_short = tw.verify_quorum_checkpoint(
            origin=origin, tree_size=10, root_hash_hex=r1, cosignatures=c1[:2], trusted_slots=slots, quorum_threshold=3
        )
        self.assertFalse(ver_short["valid"])
        self.assertIn("quorum_not_met:2/3", ver_short["errors"])

        # Duplicate cosignature replay MUST fail
        ver_dup = tw.verify_quorum_checkpoint(
            origin=origin, tree_size=10, root_hash_hex=r1, cosignatures=[c1[0], c1[0], c1[1]], trusted_slots=slots, quorum_threshold=3
        )
        self.assertFalse(ver_dup["valid"])
        self.assertTrue(any(e.startswith("duplicate_witness_cosignature:") for e in ver_dup["errors"]))

        # Key rotation: deactivating slot-1 invalidates old key, new rotated slot restores 3-of-4
        slots[0].active = False
        ver_revoked = tw.verify_quorum_checkpoint(
            origin=origin, tree_size=10, root_hash_hex=r1, cosignatures=c1[:3], trusted_slots=slots, quorum_threshold=3
        )
        self.assertFalse(ver_revoked["valid"])
        new_slot, new_node = tw.make_slot_and_node("slot-1-rot", "witness-1-rot.testied.local", "PARTNER_HOSPITAL_SLOT", "org-riscon")
        slots.append(new_slot)
        c_rot = [new_node.cosign(origin, 12, r2, 1766100050), nodes[1].cosign(origin, 12, r2, 1766100050), nodes[2].cosign(origin, 12, r2, 1766100050)]
        ver_rot = tw.verify_quorum_checkpoint(
            origin=origin, tree_size=12, root_hash_hex=r2, cosignatures=c_rot, trusted_slots=slots, quorum_threshold=3
        )
        self.assertTrue(ver_rot["valid"])

    def test_microbatch_60s_sla_pass_and_breach_detection(self):
        slots, nodes = self._make_4_witnesses(distinct_orgs=False)
        sched = tw.MicroBatchCheckpointScheduler(origin="testied.risconlabs.com/microbatch", sla_seconds=60.0)
        sched.ingest_leaf("a" * 64)
        r1 = sched.flush(now_ts=1766100000.0, witness_nodes=nodes, trusted_slots=slots)
        self.assertTrue(r1["flushed"])
        self.assertEqual(r1["sla_status"], "WITHIN_60S_SLA")

        # Flush within 45s -> WITHIN_60S_SLA
        sched.ingest_leaf("b" * 64)
        r2 = sched.flush(now_ts=1766100045.0, witness_nodes=nodes, trusted_slots=slots)
        self.assertTrue(r2["flushed"])
        self.assertEqual(r2["sla_status"], "WITHIN_60S_SLA")
        self.assertEqual(r2["tree_size"], 2)

        # Flush after 95s stall -> explicitly flagged CHECKPOINT_SLA_EXCEEDED
        sched.ingest_leaf("c" * 64)
        r3 = sched.flush(now_ts=1766100140.0, witness_nodes=nodes, trusted_slots=slots)
        self.assertTrue(r3["flushed"])
        self.assertEqual(r3["sla_status"], "CHECKPOINT_SLA_EXCEEDED")
        self.assertEqual(r3["inter_flush_gap_seconds"], 95.0)


class TestFhirR4Adapter(unittest.TestCase):
    def test_synthetic_fhir_bundle_roundtrip_and_tamper_detection(self):
        bundle = fhir.build_synthetic_fhir_r4_bundle()
        key = secrets.token_bytes(32)
        rec = fhir.seal_fhir_r4_bundle_in_enclave(bundle, partner_hmac_key=key, batch_id="FHIR-SYN-01")
        self.assertFalse(rec["contains_phi_in_external_export"])
        self.assertFalse(rec["external_checkpoint_export"]["contains_individual_patient_commitments"])
        self.assertEqual(rec["partner_enclave_local_receipt"]["sealed_count"], 3)

        ok = fhir.verify_fhir_enclave_receipt(bundle, rec, partner_hmac_key=key)
        self.assertTrue(ok["valid"])

        # Tamper 1 character in AuditEvent outcome -> fails verification
        tampered = copy.deepcopy(bundle)
        tampered["entry"][2]["resource"]["outcome"] = "8"
        bad = fhir.verify_fhir_enclave_receipt(tampered, rec, partner_hmac_key=key)
        self.assertFalse(bad["valid"])

    def test_fhir_restricted_42cfr_part2_security_label_blocked(self):
        bundle = fhir.build_synthetic_fhir_r4_bundle()
        bundle["entry"][0]["resource"]["meta"] = {"security": [{"code": "ETHUD"}]}
        key = secrets.token_bytes(32)
        with self.assertRaises(PermissionError) as ctx:
            fhir.seal_fhir_r4_bundle_in_enclave(bundle, partner_hmac_key=key, batch_id="FHIR-RESTRICTED")
        self.assertIn("TRACK_C_FORBIDDEN_ON_TRACK_A", str(ctx.exception))


class TestIndependentExitBundle(unittest.TestCase):
    def test_exit_bundle_executes_cleanly_in_isolated_temp_dir(self):
        with tempfile.TemporaryDirectory() as td:
            out_dir = Path(td) / "hospital-exit-bundle"
            res = eb.build_exit_bundle(out_dir)
            self.assertTrue(res["ok"])
            self.assertGreaterEqual(res["file_count"], 25)
            proc = subprocess.run(["bash", str(out_dir / "REPRODUCE.sh")], capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            self.assertIn("EXIT_BUNDLE_ALL_CHECKS_PASS", proc.stdout)


if __name__ == "__main__":
    unittest.main()
