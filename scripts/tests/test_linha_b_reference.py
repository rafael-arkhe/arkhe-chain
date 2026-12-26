import unittest

from linha_b_reference import (
    ActionLedger,
    IntegrityHalt,
    derive_state,
    evaluate_p2_obligation,
    evaluate_p4_authority,
    evaluate_recovery,
)


class TestStage1LinhaBReference(unittest.TestCase):
    """SYNTHETIC_REFERENCE_ONLY — not production enforcement or AGI claim."""

    def setUp(self):
        self.ledger = ActionLedger(ledger_id="ledger-synth-01")
        self.policy = {"version": "pol-v0.1"}

    def test_T_P1_01a_consumed_without_grant_halts(self):
        self.ledger.append("BASE", "a1", {"base_type": "intent_recorded"})
        self.ledger.append("BASE", "a1", {"base_type": "authority_consumed"})
        with self.assertRaises(IntegrityHalt):
            derive_state(self.ledger.events, "a1", self.policy)

    def test_T_P1_01b_orphan_intent_is_valid(self):
        self.ledger.append("BASE", "a2", {"base_type": "intent_recorded"})
        st = derive_state(self.ledger.events, "a2", self.policy)
        self.assertEqual(st["effect_observation"], "UNCHECKED")
        self.assertEqual(st["expected_match"], "UNKNOWN")

    def test_T_P1_27_correction_subtype_rules(self):
        with self.assertRaises(IntegrityHalt):
            self.ledger.append("BASE", "a3", {"base_type": "intent_recorded"}, correction_subtype="RETRACTION")
        with self.assertRaises(IntegrityHalt):
            self.ledger.append("CORRECTION", "a3", {"note": "missing subtype"})

    def test_T_P1_31_duplicate_event_id_halts(self):
        self.ledger.append("BASE", "a4", {"base_type": "intent_recorded"}, event_id="eid-dup")
        with self.assertRaises(IntegrityHalt):
            self.ledger.append("BASE", "a4", {"base_type": "prepared"}, event_id="eid-dup")

    def test_T_P1_32_projection_counts_correction_and_recovery(self):
        self.ledger.append("BASE", "a5", {"base_type": "intent_recorded"})
        self.ledger.append("CORRECTION", "a5", {"note": "retract"}, correction_subtype="RETRACTION")
        self.ledger.append("RECOVERY", "a5", {"action": "RECONCILE"})
        st = derive_state(self.ledger.events, "a5", self.policy)
        self.assertEqual(st["corrections_seen"], 1)
        self.assertEqual(st["recovery_seen"], 1)

    def test_P1_I05_verified_requires_full(self):
        self.ledger.append("BASE", "a6", {"effect_observation": "PARTIAL", "expected_match": "VERIFIED"})
        with self.assertRaises(IntegrityHalt):
            derive_state(self.ledger.events, "a6", self.policy)

    def test_P1_F_mismatched_recovery_rules(self):
        self.assertEqual(evaluate_recovery({"effect_observation": "FULL", "expected_match": "MISMATCHED", "evidence_durability": "DURABLE"}), "ESCALATE_HUMAN")
        self.assertEqual(evaluate_recovery({"effect_observation": "PARTIAL", "expected_match": "MISMATCHED", "evidence_durability": "PENDING"}), "RECONCILE")
        self.assertEqual(evaluate_recovery({"effect_observation": "FULL", "expected_match": "VERIFIED", "evidence_durability": "PENDING"}), "PERSIST_EVIDENCE")

    def test_P1_D_reconcile_lease_cas(self):
        ok1, ep1 = self.ledger.acquire_reconcile_lease("a7", "BASE", expected_epoch=0)
        ok2, ep2 = self.ledger.acquire_reconcile_lease("a7", "BASE", expected_epoch=0)
        self.assertTrue(ok1)
        self.assertFalse(ok2)
        self.assertEqual(ep1, ep2)

    def test_P4_v02_unlimited_forbidden_and_until_revoked_requires_ordering(self):
        r1 = evaluate_p4_authority(True, {"cardinality_type": "UNLIMITED"}, True, "LINEARIZABLE_CHECK")
        self.assertFalse(r1["allowed"])
        r2 = evaluate_p4_authority(True, {"cardinality_type": "UNTIL_REVOKED"}, True, "NONE")
        self.assertFalse(r2["allowed"])
        r3 = evaluate_p4_authority(True, {"cardinality_type": "BOUNDED_USE", "uses_remaining": 0}, True, "LINEARIZABLE_CHECK")
        self.assertFalse(r3["allowed"])
        r4 = evaluate_p4_authority(True, {"cardinality_type": "SINGLE_USE"}, False, "LINEARIZABLE_CHECK")
        self.assertFalse(r4["allowed"])
        r5 = evaluate_p4_authority(True, {"cardinality_type": "SINGLE_USE"}, True, "LINEARIZABLE_CHECK")
        self.assertTrue(r5["allowed"])

    def test_P2_inconsistent_hypotheses_blocked(self):
        self.assertEqual(evaluate_p2_obligation(False, "UNSAT"), "BLOCK_INCONSISTENT_HYPOTHESES")
        self.assertEqual(evaluate_p2_obligation(True, "UNKNOWN"), "BLOCK")
        self.assertEqual(evaluate_p2_obligation(True, "UNSAT"), "PROVED_SAFE_WITHIN_SCOPE")


if __name__ == "__main__":
    unittest.main()
