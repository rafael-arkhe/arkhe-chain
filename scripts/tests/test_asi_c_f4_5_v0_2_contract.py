"""Suite T01-T12: valida o conteudo efetivo de F4.5-v0.2 e referencias imutaveis."""
from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
EVID_DIR = REPO_ROOT / "docs" / "evidence" / "2026-12-26-asi-c-f4-5-v0-2"
V2_PATH = EVID_DIR / "AACA-ASI-C-C1-D03-F4.5-HUMAN-ADJUDICATION-v0.2-draft.json"
V1_PATH = EVID_DIR / "AACA-ASI-C-C1-D03-ADJUDICATION-RECORD-v0.1-draft.json"
F441_V4_PATH = EVID_DIR / "AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.4-draft.json"
F442_V3_PATH = EVID_DIR / "AACA-ASI-C-C1-D03-F4.4.2-PRE-ADJUDICATION-REVIEW-v0.3-draft.json"
MANIFEST_PATH = EVID_DIR / "MANIFEST.sha256"

ALLOWED_STATUSES = {"PENDING", "REQUIRES_REVISION", "ADJUDICATED_ACCEPTED", "ADJUDICATED_REJECTED"}


class TestAsiCF45V02Contract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.v2 = json.loads(V2_PATH.read_text(encoding="utf-8"))
        cls.v1 = json.loads(V1_PATH.read_text(encoding="utf-8"))
        cls.f441 = json.loads(F441_V4_PATH.read_text(encoding="utf-8"))
        cls.f442 = json.loads(F442_V3_PATH.read_text(encoding="utf-8"))

    def test_t01_invariant_ids_unique(self) -> None:
        invs = self.v2["unique_referenced_invariants"]
        self.assertEqual(len(invs), len(set(invs)))
        self.assertGreaterEqual(len(invs), 15)

    def test_t02_cross_references_resolved(self) -> None:
        refs = self.v2["source_refs"]
        self.assertEqual(refs["f4_5_v0_1_sha256"], hashlib.sha256(V1_PATH.read_bytes()).hexdigest())
        self.assertEqual(refs["f4_4_1_v0_4_sha256"], hashlib.sha256(F441_V4_PATH.read_bytes()).hexdigest())
        self.assertEqual(refs["f4_4_2_v0_3_sha256"], hashlib.sha256(F442_V3_PATH.read_bytes()).hexdigest())

    def test_t03_ten_decisions_present(self) -> None:
        self.assertEqual(len(self.v2["decisions"]), 10)
        self.assertEqual(self.v2["decisions_total"], 10)
        ids = [d["decision_id"] for d in self.v2["decisions"]]
        self.assertEqual(len(ids), len(set(ids)))

    def test_t04_all_decisions_pending_and_unfilled(self) -> None:
        self.assertEqual(self.v2["decisions_filled"], 0)
        self.assertEqual(self.v2["decisions_adjudicated"], 0)
        for d in self.v2["decisions"]:
            self.assertEqual(d["decision_status"], "PENDING")
            self.assertIsNone(d["selected_option"])
            self.assertIsNone(d["author"])
            self.assertIsNone(d["rationale"])

    def test_t05_y0_criteria_consistent_with_f442_v03(self) -> None:
        y0 = self.v2["y0_acceptance_contract"]
        self.assertFalse(y0["observed_no_event_is_gap_type"])
        self.assertTrue(y0["named_authority_required"])
        self.assertIn("GAP_UNKNOWN_DURATION", y0["blocked_gap_types"])
        self.assertIn("OBSERVABILITY_FAILURE", y0["blocked_gap_types"])
        self.assertIn("OBSERVED_NO_EVENT", self.f442["refinements_v0_3"]["A_coverage_vs_gap_separation"]["G_empty"])

    def test_t06_eligibility_partition_preserved(self) -> None:
        part = self.v2["eligibility_partition_contract"]
        self.assertIn("N_pending_observation", part["identity"])
        self.assertTrue(part["separate_from_statistical_inclusion"])
        self.assertEqual(part["n_labeled_includes"], ["y_i=0", "y_i=1"])

    def test_t07_adjudication_states_contract_compatible(self) -> None:
        for d in self.v2["decisions"]:
            self.assertEqual(set(d["allowed_statuses"]), ALLOWED_STATUSES)
            self.assertIn(d["decision_status"], ALLOWED_STATUSES)

    def test_t08_decision_dependencies_documented(self) -> None:
        deps = self.v2["decision_dependencies"]
        self.assertGreaterEqual(len(deps), 7)
        for dep in deps:
            self.assertTrue(dep["from"] and dep["to"] and dep["reason"])

    def test_t09_matrix_27_cells_unchanged(self) -> None:
        cells = self.f441["cells"]
        self.assertEqual(len(cells), 27)
        self.assertEqual(self.f441["primary_sum"], 27)
        self.assertTrue(all(c["selected"] is False and c["adjudication_status"] == "PENDING" for c in cells))

    def test_t10_historical_artifacts_preserved_and_manifest_matches(self) -> None:
        self.assertEqual(self.v1["decision_status"], "PENDING")
        lines = [ln.strip() for ln in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 5)
        for ln in lines:
            exp, fname = ln.split(None, 1)
            self.assertNotEqual(fname, "MANIFEST.sha256")
            act = hashlib.sha256((EVID_DIR / fname).read_bytes()).hexdigest()
            self.assertEqual(act, exp, f"SHA-256 mismatch on {fname}")

    def test_t11_c2_remains_not_authorized(self) -> None:
        self.assertFalse(self.v2["c2_preregistration_authorized"])
        self.assertFalse(self.f441["c2_preregistration_authorized"])
        self.assertFalse(self.f442["c2_preregistration_authorized"])

    def test_t12_approved_thresholds_zero_and_not_frozen(self) -> None:
        self.assertEqual(self.v2["approved_thresholds"], 0)
        self.assertFalse(self.v2["frozen"])
        self.assertEqual(self.v2["c1_d03_status"], "NOT_ADJUDICATED")


if __name__ == "__main__":
    unittest.main()
