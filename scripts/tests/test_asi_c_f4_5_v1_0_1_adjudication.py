"""Validacao do registro consolidado F4.5-v1.0.1 (10/10 decisoes adjudicadas, zero assinatura fabricada, C2 bloqueado)."""
from __future__ import annotations

import hashlib
import json
import unittest
from collections import deque
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DIR = REPO_ROOT / "docs" / "evidence" / "2026-12-26-asi-c-f4-5-v1-0-1"
DOC_PATH = DIR / "AACA-ASI-C-C1-D03-F4.5-HUMAN-ADJUDICATION-v1.0.1-draft.json"
MANIFEST_PATH = DIR / "MANIFEST.sha256"
EXPECTED_AUTHOR = "Rafael Oliveira (ORCID: 0009-0005-2697-4668)"


class TestAsiCF45V101Adjudication(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.doc = json.loads(DOC_PATH.read_text(encoding="utf-8"))

    def test_ten_of_ten_adjudicated_with_limitations(self) -> None:
        decs = self.doc["decisions"]
        self.assertEqual(len(decs), 10)
        self.assertEqual(self.doc["decisions_filled"], 10)
        self.assertEqual(self.doc["decisions_adjudicated"], 10)
        for d in decs:
            self.assertEqual(d["decision_status"], "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS")
            self.assertIsNotNone(d["selected_option"])
            self.assertEqual(d["author"], EXPECTED_AUTHOR)
            self.assertIsNone(d["cryptographic_signature"])
            self.assertEqual(d["signature_status"], "NOT_CAPTURED")

    def test_dag_15_edges_acyclic(self) -> None:
        nodes = {d["decision_id"] for d in self.doc["decisions"]}
        edges = self.doc["decision_dependencies_dag"]
        self.assertEqual(len(edges), 15)
        indeg = {n: 0 for n in nodes}
        adj: dict[str, list[str]] = {n: [] for n in nodes}
        for e in edges:
            adj[e["from"]].append(e["to"])
            indeg[e["to"]] += 1
        q = deque(n for n, d in indeg.items() if d == 0)
        visited = 0
        while q:
            u = q.popleft()
            visited += 1
            for v in adj[u]:
                indeg[v] -= 1
                if indeg[v] == 0:
                    q.append(v)
        self.assertEqual(visited, len(nodes))

    def test_manifest_integrity_and_no_circular_hash(self) -> None:
        lines = [ln.strip() for ln in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 5)
        for ln in lines:
            exp, fname = ln.split(None, 1)
            self.assertNotEqual(fname, "MANIFEST.sha256")
            self.assertEqual(hashlib.sha256((DIR / fname).read_bytes()).hexdigest(), exp)

    def test_governance_locks_preserved(self) -> None:
        self.assertFalse(self.doc["c2_preregistration_authorized"])
        self.assertEqual(self.doc["approved_thresholds"], 0)
        self.assertFalse(self.doc["frozen"])


    def test_dossier_v02_reconciled_with_v101(self) -> None:
        dv2 = json.loads((DIR / "AACA-ASI-C-C1-D03-F4.5-EVIDENCE-DOSSIER-v0.2-draft.json").read_text(encoding="utf-8"))
        self.assertEqual(dv2["decisions_filled"], self.doc["decisions_filled"])
        self.assertEqual(dv2["decisions_adjudicated"], self.doc["decisions_adjudicated"])
        self.assertEqual(dv2["c1_d03_status"], self.doc["c1_d03_status"])
        self.assertFalse(dv2["c2_preregistration_authorized"])
        self.assertEqual(dv2["approved_thresholds"], 0)
        d09 = next(p for p in dv2["draft_decision_proposals_pending_signature"] if p["decision_id"] == "F4.5-D09 (2.9)")
        self.assertIn("sem regra universal G<30", d09["recommended_option"])

    def test_dossier_v03_exact_sync_all_10_decisions(self) -> None:
        dv3 = json.loads((DIR / "AACA-ASI-C-C1-D03-F4.5-EVIDENCE-DOSSIER-v0.3-draft.json").read_text(encoding="utf-8"))
        self.assertIn("reconciled_decisions", dv3)
        self.assertNotIn("draft_decision_proposals_pending_signature", dv3)
        self.assertEqual(len(dv3["reconciled_decisions"]), 10)
        sync_fields = (
            "decision_id",
            "selected_option",
            "decision_status",
            "author",
            "authority",
            "signature_status",
            "limitations",
        )
        for rec, canon in zip(dv3["reconciled_decisions"], self.doc["decisions"]):
            for field in sync_fields:
                self.assertEqual(rec[field], canon[field], f"mismatch on {rec['decision_id']}.{field}")
            self.assertEqual(rec["signature_status"], "NOT_CAPTURED")
        # Confirm D02 no longer contains the stale "(ou A se sincrono)" alternative
        d02 = dv3["reconciled_decisions"][1]
        self.assertNotIn("ou A se sincrono", d02["selected_option"])

if __name__ == "__main__":
    unittest.main()
