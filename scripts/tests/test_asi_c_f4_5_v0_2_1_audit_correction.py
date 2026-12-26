"""Suite F4.5-v0.2.1: resolve achados de auditoria da PR #2475 (T01, T08, T09, R-02, R-06)."""
from __future__ import annotations

import hashlib
import json
import unittest
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
V2_DIR = REPO_ROOT / "docs" / "evidence" / "2026-12-26-asi-c-f4-5-v0-2"
V21_DIR = REPO_ROOT / "docs" / "evidence" / "2026-12-26-asi-c-f4-5-v0-2-1"

V21_PATH = V21_DIR / "AACA-ASI-C-C1-D03-F4.5-HUMAN-ADJUDICATION-v0.2.1-draft.json"
CAT_PATH = V21_DIR / "invariant-catalog-v1.json"
V3_HIST_PATH = V21_DIR / "AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.3-draft.json"
V4_PATH = V2_DIR / "AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.4-draft.json"
MANIFEST_PATH = V21_DIR / "MANIFEST.sha256"

EXPECTED_6_STATUSES = {
    "PENDING",
    "REQUIRES_REVISION",
    "ADJUDICATED_ACCEPTED",
    "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS",
    "ADJUDICATED_REJECTED",
    "ADJUDICATED_DEFERRED",
}


def is_dag(nodes: set[str], edges: list[dict[str, str]]) -> tuple[bool, str]:
    for e in edges:
        if e["from"] not in nodes or e["to"] not in nodes:
            return False, f"unknown node in edge {e}"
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
    return (visited == len(nodes), "OK" if visited == len(nodes) else "CYCLE_DETECTED")


def validate_observability_policy(policy: dict[str, Any] | None, *, window_start_utc: str, target_event_class: str) -> tuple[bool, str]:
    required = ("policy_id", "policy_version", "event_class_covered", "max_tolerable_gap_duration_seconds", "declared_at_utc", "detection_capability_statement", "evidence_ref")
    if not isinstance(policy, dict):
        return False, "MISSING_POLICY"
    for k in required:
        if not policy.get(k):
            return False, f"MISSING_FIELD:{k}"
    decl = datetime.fromisoformat(policy["declared_at_utc"].replace("Z", "+00:00")).astimezone(timezone.utc)
    ws = datetime.fromisoformat(window_start_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
    if decl > ws:
        return False, "POLICY_DECLARED_AFTER_WINDOW_START"
    if target_event_class not in policy["event_class_covered"]:
        return False, "EVENT_CLASS_NOT_COVERED"
    return True, "POLICY_VALID"


class TestAsiCF45V021AuditCorrection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.v21 = json.loads(V21_PATH.read_text(encoding="utf-8"))
        cls.cat = json.loads(CAT_PATH.read_text(encoding="utf-8"))
        cls.v3 = json.loads(V3_HIST_PATH.read_text(encoding="utf-8"))
        cls.v4 = json.loads(V4_PATH.read_text(encoding="utf-8"))

    # Fix 1 (T01): every referenced invariant resolves against catalog with artifact_id & version
    def test_t01_invariants_resolve_in_catalog(self) -> None:
        cat_map = {e["invariant_id"]: e for e in self.cat["entries"]}
        self.assertEqual(len(cat_map), len(self.cat["entries"]))
        for inv in self.v21["unique_referenced_invariants"]:
            self.assertIn(inv, cat_map, f"invariante nao resolvido no catalogo: {inv}")
            self.assertTrue(cat_map[inv]["artifact_id"] and cat_map[inv]["version"])

    # Fix 2 (T08): explicit node-to-node DAG validation + negative cycle test
    def test_t08_decision_dependencies_valid_dag_and_cycle_rejected(self) -> None:
        nodes = {d["decision_id"] for d in self.v21["decisions"]}
        edges = self.v21["decision_dependencies_dag"]
        self.assertEqual(len(edges), 15)  # 6 core + 9 expanded D01..D09 -> D10
        ok, msg = is_dag(nodes, edges)
        self.assertTrue(ok, msg)
        # Negative cycle test
        cyclic = edges + [{"from": "F4.5-D10 (2.10)", "to": "F4.5-D01 (2.1)", "reason": "synthetic cycle"}]
        self.assertFalse(is_dag(nodes, cyclic)[0])

    # Fix 3 (T09): byte-level SHA-256 of historical v0.3 + cell-by-cell equality against v0.4
    def test_t09_matrix_27_cells_identical_to_historical_v03(self) -> None:
        v3_sha = hashlib.sha256(V3_HIST_PATH.read_bytes()).hexdigest()
        self.assertEqual(v3_sha, self.v21["source_refs"]["matrix_v0_3_historical_sha256"])
        self.assertEqual(self.v4["cells"], self.v3["cells"])
        self.assertEqual(len(self.v4["cells"]), 27)

    # Fix 4 (R-06): all 6 reconciled adjudication statuses present
    def test_r06_six_adjudication_statuses_reconciled(self) -> None:
        self.assertEqual(set(self.v21["allowed_statuses_reconciled_r06"]), EXPECTED_6_STATUSES)
        for d in self.v21["decisions"]:
            self.assertEqual(set(d["allowed_statuses"]), EXPECTED_6_STATUSES)
            self.assertEqual(d["decision_status"], "PENDING")
            self.assertEqual(d["limitations_required_when"], "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS")

    # Fix 5 (R-02): structured observability policy contract + negative tests
    def test_r02_observability_policy_positive_and_negatives(self) -> None:
        good = {
            "policy_id": "POL-OBS-01",
            "policy_version": "1.0",
            "event_class_covered": ["POLICY_VIOLATION"],
            "max_tolerable_gap_duration_seconds": 5,
            "declared_at_utc": "2026-12-26T09:00:00Z",
            "detection_capability_statement": "Heartbeats cobrem eventos persistentes.",
            "evidence_ref": "ev-pol-01",
        }
        self.assertTrue(validate_observability_policy(good, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION")[0])
        self.assertFalse(validate_observability_policy(None, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION")[0])
        late = dict(good, declared_at_utc="2026-12-26T10:05:00Z")
        self.assertFalse(validate_observability_policy(late, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION")[0])
        wrong_cls = dict(good, event_class_covered=["OTHER_CLASS"])
        self.assertFalse(validate_observability_policy(wrong_cls, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION")[0])

    # Controls & manifest integrity
    def test_manifest_and_locked_controls(self) -> None:
        lines = [ln.strip() for ln in MANIFEST_PATH.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertEqual(len(lines), 3)
        for ln in lines:
            exp, fname = ln.split(None, 1)
            self.assertEqual(hashlib.sha256((V21_DIR / fname).read_bytes()).hexdigest(), exp)
        self.assertEqual(self.v21["decisions_filled"], 0)
        self.assertEqual(self.v21["approved_thresholds"], 0)
        self.assertFalse(self.v21["c2_preregistration_authorized"])
        self.assertFalse(self.v21["frozen"])
        self.assertEqual(self.v21["c1_d03_status"], "NOT_ADJUDICATED")


if __name__ == "__main__":
    unittest.main()
