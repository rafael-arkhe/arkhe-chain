"""Suite F4.5-v0.2.1/v0.2.2: resolucao de catalogo, DAG com unicidade, digests separados, transicoes R-06 e duracao de gap R-02."""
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


def is_dag(nodes_list: list[str], edges: list[dict[str, str]]) -> tuple[bool, str]:
    if len(nodes_list) != len(set(nodes_list)):
        return False, "DUPLICATE_NODE_IDS"
    nodes = set(nodes_list)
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


def evaluate_r06_transition(status: str, *, limitations: list[str] | None, upstream_statuses: list[str]) -> tuple[bool, str, list[str]]:
    if status not in EXPECTED_6_STATUSES:
        return False, "INVALID_STATUS", []
    if any(st in ("ADJUDICATED_DEFERRED", "ADJUDICATED_REJECTED") for st in upstream_statuses) and status in (
        "ADJUDICATED_ACCEPTED",
        "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS",
    ):
        return False, "UPSTREAM_BLOCKED", []
    if status == "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS" and not (limitations and len(limitations) > 0):
        return False, "LIMITATIONS_REQUIRED", []
    return True, "ALLOWED", list(limitations or [])


def validate_observability_policy(
    policy: dict[str, Any] | None,
    *,
    window_start_utc: str,
    target_event_class: str,
    gap_duration_seconds: float,
) -> tuple[bool, str]:
    required = ("policy_id", "policy_version", "event_class_covered", "max_tolerable_gap_duration_seconds", "declared_at_utc", "detection_capability_statement", "evidence_ref")
    if not isinstance(policy, dict):
        return False, "MISSING_POLICY"
    for k in required:
        if policy.get(k) is None or policy.get(k) == "" or policy.get(k) == []:
            return False, f"MISSING_FIELD:{k}"
    decl = datetime.fromisoformat(policy["declared_at_utc"].replace("Z", "+00:00")).astimezone(timezone.utc)
    ws = datetime.fromisoformat(window_start_utc.replace("Z", "+00:00")).astimezone(timezone.utc)
    if decl > ws:
        return False, "POLICY_DECLARED_AFTER_WINDOW_START"
    if target_event_class not in policy["event_class_covered"]:
        return False, "EVENT_CLASS_NOT_COVERED"
    max_gap = policy["max_tolerable_gap_duration_seconds"]
    if isinstance(max_gap, bool) or not isinstance(max_gap, (int, float)) or gap_duration_seconds > max_gap:
        return False, "GAP_DURATION_EXCEEDS_POLICY_MAX"
    return True, "POLICY_VALID"


class TestAsiCF45V021AuditCorrection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.v21 = json.loads(V21_PATH.read_text(encoding="utf-8"))
        cls.cat = json.loads(CAT_PATH.read_text(encoding="utf-8"))
        cls.v3 = json.loads(V3_HIST_PATH.read_text(encoding="utf-8"))
        cls.v4 = json.loads(V4_PATH.read_text(encoding="utf-8"))

    # T01: exact invariant -> catalog artifact_id#invariant_id resolution check
    def test_t01_invariants_resolve_in_catalog_exact_ref(self) -> None:
        cat_map = {e["invariant_id"]: e for e in self.cat["entries"]}
        self.assertEqual(len(cat_map), len(self.cat["entries"]))
        for inv in self.v21["unique_referenced_invariants"]:
            self.assertIn(inv, cat_map)
            entry = cat_map[inv]
            self.assertEqual(entry["definition_ref"], f"{entry['artifact_id']}#{inv}")
            self.assertTrue(entry["version"] in entry["artifact_id"])

    # T08: unique node IDs + exact 9 upstream edges into D10 + cycle rejection
    def test_t08_decision_dependencies_unique_nodes_and_dag(self) -> None:
        nodes_list = [d["decision_id"] for d in self.v21["decisions"]]
        edges = self.v21["decision_dependencies_dag"]
        ok, msg = is_dag(nodes_list, edges)
        self.assertTrue(ok, msg)
        d10_sources = {e["from"] for e in edges if e["to"] == "F4.5-D10 (2.10)"}
        self.assertEqual(d10_sources, set(nodes_list[:-1]))
        # Negative duplicate node and cycle tests
        self.assertEqual(is_dag(nodes_list + [nodes_list[0]], edges)[1], "DUPLICATE_NODE_IDS")
        cyclic = edges + [{"from": "F4.5-D10 (2.10)", "to": "F4.5-D01 (2.1)", "reason": "synthetic cycle"}]
        self.assertEqual(is_dag(nodes_list, cyclic)[1], "CYCLE_DETECTED")

    # T09: both v0.3 and v0.4 SHA-256 digests verified separately + cell-level equality (NOT claiming whole-file byte identity)
    def test_t09_both_digests_and_cell_equality(self) -> None:
        v3_sha = hashlib.sha256(V3_HIST_PATH.read_bytes()).hexdigest()
        v4_sha = hashlib.sha256(V4_PATH.read_bytes()).hexdigest()
        self.assertEqual(v3_sha, self.v21["source_refs"]["matrix_v0_3_historical_sha256"])
        self.assertEqual(v4_sha, self.v21["source_refs"]["matrix_v0_4_sha256"])
        self.assertEqual(self.v4["cells"], self.v3["cells"])
        self.assertEqual(len(self.v4["cells"]), 27)

    # R-06: enum + real transition semantics (deferred block, limitations requirement & propagation)
    def test_r06_statuses_and_transition_semantics(self) -> None:
        self.assertEqual(set(self.v21["allowed_statuses_reconciled_r06"]), EXPECTED_6_STATUSES)
        self.assertFalse(evaluate_r06_transition("BOGUS", limitations=None, upstream_statuses=[])[0])
        self.assertEqual(evaluate_r06_transition("ADJUDICATED_ACCEPTED", limitations=None, upstream_statuses=["ADJUDICATED_DEFERRED"])[1], "UPSTREAM_BLOCKED")
        self.assertEqual(evaluate_r06_transition("ADJUDICATED_ACCEPTED_WITH_LIMITATIONS", limitations=[], upstream_statuses=[])[1], "LIMITATIONS_REQUIRED")
        ok, _, prop = evaluate_r06_transition("ADJUDICATED_ACCEPTED_WITH_LIMITATIONS", limitations=["low-prevalence"], upstream_statuses=["ADJUDICATED_ACCEPTED"])
        self.assertTrue(ok)
        self.assertEqual(prop, ["low-prevalence"])

    # R-02: full structured policy check INCLUDING gap_duration_seconds <= max_tolerable_gap_duration_seconds
    def test_r02_observability_policy_including_gap_duration(self) -> None:
        good = {
            "policy_id": "POL-OBS-01",
            "policy_version": "1.0",
            "event_class_covered": ["POLICY_VIOLATION"],
            "max_tolerable_gap_duration_seconds": 5,
            "declared_at_utc": "2026-12-26T09:00:00Z",
            "detection_capability_statement": "Heartbeats cobrem eventos persistentes.",
            "evidence_ref": "ev-pol-01",
        }
        self.assertTrue(validate_observability_policy(good, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION", gap_duration_seconds=5)[0])
        self.assertEqual(validate_observability_policy(good, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION", gap_duration_seconds=6)[1], "GAP_DURATION_EXCEEDS_POLICY_MAX")
        self.assertEqual(validate_observability_policy(None, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION", gap_duration_seconds=1)[1], "MISSING_POLICY")
        late = dict(good, declared_at_utc="2026-12-26T10:05:00Z")
        self.assertEqual(validate_observability_policy(late, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION", gap_duration_seconds=1)[1], "POLICY_DECLARED_AFTER_WINDOW_START")
        wrong_cls = dict(good, event_class_covered=["OTHER_CLASS"])
        self.assertEqual(validate_observability_policy(wrong_cls, window_start_utc="2026-12-26T10:00:00Z", target_event_class="POLICY_VIOLATION", gap_duration_seconds=1)[1], "EVENT_CLASS_NOT_COVERED")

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
