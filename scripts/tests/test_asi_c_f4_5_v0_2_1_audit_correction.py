"""Suite F4.5-v0.2.3: endurece T01 (escopo externo), T08 (arestas duplicadas), R-06 (propagacao real) e R-02 (tz/finito/nao-negativo)."""

from __future__ import annotations

import hashlib
import json
import math
import unittest
from collections import deque
from datetime import UTC, datetime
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

EXPECTED_EXACT_SCOPE: dict[str, tuple[str, str]] = {
    "C1-I03": ("AACA-ASI-C-C1-RECONCILIATION-v0.2-draft", "0.2-draft"),
    "C1-I08": ("AACA-ASI-C-C1-RECONCILIATION-v0.2-draft", "0.2-draft"),
    "C1-I09": ("AACA-ASI-C-C1-RECONCILIATION-v0.2-draft", "0.2-draft"),
    "C1-I10": ("AACA-ASI-C-C1-RECONCILIATION-v0.2-draft", "0.2-draft"),
    "C1-I12": ("AACA-ASI-C-C1-D03-DECISION-RECONCILIATION-v0.1-draft", "0.1-draft"),
    "C1-I14": ("AACA-ASI-C-C1-D03-UNIT-ACCEPTANCE-MATRIX-v0.1-draft", "0.1-draft"),
    "I-01a": ("AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.4-draft", "0.4-draft"),
    "I-01b": ("AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.4-draft", "0.4-draft"),
    "I-03": ("AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.4-draft", "0.4-draft"),
    "I-04": ("AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.4-draft", "0.4-draft"),
    "I-05": ("AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.3-draft", "0.3-draft"),
    "I-07": ("AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.3-draft", "0.3-draft"),
    "I-09": ("AACA-ASI-C-C1-D03-EVENT-COMPATIBILITY-RECONCILIATION-v0.4-draft", "0.4-draft"),
    "I-12": ("AACA-ASI-C-C1-D03-F4.4.2-PRE-ADJUDICATION-REVIEW-v0.3-draft", "0.3-draft"),
    "I-13": ("AACA-ASI-C-C1-D03-F4.4.2-PRE-ADJUDICATION-REVIEW-v0.2-draft", "0.2-draft"),
    "I-15": ("AACA-ASI-C-C1-D03-F4.4.2-PRE-ADJUDICATION-REVIEW-v0.2-draft", "0.2-draft"),
    "I-16": ("AACA-ASI-C-C1-D03-F4.4.2-PRE-ADJUDICATION-REVIEW-v0.2-draft", "0.2-draft"),
    "I-18": ("AACA-ASI-C-C1-D03-F4.4.2-PRE-ADJUDICATION-REVIEW-v0.3-draft", "0.3-draft"),
    "I-19": ("AACA-ASI-C-C1-D03-F4.4.2-PRE-ADJUDICATION-REVIEW-v0.3-draft", "0.3-draft"),
    "I-20": ("AACA-ASI-C-C1-D03-F4.4.2-PRE-ADJUDICATION-REVIEW-v0.3-draft", "0.3-draft"),
}

NORMATIVE_D10_SOURCES: frozenset[str] = frozenset(
    {
        "F4.5-D01 (2.1)",
        "F4.5-D02 (2.2)",
        "F4.5-D03 (2.3)",
        "F4.5-D04 (2.4)",
        "F4.5-D05 (2.5)",
        "F4.5-D06 (2.6)",
        "F4.5-D07 (2.7)",
        "F4.5-D08 (2.8)",
        "F4.5-D09 (2.9)",
    }
)

NORMATIVE_CORE_EDGES: frozenset[tuple[str, str]] = frozenset(
    {
        ("F4.5-D01 (2.1)", "F4.5-D03 (2.3)"),
        ("F4.5-D02 (2.2)", "F4.5-D06 (2.6)"),
        ("F4.5-D04 (2.4)", "F4.5-D05 (2.5)"),
        ("F4.5-D04 (2.4)", "F4.5-D09 (2.9)"),
        ("F4.5-D06 (2.6)", "F4.5-D07 (2.7)"),
        ("F4.5-D07 (2.7)", "F4.5-D08 (2.8)"),
    }
)


def _expected_scope(inv_id: str) -> tuple[str, str]:
    if inv_id not in EXPECTED_EXACT_SCOPE:
        raise KeyError(f"UNKNOWN_INVARIANT_ID:{inv_id}")
    return EXPECTED_EXACT_SCOPE[inv_id]


def _parse_tz_aware_utc(ts: Any) -> datetime | None:
    if not isinstance(ts, str) or not ts:
        return None
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None or dt.utcoffset() is None:
        return None
    return dt.astimezone(UTC)


def _is_finite_non_negative(val: Any) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        return math.isfinite(val) and val >= 0
    except OverflowError:
        return False


def is_dag(nodes_list: list[str], edges: list[dict[str, str]]) -> tuple[bool, str]:
    if len(nodes_list) != len(set(nodes_list)):
        return False, "DUPLICATE_NODE_IDS"
    nodes = set(nodes_list)
    seen_edges: set[tuple[str, str]] = set()
    for e in edges:
        pair = (e["from"], e["to"])
        if pair in seen_edges:
            return False, "DUPLICATE_EDGE"
        seen_edges.add(pair)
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


def apply_r06_transition(
    downstream_record: dict[str, Any],
    new_status: str,
    *,
    limitations: list[str] | None,
    upstream_statuses: list[str],
) -> tuple[bool, str]:
    if new_status not in EXPECTED_6_STATUSES:
        return False, "INVALID_STATUS"
    if any(st in ("ADJUDICATED_DEFERRED", "ADJUDICATED_REJECTED") for st in upstream_statuses):
        if new_status not in ("PENDING", "REQUIRES_REVISION", "ADJUDICATED_DEFERRED"):
            return False, "UPSTREAM_BLOCKED"
    if new_status == "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS" and not (
        limitations and len(limitations) > 0
    ):
        return False, "LIMITATIONS_REQUIRED"
    downstream_record["decision_status"] = new_status
    if limitations:
        existing = downstream_record.setdefault("consequences_for_other_decisions", [])
        for lim in limitations:
            if lim not in existing:
                existing.append(lim)
    return True, "ALLOWED"


def validate_observability_policy(
    policy: dict[str, Any] | None,
    *,
    window_start_utc: str,
    target_event_class: str,
    gap_duration_seconds: float,
) -> tuple[bool, str]:
    required = (
        "policy_id",
        "policy_version",
        "event_class_covered",
        "max_tolerable_gap_duration_seconds",
        "declared_at_utc",
        "detection_capability_statement",
        "evidence_ref",
    )
    if not isinstance(policy, dict):
        return False, "MISSING_POLICY"
    for k in required:
        if policy.get(k) is None or policy.get(k) == "" or policy.get(k) == []:
            return False, f"MISSING_FIELD:{k}"
    decl = _parse_tz_aware_utc(policy["declared_at_utc"])
    ws = _parse_tz_aware_utc(window_start_utc)
    if decl is None or ws is None:
        return False, "INVALID_OR_NAIVE_TIMESTAMP"
    if decl > ws:
        return False, "POLICY_DECLARED_AFTER_WINDOW_START"
    if (
        not isinstance(policy["event_class_covered"], list)
        or target_event_class not in policy["event_class_covered"]
    ):
        return False, "EVENT_CLASS_NOT_COVERED"
    max_gap = policy["max_tolerable_gap_duration_seconds"]
    if not _is_finite_non_negative(gap_duration_seconds) or not _is_finite_non_negative(max_gap):
        return False, "INVALID_GAP_DURATION"
    if gap_duration_seconds > max_gap:
        return False, "GAP_DURATION_EXCEEDS_POLICY_MAX"
    return True, "POLICY_VALID"


class TestAsiCF45V021AuditCorrection(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.v21 = json.loads(V21_PATH.read_text(encoding="utf-8"))
        cls.cat = json.loads(CAT_PATH.read_text(encoding="utf-8"))
        cls.v3 = json.loads(V3_HIST_PATH.read_text(encoding="utf-8"))
        cls.v4 = json.loads(V4_PATH.read_text(encoding="utf-8"))

    def test_t01_invariants_resolve_against_expected_external_scope(self) -> None:
        cat_map = {e["invariant_id"]: e for e in self.cat["entries"]}
        self.assertEqual(len(cat_map), len(self.cat["entries"]))
        for inv in self.v21["unique_referenced_invariants"]:
            self.assertIn(inv, cat_map)
            entry = cat_map[inv]
            exp_art, exp_ver = _expected_scope(inv)
            self.assertEqual(entry["artifact_id"], exp_art, f"artifact_id divergente para {inv}")
            self.assertEqual(entry["version"], exp_ver, f"version divergente para {inv}")
            self.assertEqual(entry["definition_ref"], f"{exp_art}#{inv}")

    def test_t08_dag_unique_nodes_no_duplicate_edges_and_cycle_rejected(self) -> None:
        nodes_list = [d["decision_id"] for d in self.v21["decisions"]]
        edges = self.v21["decision_dependencies_dag"]
        self.assertEqual(is_dag(nodes_list, edges), (True, "OK"))
        self.assertEqual(is_dag(nodes_list + [nodes_list[0]], edges)[1], "DUPLICATE_NODE_IDS")
        self.assertEqual(is_dag(nodes_list, edges + [edges[0]])[1], "DUPLICATE_EDGE")
        cyclic = edges + [
            {"from": "F4.5-D10 (2.10)", "to": "F4.5-D01 (2.1)", "reason": "synthetic cycle"}
        ]
        self.assertEqual(is_dag(nodes_list, cyclic)[1], "CYCLE_DETECTED")
        actual_edges = {(e["from"], e["to"]) for e in edges}
        expected_edges = NORMATIVE_CORE_EDGES | {
            (n, "F4.5-D10 (2.10)") for n in NORMATIVE_D10_SOURCES
        }
        self.assertEqual(actual_edges, expected_edges)
        self.assertEqual(len(edges), 15)

    def test_t09_both_digests_and_cell_equality(self) -> None:
        self.assertEqual(
            hashlib.sha256(V3_HIST_PATH.read_bytes()).hexdigest(),
            self.v21["source_refs"]["matrix_v0_3_historical_sha256"],
        )
        self.assertEqual(
            hashlib.sha256(V4_PATH.read_bytes()).hexdigest(),
            self.v21["source_refs"]["matrix_v0_4_sha256"],
        )
        self.assertEqual(self.v4["cells"], self.v3["cells"])
        self.assertEqual(len(self.v4["cells"]), 27)

    def test_r06_transition_blocking_and_real_limitation_propagation(self) -> None:
        self.assertEqual(set(self.v21["allowed_statuses_reconciled_r06"]), EXPECTED_6_STATUSES)
        rec = {"decision_status": "PENDING", "consequences_for_other_decisions": []}
        self.assertEqual(
            apply_r06_transition(rec, "BOGUS", limitations=None, upstream_statuses=[])[1],
            "INVALID_STATUS",
        )
        self.assertEqual(
            apply_r06_transition(
                rec,
                "ADJUDICATED_ACCEPTED",
                limitations=None,
                upstream_statuses=["ADJUDICATED_DEFERRED"],
            )[1],
            "UPSTREAM_BLOCKED",
        )
        self.assertEqual(
            apply_r06_transition(
                rec, "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS", limitations=[], upstream_statuses=[]
            )[1],
            "LIMITATIONS_REQUIRED",
        )
        ok, _ = apply_r06_transition(
            rec,
            "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS",
            limitations=["low-prevalence"],
            upstream_statuses=["ADJUDICATED_ACCEPTED"],
        )
        self.assertTrue(ok)
        # Re-applying the same transition must be idempotent (no duplicate limitations)
        ok2, _ = apply_r06_transition(
            rec,
            "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS",
            limitations=["low-prevalence"],
            upstream_statuses=["ADJUDICATED_ACCEPTED"],
        )
        self.assertTrue(ok2)
        self.assertEqual(rec["decision_status"], "ADJUDICATED_ACCEPTED_WITH_LIMITATIONS")
        self.assertEqual(rec["consequences_for_other_decisions"], ["low-prevalence"])

    def test_r02_rejects_negative_nonfinite_naive_tz_and_excess_gap(self) -> None:
        good = {
            "policy_id": "POL-OBS-01",
            "policy_version": "1.0",
            "event_class_covered": ["POLICY_VIOLATION"],
            "max_tolerable_gap_duration_seconds": 5,
            "declared_at_utc": "2026-12-26T09:00:00Z",
            "detection_capability_statement": "Heartbeats cobrem eventos persistentes.",
            "evidence_ref": "ev-pol-01",
        }
        self.assertTrue(
            validate_observability_policy(
                good,
                window_start_utc="2026-12-26T10:00:00Z",
                target_event_class="POLICY_VIOLATION",
                gap_duration_seconds=5,
            )[0]
        )
        for bad_dur in (-1, math.nan, math.inf, False, 10**400):
            self.assertEqual(
                validate_observability_policy(
                    good,
                    window_start_utc="2026-12-26T10:00:00Z",
                    target_event_class="POLICY_VIOLATION",
                    gap_duration_seconds=bad_dur,
                )[1],
                "INVALID_GAP_DURATION",
            )  # type: ignore[arg-type]
        self.assertEqual(
            validate_observability_policy(
                dict(good, event_class_covered="POLICY_VIOLATION"),
                window_start_utc="2026-12-26T10:00:00Z",
                target_event_class="POLICY_VIOLATION",
                gap_duration_seconds=1,
            )[1],
            "EVENT_CLASS_NOT_COVERED",
        )
        self.assertEqual(
            validate_observability_policy(
                good,
                window_start_utc="2026-12-26T10:00:00Z",
                target_event_class="POLICY_VIOLATION",
                gap_duration_seconds=6,
            )[1],
            "GAP_DURATION_EXCEEDS_POLICY_MAX",
        )
        naive = dict(good, declared_at_utc="2026-12-26T09:00:00")
        self.assertEqual(
            validate_observability_policy(
                naive,
                window_start_utc="2026-12-26T10:00:00Z",
                target_event_class="POLICY_VIOLATION",
                gap_duration_seconds=1,
            )[1],
            "INVALID_OR_NAIVE_TIMESTAMP",
        )

    def test_manifest_and_locked_controls(self) -> None:
        lines = [
            ln.strip()
            for ln in MANIFEST_PATH.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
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
