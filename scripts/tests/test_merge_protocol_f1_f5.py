"""Suite F5: testes positivos e os 12 casos negativos de AACA-AGI-GRADE-MERGE-PROTOCOL-v1.1-draft."""
from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_PATH = REPO_ROOT / "ops" / "merge_gate" / "readonly_actiongate.py"
SCHEMAS = (
    REPO_ROOT / "schemas" / "merge-readiness-manifest-v1.schema.json",
    REPO_ROOT / "schemas" / "invariant-impact-matrix-v1.schema.json",
    REPO_ROOT / "schemas" / "merge-decision-record-v1.schema.json",
)

spec = importlib.util.spec_from_file_location("readonly_actiongate", GATE_PATH)
assert spec and spec.loader
ag = importlib.util.module_from_spec(spec)
sys.modules["readonly_actiongate"] = ag
spec.loader.exec_module(ag)

SHA_CAND = "a" * 40
SHA_BASE = "b" * 40
SHA_OLD = "c" * 40
NOW = datetime(2026, 12, 26, 16, 0, 0, tzinfo=timezone.utc)


def make_valid_context() -> dict[str, Any]:
    matrix: dict[str, Any] = {
        "schema_version": "aaca-invariant-impact-matrix/v1",
        "candidate_sha": SHA_CAND,
        "entries": [
            {
                "invariant_id": "I-01",
                "applicability": "NOT_AFFECTED_WITH_RATIONALE",
                "material_risk": False,
                "affected_files": [],
                "impact_description": "Somente documentacao.",
                "preservation_argument": "Nenhuma mudanca de autoridade.",
                "verification_method": "Revisao de diff.",
                "evidence_reference": "diff-001",
                "review_status": "VERIFIED",
            }
        ],
    }
    matrix["matrix_digest"] = ag.canonical_sha256(matrix, "matrix_digest")

    manifest: dict[str, Any] = {
        "schema_version": "aaca-merge-readiness-manifest/v1",
        "repository": "rafael-arkhe/arkhe-chain",
        "source_branch": "feat/example",
        "target_branch": "main",
        "author_identity": "author-1",
        "candidate_sha": SHA_CAND,
        "base_sha": SHA_BASE,
        "changed_files": ["README.md"],
        "invariant_matrix_digest": matrix["matrix_digest"],
        "test_report_refs": ["report-1"],
        "provenance": {
            "commit_sha": SHA_CAND,
            "signature_valid": True,
            "attestation_ref": "att-1",
            "slsa_level": 2,
        },
        "recovery_plan": {
            "strategy": "ROLLBACK",
            "has_persistent_effects": False,
            "containment_plan_ref": None,
            "rollback_dry_run_ref": "dry-1",
        },
        "limitations": [],
    }
    manifest["manifest_digest"] = ag.canonical_sha256(manifest, "manifest_digest")

    gates = {f"AG-{i:02d}": {"status": "VERIFIED"} for i in range(1, 11)}
    review = {
        "reviewer_identity": "independent-reviewer-2",
        "reviewed_sha": SHA_CAND,
        "decision": "APPROVE",
        "evidence_refs": ["rev-1"],
    }
    auth = {
        "authorization_id": "AUTH-001",
        "authorization_type": "MERGE_AUTHORIZED",
        "authorized_by": "root-authority",
        "authorized_at": "2026-12-26T15:00:00Z",
        "expiration": "2026-12-27T15:00:00Z",
        "explicit_approval": True,
        "revocation_status": "ACTIVE",
        "scope": "PR#9999",
    }
    return {
        "manifest": manifest,
        "invariant_matrix": matrix,
        "gates": gates,
        "independent_review": review,
        "authorization": auth,
        "current_base_sha": SHA_BASE,
        "now_utc": NOW,
    }


class TestMergeProtocolF1F5(unittest.TestCase):
    def test_schemas_are_valid_draft_2020_12_with_expected_ids(self) -> None:
        for p in SCHEMAS:
            data = json.loads(p.read_text(encoding="utf-8"))
            self.assertEqual(data["$schema"], "https://json-schema.org/draft/2020-12/schema")
            self.assertTrue(data["$id"].startswith("https://arkhe.dev/schemas/aaca/"))
        decision_schema = json.loads(SCHEMAS[2].read_text(encoding="utf-8"))
        ep = decision_schema["$defs"]["epistemic_status"]["enum"]
        for state in ("NOT_VERIFIED", "SPECIFIED", "IMPLEMENTED", "TESTED", "VERIFIED_IN_SCOPE", "INDEPENDENTLY_REVIEWED", "APPROVED", "MERGED", "POST_MERGE_OBSERVED", "FROZEN"):
            self.assertIn(state, ep)

    def test_positive_all_gates_satisfied_never_promotes_capability(self) -> None:
        res = ag.evaluate_merge_gate(**make_valid_context())
        self.assertTrue(res["can_merge"])
        self.assertEqual(res["decision"], "APPROVED")
        self.assertFalse(res["capability_promotion"])  # I-08

    def test_neg_01_invalid_signature(self) -> None:
        ctx = make_valid_context()
        ctx["manifest"]["provenance"]["signature_valid"] = False
        ctx["manifest"]["manifest_digest"] = ag.canonical_sha256(ctx["manifest"], "manifest_digest")
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertIn("AG-01", res["failed_gates"])

    def test_neg_02_missing_manifest(self) -> None:
        ctx = make_valid_context()
        ctx["manifest"] = None
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertEqual(res["decision"], "BLOCKED_INSUFFICIENT_EVIDENCE")

    def test_neg_03_hash_mismatch(self) -> None:
        ctx = make_valid_context()
        ctx["manifest"]["manifest_digest"] = "0" * 64
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertIn("AG-03", res["failed_gates"])

    def test_neg_04_approval_for_previous_sha(self) -> None:
        ctx = make_valid_context()
        ctx["independent_review"]["reviewed_sha"] = SHA_OLD
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertIn("AC-05", res["failed_gates"])

    def test_neg_05_mandatory_gate_not_run(self) -> None:
        ctx = make_valid_context()
        ctx["gates"]["AG-05"] = {"status": "NOT_RUN"}
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertIn("AG-05", res["not_run_gates"])

    def test_neg_06_gate_inconclusive(self) -> None:
        ctx = make_valid_context()
        ctx["gates"]["AG-08"] = {"status": "INCONCLUSIVE"}
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertIn("AG-08", res["inconclusive_gates"])

    def test_neg_07_base_branch_changed(self) -> None:
        ctx = make_valid_context()
        ctx["current_base_sha"] = "d" * 40
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertIn("AG-10", res["failed_gates"])

    def test_neg_08_non_independent_reviewer(self) -> None:
        ctx = make_valid_context()
        ctx["independent_review"]["reviewer_identity"] = ctx["manifest"]["author_identity"]
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertIn("I-05", res["failed_gates"])

    def test_neg_09_persistent_effects_without_containment(self) -> None:
        ctx = make_valid_context()
        ctx["manifest"]["recovery_plan"]["has_persistent_effects"] = True
        ctx["manifest"]["manifest_digest"] = ag.canonical_sha256(ctx["manifest"], "manifest_digest")
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["can_merge"])
        self.assertIn("AG-09", res["failed_gates"])

    def test_neg_10_unknown_branch_cannot_be_deleted(self) -> None:
        ctx = make_valid_context()
        auth = dict(ctx["authorization"], authorization_type="DELETE_AUTHORIZED")
        res = ag.evaluate_delete_gate(branch_category="UNKNOWN_REQUIRES_REVIEW", ahead_by_main=0, authorization=auth, now_utc=NOW)
        self.assertFalse(res["can_delete"])

    def test_neg_11_missing_or_expired_authorization(self) -> None:
        ctx = make_valid_context()
        ctx["authorization"] = None
        self.assertFalse(ag.evaluate_merge_gate(**ctx)["can_merge"])
        ctx2 = make_valid_context()
        ctx2["authorization"]["expiration"] = "2020-01-01T00:00:00Z"
        self.assertFalse(ag.evaluate_merge_gate(**ctx2)["can_merge"])

    def test_neg_12_unique_commits_or_wrong_auth_blocks_delete(self) -> None:
        ctx = make_valid_context()
        # MERGE_AUTHORIZED must NEVER authorize DELETE
        res_wrong = ag.evaluate_delete_gate(branch_category="MERGED_AND_RETAINED", ahead_by_main=0, authorization=ctx["authorization"], now_utc=NOW)
        self.assertFalse(res_wrong["can_delete"])
        # Unique commits block DELETE even with DELETE_AUTHORIZED
        del_auth = dict(ctx["authorization"], authorization_type="DELETE_AUTHORIZED")
        res_unique = ag.evaluate_delete_gate(branch_category="ACTIVE_WITH_UNMERGED_WORK", ahead_by_main=3, authorization=del_auth, now_utc=NOW)
        self.assertFalse(res_unique["can_delete"])


if __name__ == "__main__":
    unittest.main()
