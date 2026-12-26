"""Negative and guardrail tests for the read-only AACA merge ActionGate."""

from __future__ import annotations

import copy
import json
import sys
import unittest
from datetime import UTC, datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops" / "merge_gate"))
import action_gate  # noqa: E402

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=UTC)
SHA = "a" * 40
SHA256 = "b" * 64


def valid_documents() -> tuple[dict, dict, dict, dict]:
    manifest = {
        "schema_version": "1.0",
        "repository": "rafael-arkhe/arkhe-chain",
        "source_branch": "feat/aaca-merge-gate-f1-f5",
        "source_head_sha": SHA,
        "base_branch": "main",
        "base_sha": "c" * 40,
        "pull_request": {
            "number": 3000,
            "url": "https://github.com/rafael-arkhe/arkhe-chain/pull/3000",
        },
        "author_identity": "developer-a",
        "artifacts": {
            "test_report": {
                "reference": "evidence/tests.json",
                "status": "PASS",
                "sha256": SHA256,
            },
            "security_report": {
                "reference": "evidence/security.json",
                "status": "PASS",
                "sha256": SHA256,
            },
            "provenance": {
                "attestation_ref": "evidence/provenance.json",
                "attestation_sha256": SHA256,
                "verification_status": "EXTERNAL_VERIFICATION_RECORDED",
                "verifier_identity": "verifier-z",
            },
            "rollback_plan": {
                "reference": "docs/rollback.md",
                "status": "PASS",
                "sha256": SHA256,
            },
        },
    }
    matrix = {
        "schema_version": "1.0",
        "repository": "rafael-arkhe/arkhe-chain",
        "source_head_sha": SHA,
        "items": [
            {
                "invariant_id": "I-01",
                "applicability": "AFFECTED",
                "rationale": "Gate boundary touched",
                "verification_status": "VERIFIED_IN_SCOPE",
                "evidence_refs": ["evidence/i01.json"],
            }
        ],
    }
    authorization = {
        "schema_version": "1.0",
        "authorization_id": "auth-001",
        "authorization_type": "MERGE_AUTHORIZED",
        "repository": "rafael-arkhe/arkhe-chain",
        "source_head_sha": SHA,
        "authorized_by": "maintainer-b",
        "authorized_at": "2026-12-26T10:00:00Z",
        "expires_at": "2026-12-27T10:00:00Z",
        "explicit_approval": True,
        "revoked": False,
    }
    decision = {
        "schema_version": "1.0",
        "repository": "rafael-arkhe/arkhe-chain",
        "pull_request_number": 3000,
        "source_head_sha": SHA,
        "independent_review": {
            "reviewer_identity": None,
            "reviewed_sha": None,
            "decision": "PENDING",
        },
        "actiongate": {"decision": "PENDING"},
        "merge_result": {"status": "NOT_MERGED", "merge_commit_sha": None},
        "epistemic_status": "NOT_VERIFIED",
    }
    return manifest, matrix, authorization, decision


def valid_delete_authorization() -> dict:
    return {
        "schema_version": "1.0",
        "authorization_id": "del-001",
        "authorization_type": "DELETE_AUTHORIZED",
        "repository": "rafael-arkhe/arkhe-chain",
        "source_branch": "stitch/old-merged",
        "source_head_sha": SHA,
        "authorized_by": "maintainer-b",
        "authorized_at": "2026-12-26T10:00:00Z",
        "expires_at": "2026-12-27T10:00:00Z",
        "explicit_approval": True,
        "revoked": False,
    }


@unittest.skipUnless(
    action_gate.Draft202012Validator is not None,
    "jsonschema dependency absent; dedicated workflow installs it",
)
class TestAacaMergeActionGate(unittest.TestCase):
    def evaluate(self, docs=None):
        m, i, a, d = docs or valid_documents()
        return action_gate.evaluate_documents(m, i, a, d, now=NOW)

    def test_single_canonical_merge_gate_module_and_schema_dir(self):
        merge_gate_py_files = sorted(p.name for p in (ROOT / "ops" / "merge_gate").glob("*.py"))
        self.assertEqual(
            merge_gate_py_files,
            ["action_gate.py"],
            f"Expected single canonical module in ops/merge_gate/, found: {merge_gate_py_files}",
        )

        schemas_root = ROOT / "schemas"
        duplicate_merge_schemas = sorted(
            p.name
            for pattern in ("*merge*v1.schema.json", "*invariant-impact*v1.schema.json")
            for p in schemas_root.glob(pattern)
        )
        self.assertEqual(
            duplicate_merge_schemas,
            [],
            f"Duplicate root merge-protocol schemas must not exist outside schemas/merge-protocol/: {duplicate_merge_schemas}",
        )

        canonical_schemas = sorted(p.name for p in action_gate.SCHEMA_DIR.glob("*.schema.json"))
        self.assertEqual(canonical_schemas, sorted(action_gate.SCHEMA_FILES.values()))

    def test_schema_documents_are_valid_draft_2020_12(self):
        for filename in action_gate.SCHEMA_FILES.values():
            schema = json.loads((action_gate.SCHEMA_DIR / filename).read_text(encoding="utf-8"))
            action_gate.Draft202012Validator.check_schema(schema)

    def test_valid_pending_review_is_only_ready_for_independent_review(self):
        result = self.evaluate()
        self.assertEqual(result["decision"], "READY_FOR_INDEPENDENT_REVIEW")
        self.assertFalse(result["merge_performed"])
        self.assertFalse(result["repository_mutated"])

    def test_valid_independent_review_is_only_eligible_for_human_decision(self):
        docs = valid_documents()
        docs[3]["independent_review"] = {
            "reviewer_identity": "reviewer-c",
            "reviewed_sha": SHA,
            "decision": "APPROVE",
        }
        result = self.evaluate(docs)
        self.assertEqual(result["decision"], "ELIGIBLE_FOR_HUMAN_MERGE_DECISION")
        self.assertFalse(result["merge_performed"])

    def test_missing_schema_field_blocks(self):
        docs = valid_documents()
        del docs[0]["source_head_sha"]
        self.assertEqual(self.evaluate(docs)["decision"], "BLOCKED")

    def test_unknown_additional_field_blocks(self):
        docs = valid_documents()
        docs[0]["auto_merge"] = True
        self.assertEqual(self.evaluate(docs)["decision"], "BLOCKED")

    def test_invalid_commit_sha_blocks(self):
        docs = valid_documents()
        docs[0]["source_head_sha"] = "not-a-sha"
        self.assertEqual(self.evaluate(docs)["decision"], "BLOCKED")

    def test_manifest_impact_sha_mismatch_blocks(self):
        docs = valid_documents()
        docs[1]["source_head_sha"] = "d" * 40
        self.assertIn("IMPACT_MATRIX_SHA_MISMATCH", self.evaluate(docs)["blockers"])

    def test_decision_sha_mismatch_blocks(self):
        docs = valid_documents()
        docs[3]["source_head_sha"] = "d" * 40
        self.assertIn("DECISION_SHA_MISMATCH", self.evaluate(docs)["blockers"])

    def test_authorization_sha_mismatch_blocks(self):
        docs = valid_documents()
        docs[2]["source_head_sha"] = "d" * 40
        self.assertIn("AUTHORIZATION_SHA_MISMATCH", self.evaluate(docs)["blockers"])

    def test_authorization_wrong_type_blocks(self):
        docs = valid_documents()
        docs[2]["authorization_type"] = "DELETE_AUTHORIZED"
        self.assertIn("AUTHORIZATION_TYPE_NOT_MERGE", self.evaluate(docs)["blockers"])

    def test_revoked_authorization_blocks(self):
        docs = valid_documents()
        docs[2]["revoked"] = True
        self.assertIn("AUTHORIZATION_REVOKED", self.evaluate(docs)["blockers"])

    def test_non_explicit_authorization_blocks(self):
        docs = valid_documents()
        docs[2]["explicit_approval"] = False
        self.assertIn("AUTHORIZATION_NOT_EXPLICIT", self.evaluate(docs)["blockers"])

    def test_expired_authorization_blocks(self):
        docs = valid_documents()
        docs[2]["expires_at"] = "2026-12-26T11:59:59Z"
        self.assertIn("AUTHORIZATION_EXPIRED", self.evaluate(docs)["blockers"])

    def test_future_authorization_blocks(self):
        docs = valid_documents()
        docs[2]["authorized_at"] = "2026-12-26T12:00:01Z"
        self.assertIn("AUTHORIZATION_NOT_YET_VALID", self.evaluate(docs)["blockers"])

    def test_naive_or_malformed_timestamp_blocks_and_explicit_offset_passes(self):
        for bad_ts in ("not-a-timestamp", "2026-12-26T10:00:00", "2026-13-45T99:00:00Z"):
            docs = valid_documents()
            docs[2]["authorized_at"] = bad_ts
            self.assertEqual(self.evaluate(docs)["decision"], "BLOCKED")

        docs_offset = valid_documents()
        docs_offset[2]["authorized_at"] = "2026-12-26T08:00:00-03:00"
        docs_offset[2]["expires_at"] = "2026-12-27T08:00:00-03:00"
        self.assertEqual(self.evaluate(docs_offset)["decision"], "READY_FOR_INDEPENDENT_REVIEW")

    def test_author_cannot_authorize_own_merge(self):
        docs = valid_documents()
        docs[2]["authorized_by"] = docs[0]["author_identity"]
        self.assertIn("AUTHOR_CANNOT_AUTHORIZE_OWN_MERGE", self.evaluate(docs)["blockers"])

    def test_not_run_test_report_blocks(self):
        docs = valid_documents()
        docs[0]["artifacts"]["test_report"]["status"] = "NOT_RUN"
        self.assertIn("ARTIFACT_TEST_REPORT_NOT_PASS", self.evaluate(docs)["blockers"])

    def test_security_failure_blocks(self):
        docs = valid_documents()
        docs[0]["artifacts"]["security_report"]["status"] = "FAIL"
        self.assertIn("ARTIFACT_SECURITY_REPORT_NOT_PASS", self.evaluate(docs)["blockers"])

    def test_rollback_not_tested_blocks(self):
        docs = valid_documents()
        docs[0]["artifacts"]["rollback_plan"]["status"] = "INCONCLUSIVE"
        self.assertIn("ARTIFACT_ROLLBACK_PLAN_NOT_PASS", self.evaluate(docs)["blockers"])

    def test_external_attestation_not_recorded_blocks(self):
        docs = valid_documents()
        docs[0]["artifacts"]["provenance"]["verification_status"] = "NOT_VERIFIED"
        self.assertIn(
            "EXTERNAL_PROVENANCE_VERIFICATION_NOT_RECORDED", self.evaluate(docs)["blockers"]
        )

    def test_missing_external_verifier_identity_blocks(self):
        docs = valid_documents()
        docs[0]["artifacts"]["provenance"].pop("verifier_identity")
        self.assertIn("EXTERNAL_VERIFIER_IDENTITY_MISSING", self.evaluate(docs)["blockers"])

    def test_external_verifier_cannot_be_author(self):
        docs = valid_documents()
        docs[0]["artifacts"]["provenance"]["verifier_identity"] = "developer-a"
        self.assertIn("EXTERNAL_VERIFIER_NOT_INDEPENDENT", self.evaluate(docs)["blockers"])

    def test_stale_actiongate_decision_blocks(self):
        docs = valid_documents()
        docs[3]["actiongate"]["decision"] = "ELIGIBLE_FOR_HUMAN_MERGE_DECISION"
        self.assertIn("DECISION_ACTIONGATE_STATE_NOT_PENDING", self.evaluate(docs)["blockers"])

    def test_decision_schema_rejects_ambiguous_approved_state(self):
        docs = valid_documents()
        docs[3]["actiongate"]["decision"] = "APPROVED"
        self.assertEqual(self.evaluate(docs)["decision"], "BLOCKED")

    def test_preflight_refuses_already_merged_record(self):
        docs = valid_documents()
        docs[3]["merge_result"] = {"status": "MERGED", "merge_commit_sha": "e" * 40}
        self.assertIn("MERGE_RESULT_ALREADY_RECORDED", self.evaluate(docs)["blockers"])

    def test_unknown_invariant_applicability_blocks(self):
        docs = valid_documents()
        docs[1]["items"][0]["applicability"] = "UNKNOWN"
        self.assertIn("INVARIANT_APPLICABILITY_UNKNOWN:I-01", self.evaluate(docs)["blockers"])

    def test_affected_invariant_without_verification_blocks(self):
        docs = valid_documents()
        docs[1]["items"][0]["verification_status"] = "NOT_VERIFIED"
        self.assertIn("AFFECTED_INVARIANT_NOT_VERIFIED:I-01", self.evaluate(docs)["blockers"])

    def test_affected_invariant_without_evidence_blocks(self):
        docs = valid_documents()
        docs[1]["items"][0]["evidence_refs"] = []
        self.assertIn("AFFECTED_INVARIANT_EVIDENCE_MISSING:I-01", self.evaluate(docs)["blockers"])

    def test_unaffected_invariant_without_rationale_blocks(self):
        docs = valid_documents()
        docs[1]["items"][0]["applicability"] = "NOT_AFFECTED_WITH_RATIONALE"
        docs[1]["items"][0]["rationale"] = " "
        self.assertIn("INVARIANT_RATIONALE_MISSING:I-01", self.evaluate(docs)["blockers"])

    def test_reviewer_cannot_be_author(self):
        docs = valid_documents()
        docs[3]["independent_review"] = {
            "reviewer_identity": "developer-a",
            "reviewed_sha": SHA,
            "decision": "APPROVE",
        }
        self.assertIn("REVIEWER_NOT_INDEPENDENT", self.evaluate(docs)["blockers"])

    def test_reviewer_cannot_be_authorizer(self):
        docs = valid_documents()
        docs[3]["independent_review"] = {
            "reviewer_identity": "maintainer-b",
            "reviewed_sha": SHA,
            "decision": "APPROVE",
        }
        self.assertIn("REVIEWER_NOT_INDEPENDENT", self.evaluate(docs)["blockers"])

    def test_approval_for_different_sha_blocks(self):
        docs = valid_documents()
        docs[3]["independent_review"] = {
            "reviewer_identity": "reviewer-c",
            "reviewed_sha": "d" * 40,
            "decision": "APPROVE",
        }
        self.assertIn("REVIEW_SHA_MISMATCH", self.evaluate(docs)["blockers"])

    def test_request_changes_blocks(self):
        docs = valid_documents()
        docs[3]["independent_review"]["decision"] = "REQUEST_CHANGES"
        self.assertIn("INDEPENDENT_REVIEW_REQUEST_CHANGES", self.evaluate(docs)["blockers"])

    def test_gate_does_not_claim_cryptographic_reverification(self):
        result = self.evaluate()
        self.assertFalse(result["external_attestation_reverified"])
        self.assertEqual(
            result["provenance_scope"],
            "REFERENCE_PRESENT_NOT_CRYPTOGRAPHICALLY_REVERIFIED",
        )

    def test_inputs_are_not_mutated(self):
        docs = valid_documents()
        before = copy.deepcopy(docs)
        self.evaluate(docs)
        self.assertEqual(docs, before)

    def test_delete_gate_rejects_unlisted_category_fail_closed(self):
        self.assertEqual(
            action_gate.ELIGIBLE_DELETE_CATEGORIES,
            frozenset({"MERGED_AND_RETAINED", "STALE_NO_UNIQUE_COMMITS"}),
        )
        del_auth = valid_delete_authorization()
        for category in (
            "BRAND_NEW_UNLISTED_CATEGORY",
            "ACTIVE_WITH_UNMERGED_WORK",
            "UNKNOWN_REQUIRES_REVIEW",
            "",
        ):
            result = action_gate.evaluate_delete_gate(
                branch_category=category,
                ahead_by_main=0,
                authorization=del_auth,
                repository="rafael-arkhe/arkhe-chain",
                branch_name="stitch/old-merged",
                now=NOW,
            )
            self.assertEqual(result["decision"], "BLOCKED")
            self.assertFalse(result["eligible_for_human_delete"])
            self.assertFalse(result["delete_performed"])
            self.assertIn("DELETE_CATEGORY_NOT_ELIGIBLE", result["blockers"])

    def test_delete_gate_allows_closed_allowlist_categories_without_mutating(self):
        for category in sorted(action_gate.ELIGIBLE_DELETE_CATEGORIES):
            del_auth = valid_delete_authorization()
            del_auth["authorized_at"] = "2026-12-26T08:00:00-03:00"
            before = copy.deepcopy(del_auth)
            result = action_gate.evaluate_delete_gate(
                branch_category=category,
                ahead_by_main=0,
                authorization=del_auth,
                repository="rafael-arkhe/arkhe-chain",
                branch_name="stitch/old-merged",
                now=NOW,
            )
            self.assertEqual(result["decision"], "ELIGIBLE_FOR_HUMAN_DELETE_DECISION")
            self.assertTrue(result["eligible_for_human_delete"])
            self.assertFalse(result["delete_performed"])
            self.assertFalse(result["repository_mutated"])
            self.assertEqual(result["blockers"], [])
            self.assertEqual(del_auth, before)

    def test_delete_gate_ahead_by_main_rejects_non_zero_and_bool(self):
        del_auth = valid_delete_authorization()
        for bad_val in (False, True, -1, 1, 0.0, "0", None):
            result = action_gate.evaluate_delete_gate(
                branch_category="MERGED_AND_RETAINED",
                ahead_by_main=bad_val,  # type: ignore[arg-type]
                authorization=del_auth,
                repository="rafael-arkhe/arkhe-chain",
                branch_name="stitch/old-merged",
                now=NOW,
            )
            self.assertFalse(
                result["eligible_for_human_delete"],
                f"Expected rejection for ahead_by_main={bad_val!r}",
            )
            self.assertIn("DELETE_AHEAD_BY_MAIN_MUST_BE_ZERO", result["blockers"])

    def test_delete_gate_scope_and_authorization_negative_cases(self):
        del_auth = valid_delete_authorization()

        empty_repo = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=del_auth,
            repository="   ",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("DELETE_REPOSITORY_REQUIRED", empty_repo["blockers"])

        empty_branch = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=del_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="",
            now=NOW,
        )
        self.assertIn("DELETE_BRANCH_NAME_REQUIRED", empty_branch["blockers"])

        missing_auth = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=None,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("DELETE_AUTHORIZATION_MISSING", missing_auth["blockers"])

        wrong_type_auth = valid_delete_authorization()
        wrong_type_auth["authorization_type"] = "MERGE_AUTHORIZED"
        wrong_type = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=wrong_type_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("AUTHORIZATION_TYPE_NOT_DELETE", wrong_type["blockers"])

        revoked_auth = valid_delete_authorization()
        revoked_auth["revoked"] = True
        revoked = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=revoked_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("AUTHORIZATION_REVOKED", revoked["blockers"])

        future_auth = valid_delete_authorization()
        future_auth["authorized_at"] = "2026-12-26T17:00:00Z"
        future = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=future_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("AUTHORIZATION_NOT_YET_VALID", future["blockers"])

        expired_auth = valid_delete_authorization()
        expired_auth["expires_at"] = "2026-12-26T11:59:59Z"
        expired = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=expired_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("AUTHORIZATION_EXPIRED", expired["blockers"])

        naive_ts_auth = valid_delete_authorization()
        naive_ts_auth["authorized_at"] = "2026-12-26T10:00:00"
        naive_ts = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=naive_ts_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertEqual(naive_ts["decision"], "BLOCKED")

        repo_mismatch_auth = valid_delete_authorization()
        repo_mismatch_auth["repository"] = "other/repo"
        repo_mismatch = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=repo_mismatch_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("AUTHORIZATION_REPOSITORY_MISMATCH", repo_mismatch["blockers"])

        branch_mismatch_auth = valid_delete_authorization()
        branch_mismatch_auth["source_branch"] = "stitch/other-branch"
        branch_mismatch = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=branch_mismatch_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("AUTHORIZATION_BRANCH_MISMATCH", branch_mismatch["blockers"])

        missing_branch_auth = valid_delete_authorization()
        del missing_branch_auth["source_branch"]
        missing_branch = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=missing_branch_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertIn("AUTHORIZATION_SOURCE_BRANCH_MISSING", missing_branch["blockers"])

        extra_field_auth = valid_delete_authorization()
        extra_field_auth["auto_delete"] = True
        extra_field = action_gate.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=extra_field_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now=NOW,
        )
        self.assertEqual(extra_field["decision"], "BLOCKED")


if __name__ == "__main__":
    unittest.main()
