"""Negative tests for the read-only AACA merge ActionGate."""
from __future__ import annotations

import copy
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "ops" / "merge_gate"))
import action_gate  # noqa: E402

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
SHA = "a" * 40
SHA256 = "b" * 64


def valid_documents() -> tuple[dict, dict, dict, dict]:
    manifest = {
        "schema_version": "1.0", "repository": "rafael-arkhe/arkhe-chain",
        "source_branch": "feat/aaca-merge-gate-f1-f5", "source_head_sha": SHA,
        "base_branch": "main", "base_sha": "c" * 40,
        "pull_request": {"number": 3000, "url": "https://github.com/rafael-arkhe/arkhe-chain/pull/3000"},
        "author_identity": "developer-a",
        "artifacts": {
            "test_report": {"reference": "evidence/tests.json", "status": "PASS", "sha256": SHA256},
            "security_report": {"reference": "evidence/security.json", "status": "PASS", "sha256": SHA256},
            "provenance": {"attestation_ref": "evidence/provenance.json", "attestation_sha256": SHA256,
                           "verification_status": "EXTERNAL_VERIFICATION_RECORDED", "verifier_identity": "verifier-z"},
            "rollback_plan": {"reference": "docs/rollback.md", "status": "PASS", "sha256": SHA256}
        }
    }
    matrix = {
        "schema_version": "1.0", "repository": "rafael-arkhe/arkhe-chain", "source_head_sha": SHA,
        "items": [{"invariant_id": "I-01", "applicability": "AFFECTED", "rationale": "Gate boundary touched",
                   "verification_status": "VERIFIED_IN_SCOPE", "evidence_refs": ["evidence/i01.json"]}]
    }
    authorization = {
        "schema_version": "1.0", "authorization_id": "auth-001", "authorization_type": "MERGE_AUTHORIZED",
        "repository": "rafael-arkhe/arkhe-chain", "source_head_sha": SHA, "authorized_by": "maintainer-b",
        "authorized_at": "2026-12-26T10:00:00Z", "expires_at": "2026-12-27T10:00:00Z",
        "explicit_approval": True, "revoked": False
    }
    decision = {
        "schema_version": "1.0", "repository": "rafael-arkhe/arkhe-chain", "pull_request_number": 3000,
        "source_head_sha": SHA,
        "independent_review": {"reviewer_identity": None, "reviewed_sha": None, "decision": "PENDING"},
        "actiongate": {"decision": "PENDING"},
        "merge_result": {"status": "NOT_MERGED", "merge_commit_sha": None},
        "epistemic_status": "NOT_VERIFIED"
    }
    return manifest, matrix, authorization, decision


@unittest.skipUnless(action_gate.Draft202012Validator is not None, "jsonschema dependency absent; dedicated workflow installs it")
class TestAacaMergeActionGate(unittest.TestCase):
    def evaluate(self, docs=None):
        m, i, a, d = docs or valid_documents()
        return action_gate.evaluate_documents(m, i, a, d, now=NOW)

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
        docs[3]["independent_review"] = {"reviewer_identity": "reviewer-c", "reviewed_sha": SHA, "decision": "APPROVE"}
        result = self.evaluate(docs)
        self.assertEqual(result["decision"], "ELIGIBLE_FOR_HUMAN_MERGE_DECISION")
        self.assertFalse(result["merge_performed"])

    def test_missing_schema_field_blocks(self):
        docs = valid_documents(); del docs[0]["source_head_sha"]
        self.assertEqual(self.evaluate(docs)["decision"], "BLOCKED")

    def test_unknown_additional_field_blocks(self):
        docs = valid_documents(); docs[0]["auto_merge"] = True
        self.assertEqual(self.evaluate(docs)["decision"], "BLOCKED")

    def test_invalid_commit_sha_blocks(self):
        docs = valid_documents(); docs[0]["source_head_sha"] = "not-a-sha"
        self.assertEqual(self.evaluate(docs)["decision"], "BLOCKED")

    def test_manifest_impact_sha_mismatch_blocks(self):
        docs = valid_documents(); docs[1]["source_head_sha"] = "d" * 40
        self.assertIn("IMPACT_MATRIX_SHA_MISMATCH", self.evaluate(docs)["blockers"])

    def test_decision_sha_mismatch_blocks(self):
        docs = valid_documents(); docs[3]["source_head_sha"] = "d" * 40
        self.assertIn("DECISION_SHA_MISMATCH", self.evaluate(docs)["blockers"])

    def test_authorization_sha_mismatch_blocks(self):
        docs = valid_documents(); docs[2]["source_head_sha"] = "d" * 40
        self.assertIn("AUTHORIZATION_SHA_MISMATCH", self.evaluate(docs)["blockers"])

    def test_authorization_wrong_type_blocks(self):
        docs = valid_documents(); docs[2]["authorization_type"] = "DELETE_AUTHORIZED"
        self.assertIn("AUTHORIZATION_TYPE_NOT_MERGE", self.evaluate(docs)["blockers"])

    def test_revoked_authorization_blocks(self):
        docs = valid_documents(); docs[2]["revoked"] = True
        self.assertIn("AUTHORIZATION_REVOKED", self.evaluate(docs)["blockers"])

    def test_non_explicit_authorization_blocks(self):
        docs = valid_documents(); docs[2]["explicit_approval"] = False
        self.assertIn("AUTHORIZATION_NOT_EXPLICIT", self.evaluate(docs)["blockers"])

    def test_expired_authorization_blocks(self):
        docs = valid_documents(); docs[2]["expires_at"] = "2026-12-26T11:59:59Z"
        self.assertIn("AUTHORIZATION_EXPIRED", self.evaluate(docs)["blockers"])

    def test_future_authorization_blocks(self):
        docs = valid_documents(); docs[2]["authorized_at"] = "2026-12-26T12:00:01Z"
        self.assertIn("AUTHORIZATION_NOT_YET_VALID", self.evaluate(docs)["blockers"])

    def test_author_cannot_authorize_own_merge(self):
        docs = valid_documents(); docs[2]["authorized_by"] = docs[0]["author_identity"]
        self.assertIn("AUTHOR_CANNOT_AUTHORIZE_OWN_MERGE", self.evaluate(docs)["blockers"])

    def test_not_run_test_report_blocks(self):
        docs = valid_documents(); docs[0]["artifacts"]["test_report"]["status"] = "NOT_RUN"
        self.assertIn("ARTIFACT_TEST_REPORT_NOT_PASS", self.evaluate(docs)["blockers"])

    def test_security_failure_blocks(self):
        docs = valid_documents(); docs[0]["artifacts"]["security_report"]["status"] = "FAIL"
        self.assertIn("ARTIFACT_SECURITY_REPORT_NOT_PASS", self.evaluate(docs)["blockers"])

    def test_rollback_not_tested_blocks(self):
        docs = valid_documents(); docs[0]["artifacts"]["rollback_plan"]["status"] = "INCONCLUSIVE"
        self.assertIn("ARTIFACT_ROLLBACK_PLAN_NOT_PASS", self.evaluate(docs)["blockers"])

    def test_external_attestation_not_recorded_blocks(self):
        docs = valid_documents(); docs[0]["artifacts"]["provenance"]["verification_status"] = "NOT_VERIFIED"
        self.assertIn("EXTERNAL_PROVENANCE_VERIFICATION_NOT_RECORDED", self.evaluate(docs)["blockers"])

    def test_missing_external_verifier_identity_blocks(self):
        docs = valid_documents(); docs[0]["artifacts"]["provenance"].pop("verifier_identity")
        self.assertIn("EXTERNAL_VERIFIER_IDENTITY_MISSING", self.evaluate(docs)["blockers"])

    def test_external_verifier_cannot_be_author(self):
        docs = valid_documents(); docs[0]["artifacts"]["provenance"]["verifier_identity"] = "developer-a"
        self.assertIn("EXTERNAL_VERIFIER_NOT_INDEPENDENT", self.evaluate(docs)["blockers"])

    def test_stale_actiongate_decision_blocks(self):
        docs = valid_documents(); docs[3]["actiongate"]["decision"] = "ELIGIBLE_FOR_HUMAN_MERGE_DECISION"
        self.assertIn("DECISION_ACTIONGATE_STATE_NOT_PENDING", self.evaluate(docs)["blockers"])

    def test_preflight_refuses_already_merged_record(self):
        docs = valid_documents(); docs[3]["merge_result"] = {"status": "MERGED", "merge_commit_sha": "e" * 40}
        self.assertIn("MERGE_RESULT_ALREADY_RECORDED", self.evaluate(docs)["blockers"])

    def test_unknown_invariant_applicability_blocks(self):
        docs = valid_documents(); docs[1]["items"][0]["applicability"] = "UNKNOWN"
        self.assertIn("INVARIANT_APPLICABILITY_UNKNOWN:I-01", self.evaluate(docs)["blockers"])

    def test_affected_invariant_without_verification_blocks(self):
        docs = valid_documents(); docs[1]["items"][0]["verification_status"] = "NOT_VERIFIED"
        self.assertIn("AFFECTED_INVARIANT_NOT_VERIFIED:I-01", self.evaluate(docs)["blockers"])

    def test_affected_invariant_without_evidence_blocks(self):
        docs = valid_documents(); docs[1]["items"][0]["evidence_refs"] = []
        self.assertIn("AFFECTED_INVARIANT_EVIDENCE_MISSING:I-01", self.evaluate(docs)["blockers"])

    def test_unaffected_invariant_without_rationale_blocks(self):
        docs = valid_documents(); docs[1]["items"][0]["applicability"] = "NOT_AFFECTED_WITH_RATIONALE"; docs[1]["items"][0]["rationale"] = " "
        self.assertIn("INVARIANT_RATIONALE_MISSING:I-01", self.evaluate(docs)["blockers"])

    def test_reviewer_cannot_be_author(self):
        docs = valid_documents(); docs[3]["independent_review"] = {"reviewer_identity": "developer-a", "reviewed_sha": SHA, "decision": "APPROVE"}
        self.assertIn("REVIEWER_NOT_INDEPENDENT", self.evaluate(docs)["blockers"])

    def test_reviewer_cannot_be_authorizer(self):
        docs = valid_documents(); docs[3]["independent_review"] = {"reviewer_identity": "maintainer-b", "reviewed_sha": SHA, "decision": "APPROVE"}
        self.assertIn("REVIEWER_NOT_INDEPENDENT", self.evaluate(docs)["blockers"])

    def test_approval_for_different_sha_blocks(self):
        docs = valid_documents(); docs[3]["independent_review"] = {"reviewer_identity": "reviewer-c", "reviewed_sha": "d" * 40, "decision": "APPROVE"}
        self.assertIn("REVIEW_SHA_MISMATCH", self.evaluate(docs)["blockers"])

    def test_request_changes_blocks(self):
        docs = valid_documents(); docs[3]["independent_review"]["decision"] = "REQUEST_CHANGES"
        self.assertIn("INDEPENDENT_REVIEW_REQUEST_CHANGES", self.evaluate(docs)["blockers"])

    def test_gate_does_not_claim_cryptographic_reverification(self):
        result = self.evaluate()
        self.assertFalse(result["external_attestation_reverified"])
        self.assertEqual(result["provenance_scope"], "REFERENCE_PRESENT_NOT_CRYPTOGRAPHICALLY_REVERIFIED")

    def test_inputs_are_not_mutated(self):
        docs = valid_documents(); before = copy.deepcopy(docs)
        self.evaluate(docs)
        self.assertEqual(docs, before)


if __name__ == "__main__":
    unittest.main()
