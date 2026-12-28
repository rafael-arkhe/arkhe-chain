"""Suite F5 hardened: validacao real Draft 2020-12 + testes dos 7 bloqueadores da auditoria."""

from __future__ import annotations

import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock

try:
    from jsonschema import Draft202012Validator, ValidationError
except ImportError:
    Draft202012Validator = None  # type: ignore[assignment]
    ValidationError = Exception  # type: ignore[assignment,misc]

REPO_ROOT = Path(__file__).resolve().parents[2]
GATE_PATH = REPO_ROOT / "ops" / "merge_gate" / "readonly_actiongate.py"
SCHEMA_DIR = REPO_ROOT / "schemas" / "merge-protocol"
MANIFEST_SCHEMA_PATH = SCHEMA_DIR / "merge-readiness-manifest.schema.json"
MATRIX_SCHEMA_PATH = SCHEMA_DIR / "invariant-impact-matrix.schema.json"
AUTH_SCHEMA_PATH = SCHEMA_DIR / "authorization-record.schema.json"
DECISION_SCHEMA_PATH = SCHEMA_DIR / "merge-decision-record.schema.json"

spec = importlib.util.spec_from_file_location("readonly_actiongate", GATE_PATH)
assert spec and spec.loader
ag = importlib.util.module_from_spec(spec)
sys.modules["readonly_actiongate"] = ag
spec.loader.exec_module(ag)

SHA_CAND = "a" * 40
SHA_BASE = "b" * 40
SHA_OLD = "c" * 40
NOW = datetime(2026, 12, 26, 16, 0, 0, tzinfo=UTC)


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
        "repository": "rafael-arkhe/arkhe-chain",
        "source_branch": "feat/example",
        "target_branch": "main",
        "candidate_sha": SHA_CAND,
        "authorized_by": "root-authority-3",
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


class TestMergeProtocolF1F5Hardened(unittest.TestCase):
    # Blocker 1: real Draft202012Validator.check_schema + positive/negative instance validation
    @unittest.skipUnless(
        Draft202012Validator is not None,
        "jsonschema dependency absent; dedicated workflow installs it",
    )
    def test_blocker1_draft2020_12_check_schema_and_instances(self) -> None:
        m_schema = json.loads(MANIFEST_SCHEMA_PATH.read_text(encoding="utf-8"))
        im_schema = json.loads(MATRIX_SCHEMA_PATH.read_text(encoding="utf-8"))
        auth_schema = json.loads(AUTH_SCHEMA_PATH.read_text(encoding="utf-8"))
        d_schema = json.loads(DECISION_SCHEMA_PATH.read_text(encoding="utf-8"))
        for sc in (m_schema, im_schema, auth_schema, d_schema):
            Draft202012Validator.check_schema(sc)

        ctx = make_valid_context()
        Draft202012Validator(m_schema).validate(ctx["manifest"])
        Draft202012Validator(im_schema).validate(ctx["invariant_matrix"])
        Draft202012Validator(auth_schema).validate(ctx["authorization"])

        bad_auth_extra = dict(ctx["authorization"], auto_merge=True)
        with self.assertRaises(ValidationError):
            Draft202012Validator(auth_schema).validate(bad_auth_extra)

        bad_auth_missing_sha = {
            k: v for k, v in ctx["authorization"].items() if k != "candidate_sha"
        }
        with self.assertRaises(ValidationError):
            Draft202012Validator(auth_schema).validate(bad_auth_missing_sha)

        bad_manifest = dict(ctx["manifest"], candidate_sha="not-a-sha")
        with self.assertRaises(ValidationError):
            Draft202012Validator(m_schema).validate(bad_manifest)

        bad_matrix = dict(ctx["invariant_matrix"], unexpected=True)
        with self.assertRaises(ValidationError):
            Draft202012Validator(im_schema).validate(bad_matrix)

        valid_decision = {
            "record_type": "AACA_MERGE_DECISION",
            "record_version": "1.1-draft",
            "repository": "rafael-arkhe/arkhe-chain",
            "pull_request": 2469,
            "source_branch": "feat/example",
            "source_head_sha": SHA_CAND,
            "base_branch": "main",
            "base_sha": SHA_BASE,
            "candidate_sha": SHA_CAND,
            "manifest_digest": ctx["manifest"]["manifest_digest"],
            "invariant_matrix_digest": ctx["invariant_matrix"]["matrix_digest"],
            "independent_review": ctx["independent_review"],
            "actiongate": {
                "decision": "BLOCKED",
                "gates": ctx["gates"],
                "failed_gates": [],
                "not_run_gates": [],
                "inconclusive_gates": [],
            },
            "authorization": {
                "authorization_id": "AUTH-001",
                "authorization_type": "MERGE_AUTHORIZED",
                "authorized_by": "root-authority-3",
                "authorized_at": "2026-12-26T15:00:00Z",
                "expiration": "2026-12-27T15:00:00Z",
                "explicit_approval": True,
                "revocation_status": "ACTIVE",
                "scope": "PR#2469",
            },
            "merge_result": {"status": "NOT_MERGED", "merge_commit_sha": None, "timestamp": None},
            "post_merge_observation": {
                "status": "NOT_STARTED",
                "plan_ref": None,
                "result_ref": None,
            },
            "epistemic_status": "NOT_VERIFIED",
        }
        Draft202012Validator(d_schema).validate(valid_decision)

        bad_decision = dict(valid_decision, epistemic_status="INVALID_STATE")
        with self.assertRaises(ValidationError):
            Draft202012Validator(d_schema).validate(bad_decision)

    # Blocker 5 & 7: unambiguous result + declaration-only signature mode + I-08
    def test_positive_unambiguous_output_and_declaration_only_mode(self) -> None:
        res = ag.evaluate_merge_gate(**make_valid_context())
        self.assertEqual(res["decision"], "ELIGIBLE_PENDING_EXECUTION")
        self.assertTrue(res["eligible_for_human_merge"])
        self.assertTrue(res["human_approval_verified"])
        self.assertFalse(res["executes_merge"])
        self.assertFalse(res["capability_promotion"])
        self.assertEqual(
            res["signature_verification_mode"], "DECLARATION_ONLY_NOT_CRYPTOGRAPHICALLY_VERIFIED"
        )

    # Blocker 2: authorization scope binding
    def test_blocker2_authorization_scope_mismatch_blocked(self) -> None:
        for field, bad_val in (
            ("repository", "other/repo"),
            ("target_branch", "release/v1"),
            ("source_branch", "feat/other"),
            ("candidate_sha", SHA_OLD),
        ):
            ctx = make_valid_context()
            ctx["authorization"][field] = bad_val
            res = ag.evaluate_merge_gate(**ctx)
            self.assertFalse(
                res["eligible_for_human_merge"], f"deveria bloquear {field} divergente"
            )
            self.assertIn("I-04", res["failed_gates"])

    # Blocker 3: 3-way actor separation
    def test_blocker3_three_way_actor_separation(self) -> None:
        # author == authorized_by
        ctx1 = make_valid_context()
        ctx1["authorization"]["authorized_by"] = ctx1["manifest"]["author_identity"]
        self.assertFalse(ag.evaluate_merge_gate(**ctx1)["eligible_for_human_merge"])

        # reviewer == authorized_by
        ctx2 = make_valid_context()
        ctx2["authorization"]["authorized_by"] = ctx2["independent_review"]["reviewer_identity"]
        self.assertFalse(ag.evaluate_merge_gate(**ctx2)["eligible_for_human_merge"])

        # author == reviewer
        ctx3 = make_valid_context()
        ctx3["independent_review"]["reviewer_identity"] = ctx3["manifest"]["author_identity"]
        self.assertFalse(ag.evaluate_merge_gate(**ctx3)["eligible_for_human_merge"])

    # Blocker 4: strict closed allowlist for delete
    def test_blocker4_delete_closed_allowlist(self) -> None:
        del_auth = {
            "authorization_id": "DEL-1",
            "authorization_type": "DELETE_AUTHORIZED",
            "repository": "rafael-arkhe/arkhe-chain",
            "source_branch": "stitch/old-merged",
            "authorized_by": "root-authority-3",
            "authorized_at": "2026-12-26T15:00:00Z",
            "expiration": "2026-12-27T15:00:00Z",
            "explicit_approval": True,
            "revocation_status": "ACTIVE",
        }
        # Allowed category + 0 ahead + exact scope
        ok = ag.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=del_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now_utc=NOW,
        )
        self.assertTrue(ok["eligible_for_human_delete"])
        self.assertFalse(ok["executes_delete"])

        # Unknown category rejected by closed allowlist
        bad = ag.evaluate_delete_gate(
            branch_category="BRAND_NEW_UNLISTED_CATEGORY",
            ahead_by_main=0,
            authorization=del_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now_utc=NOW,
        )
        self.assertFalse(bad["eligible_for_human_delete"])

    # Blocker 6: AFFECTED invariants require VERIFIED + evidence_reference
    def test_blocker6_affected_invariant_requires_verified_and_evidence(self) -> None:
        ctx = make_valid_context()
        ctx["invariant_matrix"]["entries"][0]["applicability"] = "AFFECTED"
        ctx["invariant_matrix"]["entries"][0]["review_status"] = "PENDING"
        ctx["invariant_matrix"]["matrix_digest"] = ag.canonical_sha256(
            ctx["invariant_matrix"], "matrix_digest"
        )
        ctx["manifest"]["invariant_matrix_digest"] = ctx["invariant_matrix"]["matrix_digest"]
        ctx["manifest"]["manifest_digest"] = ag.canonical_sha256(ctx["manifest"], "manifest_digest")
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["eligible_for_human_merge"])
        self.assertIn("AG-04", res["failed_gates"])

    # Existing core negative checks preserved
    def test_core_negative_cases(self) -> None:
        # Missing manifest
        c = make_valid_context()
        c["manifest"] = None
        self.assertEqual(ag.evaluate_merge_gate(**c)["decision"], "BLOCKED_INSUFFICIENT_EVIDENCE")
        # Base branch changed
        c = make_valid_context()
        c["current_base_sha"] = "d" * 40
        self.assertIn("AG-10", ag.evaluate_merge_gate(**c)["failed_gates"])
        # Gate NOT_RUN
        c = make_valid_context()
        c["gates"]["AG-05"] = {"status": "NOT_RUN"}
        self.assertIn("AG-05", ag.evaluate_merge_gate(**c)["not_run_gates"])
        # Persistent effects without containment
        c = make_valid_context()
        c["manifest"]["recovery_plan"]["has_persistent_effects"] = True
        c["manifest"]["manifest_digest"] = ag.canonical_sha256(c["manifest"], "manifest_digest")
        self.assertIn("AG-09", ag.evaluate_merge_gate(**c)["failed_gates"])
        # Expired auth
        c = make_valid_context()
        c["authorization"]["expiration"] = "2020-01-01T00:00:00Z"
        self.assertFalse(ag.evaluate_merge_gate(**c)["eligible_for_human_merge"])

    # Round-2 hardening 1: invariant_matrix.candidate_sha must match manifest.candidate_sha
    def test_round2_matrix_candidate_sha_mismatch_blocked(self) -> None:
        ctx = make_valid_context()
        ctx["invariant_matrix"]["candidate_sha"] = SHA_OLD
        ctx["invariant_matrix"]["matrix_digest"] = ag.canonical_sha256(
            ctx["invariant_matrix"], "matrix_digest"
        )
        ctx["manifest"]["invariant_matrix_digest"] = ctx["invariant_matrix"]["matrix_digest"]
        ctx["manifest"]["manifest_digest"] = ag.canonical_sha256(ctx["manifest"], "manifest_digest")
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["eligible_for_human_merge"])
        self.assertIn("AG-04", res["failed_gates"])

    # Round-2 hardening 2: authorized_at cannot be in the future (merge & delete gates)
    def test_round2_future_authorized_at_blocked(self) -> None:
        ctx = make_valid_context()
        ctx["authorization"]["authorized_at"] = "2026-12-26T17:00:00Z"
        res = ag.evaluate_merge_gate(**ctx)
        self.assertFalse(res["eligible_for_human_merge"])

        ctx_missing = make_valid_context()
        ctx_missing["authorization"]["authorized_at"] = None
        self.assertFalse(ag.evaluate_merge_gate(**ctx_missing)["eligible_for_human_merge"])

        del_auth = {
            "authorization_id": "DEL-FUTURE",
            "authorization_type": "DELETE_AUTHORIZED",
            "repository": "rafael-arkhe/arkhe-chain",
            "source_branch": "stitch/old-merged",
            "authorized_by": "root-authority-3",
            "authorized_at": "2026-12-26T17:00:00Z",
            "expiration": "2026-12-27T15:00:00Z",
            "explicit_approval": True,
            "revocation_status": "ACTIVE",
        }
        res_del = ag.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=del_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now_utc=NOW,
        )
        self.assertFalse(res_del["eligible_for_human_delete"])

    # Round-2 hardening 3: delete gate requires non-empty repository/branch_name and rejects negative ahead_by_main
    def test_round2_delete_scope_required_and_negative_ahead_blocked(self) -> None:
        del_auth = {
            "authorization_id": "DEL-1",
            "authorization_type": "DELETE_AUTHORIZED",
            "repository": "rafael-arkhe/arkhe-chain",
            "source_branch": "stitch/old-merged",
            "authorized_by": "root-authority-3",
            "authorized_at": "2026-12-26T15:00:00Z",
            "expiration": "2026-12-27T15:00:00Z",
            "explicit_approval": True,
            "revocation_status": "ACTIVE",
        }
        # Negative ahead_by_main rejected
        neg = ag.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=-1,
            authorization=del_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now_utc=NOW,
        )
        self.assertFalse(neg["eligible_for_human_delete"])

        # Empty repository rejected
        empty_repo = ag.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=del_auth,
            repository="   ",
            branch_name="stitch/old-merged",
            now_utc=NOW,
        )
        self.assertFalse(empty_repo["eligible_for_human_delete"])

        # Empty branch_name rejected
        empty_branch = ag.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=del_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="",
            now_utc=NOW,
        )
        self.assertFalse(empty_branch["eligible_for_human_delete"])

    # Round-2 hardening 4: decision schema rejects ambiguous actiongate.decision="APPROVED"
    @unittest.skipUnless(
        Draft202012Validator is not None,
        "jsonschema dependency absent; dedicated workflow installs it",
    )
    def test_round2_decision_schema_rejects_ambiguous_approved(self) -> None:
        d_schema = json.loads(DECISION_SCHEMA_PATH.read_text(encoding="utf-8"))
        ctx = make_valid_context()
        base_decision = {
            "record_type": "AACA_MERGE_DECISION",
            "record_version": "1.1-draft",
            "repository": "rafael-arkhe/arkhe-chain",
            "pull_request": 2471,
            "source_branch": "feat/example",
            "source_head_sha": SHA_CAND,
            "base_branch": "main",
            "base_sha": SHA_BASE,
            "candidate_sha": SHA_CAND,
            "manifest_digest": ctx["manifest"]["manifest_digest"],
            "invariant_matrix_digest": ctx["invariant_matrix"]["matrix_digest"],
            "independent_review": ctx["independent_review"],
            "actiongate": {
                "decision": "ELIGIBLE_PENDING_EXECUTION",
                "gates": ctx["gates"],
                "failed_gates": [],
                "not_run_gates": [],
                "inconclusive_gates": [],
            },
            "authorization": {
                "authorization_id": "AUTH-001",
                "authorization_type": "MERGE_AUTHORIZED",
                "authorized_by": "root-authority-3",
                "authorized_at": "2026-12-26T15:00:00Z",
                "expiration": "2026-12-27T15:00:00Z",
                "explicit_approval": True,
                "revocation_status": "ACTIVE",
                "scope": "PR#2471",
            },
            "merge_result": {"status": "NOT_MERGED", "merge_commit_sha": None, "timestamp": None},
            "post_merge_observation": {
                "status": "NOT_STARTED",
                "plan_ref": None,
                "result_ref": None,
            },
            "epistemic_status": "NOT_VERIFIED",
        }
        Draft202012Validator(d_schema).validate(base_decision)

        ambiguous_decision = dict(base_decision)
        ambiguous_decision["actiongate"] = dict(base_decision["actiongate"], decision="APPROVED")
        with self.assertRaises(ValidationError):
            Draft202012Validator(d_schema).validate(ambiguous_decision)

    # Round-3 residual 1: explicit timezone required; malformed or naive timestamps rejected
    def test_round3_timestamp_explicit_tz_and_malformed_blocked(self) -> None:
        # Malformed timestamp rejected in merge gate
        for bad_ts in ("not-a-timestamp", "2026-12-26T15:00:00", "2026-13-45T99:00:00Z"):
            ctx = make_valid_context()
            ctx["authorization"]["authorized_at"] = bad_ts
            res = ag.evaluate_merge_gate(**ctx)
            self.assertFalse(
                res["eligible_for_human_merge"], f"deveria bloquear authorized_at={bad_ts!r}"
            )

        # Explicit offset (non-Z) preserved as valid in merge gate
        ctx_offset = make_valid_context()
        ctx_offset["authorization"]["authorized_at"] = "2026-12-26T12:00:00-03:00"
        ctx_offset["authorization"]["expiration"] = "2026-12-27T12:00:00-03:00"
        res_offset = ag.evaluate_merge_gate(**ctx_offset)
        self.assertTrue(res_offset["eligible_for_human_merge"])
        self.assertEqual(res_offset["decision"], "ELIGIBLE_PENDING_EXECUTION")

        # Malformed and naive timestamps rejected in delete gate
        for bad_ts in ("invalid-ts", "2026-12-26T15:00:00"):
            del_auth = {
                "authorization_id": "DEL-BAD-TS",
                "authorization_type": "DELETE_AUTHORIZED",
                "repository": "rafael-arkhe/arkhe-chain",
                "source_branch": "stitch/old-merged",
                "authorized_by": "root-authority-3",
                "authorized_at": bad_ts,
                "expiration": "2026-12-27T15:00:00Z",
                "explicit_approval": True,
                "revocation_status": "ACTIVE",
            }
            res_del = ag.evaluate_delete_gate(
                branch_category="MERGED_AND_RETAINED",
                ahead_by_main=0,
                authorization=del_auth,
                repository="rafael-arkhe/arkhe-chain",
                branch_name="stitch/old-merged",
                now_utc=NOW,
            )
            self.assertFalse(
                res_del["eligible_for_human_delete"], f"deveria bloquear authorized_at={bad_ts!r}"
            )

    # Round-3 residual 2: ahead_by_main must be strict int (bool excluded) equal to 0
    def test_round3_ahead_by_main_rejects_bool(self) -> None:
        del_auth = {
            "authorization_id": "DEL-BOOL",
            "authorization_type": "DELETE_AUTHORIZED",
            "repository": "rafael-arkhe/arkhe-chain",
            "source_branch": "stitch/old-merged",
            "authorized_by": "root-authority-3",
            "authorized_at": "2026-12-26T12:00:00-03:00",
            "expiration": "2026-12-27T15:00:00Z",
            "explicit_approval": True,
            "revocation_status": "ACTIVE",
        }
        for bad_val in (False, True, 0.0, "0", None):
            res = ag.evaluate_delete_gate(
                branch_category="MERGED_AND_RETAINED",
                ahead_by_main=bad_val,  # type: ignore[arg-type]
                authorization=del_auth,
                repository="rafael-arkhe/arkhe-chain",
                branch_name="stitch/old-merged",
                now_utc=NOW,
            )
            self.assertFalse(
                res["eligible_for_human_delete"], f"deveria bloquear ahead_by_main={bad_val!r}"
            )

        # Positive preservation: strict int 0 with explicit offset timestamp passes
        ok = ag.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=del_auth,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now_utc=NOW,
        )
        self.assertTrue(ok["eligible_for_human_delete"])

    # Consumer/integration guard: single canonical merge gate and no root schema duplicates
    def test_single_canonical_merge_gate_and_no_root_schema_duplicates(self) -> None:
        duplicate_gate = REPO_ROOT / "ops" / "merge_gate" / "action_gate.py"
        duplicate_tests = REPO_ROOT / "scripts" / "tests" / "test_aaca_merge_action_gate.py"
        self.assertFalse(
            duplicate_gate.exists(), "duplicata ops/merge_gate/action_gate.py nao deve existir"
        )
        self.assertFalse(
            duplicate_tests.exists(),
            "duplicata scripts/tests/test_aaca_merge_action_gate.py nao deve existir",
        )

        py_modules = sorted(p.name for p in (REPO_ROOT / "ops" / "merge_gate").glob("*.py"))
        self.assertEqual(py_modules, ["readonly_actiongate.py"])

        root_duplicates = (
            REPO_ROOT / "schemas" / "merge-readiness-manifest-v1.schema.json",
            REPO_ROOT / "schemas" / "invariant-impact-matrix-v1.schema.json",
            REPO_ROOT / "schemas" / "merge-decision-record-v1.schema.json",
        )
        for dup in root_duplicates:
            self.assertFalse(dup.exists(), f"schema raiz duplicado nao deve existir: {dup}")

        canonical_schemas = (
            MANIFEST_SCHEMA_PATH,
            MATRIX_SCHEMA_PATH,
            AUTH_SCHEMA_PATH,
            DECISION_SCHEMA_PATH,
        )
        for schema_path in canonical_schemas:
            self.assertTrue(schema_path.is_file(), f"schema canonico ausente: {schema_path}")

        # Runtime consumer check: authorization-record.schema.json enforced fail-closed in merge & delete gates
        ctx_bad_auth = make_valid_context()
        ctx_bad_auth["authorization"]["unexpected_bypass_flag"] = True
        res_merge = ag.evaluate_merge_gate(**ctx_bad_auth)
        self.assertFalse(res_merge["eligible_for_human_merge"])
        self.assertIn("I-04", res_merge["failed_gates"])

        del_auth_bad = {
            "authorization_id": "DEL-EXTRA",
            "authorization_type": "DELETE_AUTHORIZED",
            "repository": "rafael-arkhe/arkhe-chain",
            "source_branch": "stitch/old-merged",
            "authorized_by": "root-authority-3",
            "authorized_at": "2026-12-26T15:00:00Z",
            "expiration": "2026-12-27T15:00:00Z",
            "explicit_approval": True,
            "revocation_status": "ACTIVE",
            "unexpected_bypass_flag": True,
        }
        res_del = ag.evaluate_delete_gate(
            branch_category="MERGED_AND_RETAINED",
            ahead_by_main=0,
            authorization=del_auth_bad,
            repository="rafael-arkhe/arkhe-chain",
            branch_name="stitch/old-merged",
            now_utc=NOW,
        )
        self.assertFalse(res_del["eligible_for_human_delete"])


class TestMergeProtocolF1F5(unittest.TestCase):
    """Testes consumidores fail-closed para validacao de schemas, JSON estrito e F0.1 B27 (NFC + RFC 8785 JCS)."""

    @staticmethod
    def _recompute_digests(ctx: dict[str, Any]) -> None:
        matrix = ctx["invariant_matrix"]
        manifest = ctx["manifest"]
        if isinstance(matrix, dict):
            matrix["matrix_digest"] = ag.canonical_sha256(matrix, "matrix_digest")
            if isinstance(manifest, dict):
                manifest["invariant_matrix_digest"] = matrix["matrix_digest"]
        if isinstance(manifest, dict):
            manifest["manifest_digest"] = ag.canonical_sha256(manifest, "manifest_digest")

    def test_evaluate_merge_gate_rejects_schema_bypass_on_manifest_and_empty_invariant_matrix(
        self,
    ) -> None:
        # (a) manifest sem campos obrigatorios (changed_files, test_report_refs, limitations)
        for missing_field in ("changed_files", "test_report_refs", "limitations"):
            ctx = make_valid_context()
            del ctx["manifest"][missing_field]
            self._recompute_digests(ctx)
            self.assertTrue(
                ag.validate_merge_readiness_manifest(ctx["manifest"]),
                f"manifesto sem {missing_field} deveria falhar na validacao de schema",
            )
            res = ag.evaluate_merge_gate(**ctx)
            self.assertEqual(res["decision"], "BLOCKED")
            self.assertFalse(
                res["eligible_for_human_merge"], f"deveria bloquear manifesto sem {missing_field}"
            )
            self.assertIn("AG-03", res["failed_gates"])

        # manifest com propriedade extra (additionalProperties: false)
        ctx_extra_m = make_valid_context()
        ctx_extra_m["manifest"]["unexpected_bypass_field"] = True
        self._recompute_digests(ctx_extra_m)
        self.assertTrue(ag.validate_merge_readiness_manifest(ctx_extra_m["manifest"]))
        res_extra_m = ag.evaluate_merge_gate(**ctx_extra_m)
        self.assertEqual(res_extra_m["decision"], "BLOCKED")
        self.assertFalse(res_extra_m["eligible_for_human_merge"])
        self.assertIn("AG-03", res_extra_m["failed_gates"])

        # manifest com changed_files vazio (viola minItems: 1)
        ctx_empty_files = make_valid_context()
        ctx_empty_files["manifest"]["changed_files"] = []
        self._recompute_digests(ctx_empty_files)
        self.assertTrue(ag.validate_merge_readiness_manifest(ctx_empty_files["manifest"]))
        res_empty_files = ag.evaluate_merge_gate(**ctx_empty_files)
        self.assertEqual(res_empty_files["decision"], "BLOCKED")
        self.assertFalse(res_empty_files["eligible_for_human_merge"])
        self.assertIn("AG-03", res_empty_files["failed_gates"])

        # (b) invariant_matrix com entries: [] (viola minItems: 1)
        ctx_empty_im = make_valid_context()
        ctx_empty_im["invariant_matrix"]["entries"] = []
        self._recompute_digests(ctx_empty_im)
        self.assertTrue(ag.validate_invariant_impact_matrix(ctx_empty_im["invariant_matrix"]))
        res_empty_im = ag.evaluate_merge_gate(**ctx_empty_im)
        self.assertEqual(res_empty_im["decision"], "BLOCKED")
        self.assertFalse(res_empty_im["eligible_for_human_merge"])
        self.assertIn("AG-04", res_empty_im["failed_gates"])

        # invariant_matrix com propriedade extra (additionalProperties: false)
        ctx_extra_im = make_valid_context()
        ctx_extra_im["invariant_matrix"]["unexpected_matrix_field"] = "bypass"
        self._recompute_digests(ctx_extra_im)
        self.assertTrue(ag.validate_invariant_impact_matrix(ctx_extra_im["invariant_matrix"]))
        res_extra_im = ag.evaluate_merge_gate(**ctx_extra_im)
        self.assertEqual(res_extra_im["decision"], "BLOCKED")
        self.assertFalse(res_extra_im["eligible_for_human_merge"])
        self.assertIn("AG-04", res_extra_im["failed_gates"])

    def test_validate_merge_readiness_manifest_negative_cases(self) -> None:
        valid = make_valid_context()["manifest"]
        self.assertEqual(ag.validate_merge_readiness_manifest(valid), [])

        bad_missing_required = {k: v for k, v in valid.items() if k != "test_report_refs"}
        self.assertTrue(ag.validate_merge_readiness_manifest(bad_missing_required))

        bad_extra = dict(valid, extra_key="forbidden")
        self.assertTrue(ag.validate_merge_readiness_manifest(bad_extra))

        bad_slsa_bool = dict(valid, provenance=dict(valid["provenance"], slsa_level=True))
        self.assertTrue(ag.validate_merge_readiness_manifest(bad_slsa_bool))

        bad_slsa_range = dict(valid, provenance=dict(valid["provenance"], slsa_level=5))
        self.assertTrue(ag.validate_merge_readiness_manifest(bad_slsa_range))

        bad_strategy = dict(valid, recovery_plan=dict(valid["recovery_plan"], strategy="IGNORE"))
        self.assertTrue(ag.validate_merge_readiness_manifest(bad_strategy))

        self.assertTrue(ag.validate_merge_readiness_manifest("not-a-dict"))  # type: ignore[arg-type]

    def test_validate_invariant_impact_matrix_negative_cases(self) -> None:
        valid = make_valid_context()["invariant_matrix"]
        self.assertEqual(ag.validate_invariant_impact_matrix(valid), [])

        bad_empty_entries = dict(valid, entries=[])
        self.assertTrue(ag.validate_invariant_impact_matrix(bad_empty_entries))

        bad_entry_extra = dict(valid, entries=[dict(valid["entries"][0], extra_field=1)])
        self.assertTrue(ag.validate_invariant_impact_matrix(bad_entry_extra))

        bad_entry_enum = dict(valid, entries=[dict(valid["entries"][0], applicability="BYPASS")])
        self.assertTrue(ag.validate_invariant_impact_matrix(bad_entry_enum))

        bad_sha = dict(valid, candidate_sha="invalid-sha")
        self.assertTrue(ag.validate_invariant_impact_matrix(bad_sha))

        self.assertTrue(ag.validate_invariant_impact_matrix(["not-a-dict"]))  # type: ignore[arg-type]

    def test_load_merge_protocol_schema_rejects_duplicate_keys_and_non_standard_constants(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            dup_schema = (
                '{"$schema":"https://json-schema.org/draft/2020-12/schema",'
                '"type":"object","properties":{},"required":[],"required":[]}'
            )
            nan_schema = (
                '{"$schema":"https://json-schema.org/draft/2020-12/schema",'
                '"type":"object","properties":{"x":{"minimum":NaN}},"required":[]}'
            )
            (tmp_dir / ag.SCHEMA_FILES["manifest"]).write_text(dup_schema, encoding="utf-8")
            (tmp_dir / ag.SCHEMA_FILES["invariant_matrix"]).write_text(nan_schema, encoding="utf-8")

            ag._load_merge_protocol_schema.cache_clear()
            ag._merge_protocol_validator.cache_clear()
            try:
                with mock.patch.object(ag, "SCHEMA_DIR", tmp_dir):
                    with self.assertRaises(ValueError):
                        ag._load_merge_protocol_schema("manifest")
                    with self.assertRaises(ValueError):
                        ag._load_merge_protocol_schema("invariant_matrix")
                    self.assertTrue(
                        ag.validate_merge_readiness_manifest(make_valid_context()["manifest"])
                    )
                    self.assertTrue(
                        ag.validate_invariant_impact_matrix(
                            make_valid_context()["invariant_matrix"]
                        )
                    )
            finally:
                ag._load_merge_protocol_schema.cache_clear()
                ag._merge_protocol_validator.cache_clear()

    def test_canonical_sha256_enforces_f01_b27_nfc_jcs_invariance(self) -> None:
        import hashlib

        self.assertEqual(ag.CANONICALIZATION_PROFILE, "AACA-F0.1-B27-NFC-JCS-SHA256")

        # Equivalencia exata entre strings NFC e NFD (em valores e chaves)
        payload_nfc = {
            "descri\u00e7\u00e3o": "Revis\u00e3o de seguran\u00e7a",
            "manifest_digest": "ignore-me",
        }
        payload_nfd = {
            "descric\u0327a\u0303o": "Revisa\u0303o de seguranc\u0327a",
            "manifest_digest": "other",
        }
        digest_nfc = ag.canonical_sha256(payload_nfc, "manifest_digest")
        digest_nfd = ag.canonical_sha256(payload_nfd, "manifest_digest")
        self.assertEqual(digest_nfc, digest_nfd)

        # Codificacao UTF-8 literal (ensure_ascii=False), sem escape \uXXXX legado
        expected_literal = hashlib.sha256(
            '{"descri\u00e7\u00e3o":"Revis\u00e3o de seguran\u00e7a"}'.encode()
        ).hexdigest()
        self.assertEqual(digest_nfc, expected_literal)

        # Ordenacao RFC 8785 JCS por UTF-16 code units: U+1F600 (0xD83D 0xDE00) vem ANTES de U+FB01 (0xFB01)
        payload_utf16 = {"\ufb01": 1, "\U0001f600": 2, "digest": "x"}
        expected_jcs = hashlib.sha256('{"\U0001f600":2,"\ufb01":1}'.encode()).hexdigest()
        self.assertEqual(ag.canonical_sha256(payload_utf16, "digest"), expected_jcs)

        # Rejeita NaN/Infinity e colisao de chaves apos normalizacao NFC
        with self.assertRaises(ValueError):
            ag.canonical_sha256({"valor": float("nan")}, "digest")
        with self.assertRaises(ValueError):
            ag.canonical_sha256({"e\u0301": 1, "\u00e9": 2}, "digest")

    def test_stdlib_fallback_enforces_all_schemas_without_jsonschema(self) -> None:
        with (
            mock.patch.object(ag, "Draft202012Validator", None),
            mock.patch.object(ag, "FormatChecker", None),
        ):
            # Contexto valido continua passando no fallback stdlib
            valid_ctx = make_valid_context()
            self.assertEqual(ag.validate_merge_readiness_manifest(valid_ctx["manifest"]), [])
            self.assertEqual(ag.validate_invariant_impact_matrix(valid_ctx["invariant_matrix"]), [])
            self.assertEqual(ag.validate_authorization_record(valid_ctx["authorization"]), [])
            res_ok = ag.evaluate_merge_gate(**valid_ctx)
            self.assertEqual(res_ok["decision"], "ELIGIBLE_PENDING_EXECUTION")
            self.assertTrue(res_ok["eligible_for_human_merge"])

            # Manifest sem limitations falha no fallback stdlib
            bad_m = make_valid_context()
            del bad_m["manifest"]["limitations"]
            self._recompute_digests(bad_m)
            res_m = ag.evaluate_merge_gate(**bad_m)
            self.assertEqual(res_m["decision"], "BLOCKED")
            self.assertFalse(res_m["eligible_for_human_merge"])
            self.assertIn("AG-03", res_m["failed_gates"])

            # Manifest com slsa_level bool falha no fallback stdlib
            bad_slsa = make_valid_context()
            bad_slsa["manifest"]["provenance"]["slsa_level"] = True
            self._recompute_digests(bad_slsa)
            res_slsa = ag.evaluate_merge_gate(**bad_slsa)
            self.assertEqual(res_slsa["decision"], "BLOCKED")
            self.assertIn("AG-03", res_slsa["failed_gates"])

            # Invariant matrix com entries: [] falha no fallback stdlib
            bad_im = make_valid_context()
            bad_im["invariant_matrix"]["entries"] = []
            self._recompute_digests(bad_im)
            res_im = ag.evaluate_merge_gate(**bad_im)
            self.assertEqual(res_im["decision"], "BLOCKED")
            self.assertFalse(res_im["eligible_for_human_merge"])
            self.assertIn("AG-04", res_im["failed_gates"])

            # Propriedade extra em provenance aninhado falha no fallback stdlib
            bad_nested = make_valid_context()
            bad_nested["manifest"]["provenance"]["forged_flag"] = True
            self._recompute_digests(bad_nested)
            res_nested = ag.evaluate_merge_gate(**bad_nested)
            self.assertEqual(res_nested["decision"], "BLOCKED")
            self.assertFalse(res_nested["eligible_for_human_merge"])
            self.assertIn("AG-03", res_nested["failed_gates"])

    def test_strict_json_loads_rejects_duplicate_keys_and_non_finite_constants(self) -> None:
        with self.assertRaises(ValueError):
            ag.strict_json_loads('{"a": 1, "a": 2}')
        with self.assertRaises(ValueError):
            ag.strict_json_loads('{"x": NaN}')
        with self.assertRaises(ValueError):
            ag.strict_json_loads('{"x": Infinity}')
        with self.assertRaises(ValueError):
            ag.strict_json_loads('{"x": -Infinity}')

    def test_canonical_sha256_and_strict_json_loads_delegate_to_shared_f01_core(self) -> None:
        """Contrato de paridade F0.1 B27 e guarda de zero duplicacao em readonly_actiongate."""
        # 1. Zero duplicacao local: helpers JCS/NFC/JSON duplicados devem ter sido removidos
        for forbidden_local in (
            "_normalize_nfc",
            "_jcs_encode",
            "_jcs_encode_float",
            "_reject_duplicate_keys",
            "_reject_non_finite_constant",
            "_parse_finite_float",
        ):
            self.assertFalse(
                hasattr(ag, forbidden_local),
                f"helper duplicado {forbidden_local!r} deve ser removido de readonly_actiongate.py",
            )
        self.assertTrue(
            ag.strict_json_loads.__module__.endswith("f01_jcs_core"),
            f"strict_json_loads deve delegar ao nucleo compartilhado f01_jcs_core, obtido {ag.strict_json_loads.__module__!r}",
        )
        self.assertTrue(
            ag.sha256_jcs_canonical.__module__.endswith("f01_jcs_core"),
            f"sha256_jcs_canonical deve delegar ao nucleo compartilhado f01_jcs_core, obtido {ag.sha256_jcs_canonical.__module__!r}",
        )

        # 2. Paridade exata com vetores dourados RFC 8785 / F0.1 B27 (incluindo 1.0->1, -0.0->0, 1e-7, 1e+21)
        golden_path = REPO_ROOT / "tests" / "vectors" / "prereg_jcs_v1.json"
        golden = json.loads(golden_path.read_text(encoding="utf-8"))

        cross = golden["prereg_integer_utf16_cross_language"]
        cross_with_excluded = dict(cross["payload"], manifest_digest="ignored")
        self.assertEqual(
            ag.canonical_sha256(cross_with_excluded, "manifest_digest"),
            cross["sha256_hex"],
        )

        edge = golden["jcs_edge_cases"]
        edge_payload = dict(edge["payload"])
        edge_payload["zero_neg"] = -0.0
        edge_payload["whole_float"] = 1.0
        edge_payload["manifest_digest"] = "ignored"
        self.assertEqual(
            ag.canonical_sha256(edge_payload, "manifest_digest"),
            edge["sha256_hex"],
        )

        # 3. Endurecimento F0.1 B27 herdado: inteiros inseguros, surrogates UTF-8, overflow float e colisao NFC
        with self.assertRaises(ValueError):
            ag.canonical_sha256({"unsafe_int": 9_007_199_254_740_992}, "digest")
        with self.assertRaises(ValueError):
            ag.canonical_sha256({"surrogate": "\ud800"}, "digest")

        for bad_raw in (
            '{"x": 1e309}',
            '{"x": -1e309}',
            '{"e\u0301": 1, "\u00e9": 2}',
            '{"texto": "\\ud800"}',
        ):
            with self.assertRaises(ValueError):
                ag.strict_json_loads(bad_raw)

        parsed_nfd = ag.strict_json_loads('{"descric\u0327a\u0303o": "ok"}')
        self.assertEqual(parsed_nfd, {"descri\u00e7\u00e3o": "ok"})

    def test_strict_json_loads_rejects_float_overflow_and_nfc_key_collision(self) -> None:
        for raw_overflow in ('{"x": 1e309}', '{"x": -1e309}', "[1e1000]"):
            with self.assertRaises(
                ValueError, msg=f"deveria rejeitar overflow float: {raw_overflow}"
            ):
                ag.strict_json_loads(raw_overflow)

        # Colisao NFC <-> NFD em objeto raiz e aninhado deve falhar fechado
        for raw_collision in (
            '{"caf\u00e9": 1, "cafe\u0301": 2}',
            '{"nested": {"caf\u00e9": 1, "cafe\u0301": 2}}',
        ):
            with self.assertRaises(
                ValueError, msg=f"deveria rejeitar colisao NFC: {raw_collision}"
            ):
                ag.strict_json_loads(raw_collision)

        # Floats finitos validos e chave NFD sem colisao permanecem aceitos
        parsed = ag.strict_json_loads('{"cafe\u0301": 1.5, "small": 1e-6}')
        self.assertEqual(parsed, {"caf\u00e9": 1.5, "small": 1e-6})

    def test_canonical_sha256_matches_rfc8785_and_experiment_contract_for_floats_and_rejects_unsafe_int(
        self,
    ) -> None:
        import hashlib

        # Vetores normativos ECMAScript Number::toString / RFC 8785 §3.2.2.3
        float_vectors: list[tuple[float, str]] = [
            (1.0, "1"),
            (100.0, "100"),
            (1e-7, "1e-7"),
            (1e20, "100000000000000000000"),
            (1e21, "1e+21"),
            (1e-6, "0.000001"),
            (-0.0, "0"),
            (0.0, "0"),
            (-1.0, "-1"),
            (-1e-7, "-1e-7"),
            (123.456, "123.456"),
        ]

        # Paridade direta com arkhe_runtime.experiment_contract quando disponivel no ambiente
        experiment_contract_sha256 = None
        runtime_dir = str(REPO_ROOT / "cognition" / "arkhe-runtime")
        inserted_path = runtime_dir not in sys.path
        if inserted_path:
            sys.path.insert(0, runtime_dir)
        try:
            from arkhe_runtime.experiment_contract import (  # type: ignore[import-not-found]
                sha256_jcs_canonical,
            )

            experiment_contract_sha256 = sha256_jcs_canonical
        except ImportError:
            experiment_contract_sha256 = None
        finally:
            if inserted_path and runtime_dir in sys.path:
                sys.path.remove(runtime_dir)

        for val, expected_token in float_vectors:
            payload = {"v": val, "digest": "ignored"}
            expected_digest = hashlib.sha256(f'{{"v":{expected_token}}}'.encode()).hexdigest()
            actual_digest = ag.canonical_sha256(payload, "digest")
            self.assertEqual(
                actual_digest,
                expected_digest,
                f"divergencia RFC 8785 para float {val!r}: esperado token {expected_token!r}",
            )
            if experiment_contract_sha256 is not None:
                self.assertEqual(
                    actual_digest,
                    experiment_contract_sha256({"v": val}),
                    f"divergencia contra experiment_contract para float {val!r}",
                )

        # Inteiros nos limites seguros IEEE-754 (±(2^53 - 1)) permanecem validos
        max_safe = 9_007_199_254_740_991
        for safe_int in (max_safe, -max_safe):
            expected_int_digest = hashlib.sha256(f'{{"n":{safe_int}}}'.encode()).hexdigest()
            self.assertEqual(
                ag.canonical_sha256({"n": safe_int, "digest": "x"}, "digest"),
                expected_int_digest,
            )

        # Inteiros fora da faixa segura IEEE-754 (±2^53) devem falhar fechado
        for unsafe_int in (max_safe + 1, -(max_safe + 1)):
            with self.assertRaises(
                ValueError, msg=f"deveria rejeitar inteiro inseguro {unsafe_int}"
            ):
                ag.canonical_sha256({"n": unsafe_int, "digest": "x"}, "digest")


if __name__ == "__main__":
    unittest.main()
