"""Regression tests for the root Salesforce promotion GitHub Actions workflow."""

from __future__ import annotations

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SALESFORCE_DIR = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = Path(__file__).resolve().parent
REPO_ROOT = SALESFORCE_DIR.parents[2]
ROOT_PROMOTE_WORKFLOW = REPO_ROOT / ".github/workflows/salesforce-promote.yml"
NESTED_PROMOTE_WORKFLOW = SALESFORCE_DIR / ".github/workflows/salesforce-promote.yml"
OPERATIONS_DOC = SALESFORCE_DIR / "docs/OPERATIONS.md"
CHECK_PROMOTION_SCRIPT = SCRIPTS_DIR / "check_promotion.py"


class SalesforcePromoteWorkflowTests(unittest.TestCase):
    def test_root_workflow_exists_and_nested_copy_is_removed(self) -> None:
        self.assertTrue(
            ROOT_PROMOTE_WORKFLOW.is_file(),
            f"Expected root workflow at {ROOT_PROMOTE_WORKFLOW}",
        )
        self.assertFalse(
            NESTED_PROMOTE_WORKFLOW.exists(),
            f"Nested workflow must be removed: {NESTED_PROMOTE_WORKFLOW}",
        )

    def test_workflow_sets_working_directory_and_root_evidence_upload_path(self) -> None:
        text = ROOT_PROMOTE_WORKFLOW.read_text(encoding="utf-8")
        self.assertIn(
            "working-directory: integration/arkhe-crm-bridge/salesforce",
            text,
        )
        self.assertIn(
            "path: integration/arkhe-crm-bridge/salesforce/evidence/",
            text,
        )
        self.assertIn("if-no-files-found: warn", text)
        self.assertIn("persist-credentials: false", text)
        self.assertIn(
            "sf org logout --target-org promotion-target --no-prompt || true",
            text,
        )

    def test_workflow_pins_all_external_actions_to_full_commit_shas(self) -> None:
        text = ROOT_PROMOTE_WORKFLOW.read_text(encoding="utf-8")
        uses_matches = re.findall(r"uses:\s*([^\s#]+)", text)
        self.assertGreaterEqual(len(uses_matches), 4)
        for ref in uses_matches:
            self.assertRegex(
                ref,
                r"^[^@]+@[0-9a-f]{40}$",
                f"Action reference must be pinned to a 40-char commit SHA: {ref}",
            )

    def test_operations_doc_references_root_workflows(self) -> None:
        doc = OPERATIONS_DOC.read_text(encoding="utf-8")
        self.assertIn("`.github/workflows/salesforce-crm-bridge.yml`", doc)
        self.assertIn("`.github/workflows/salesforce-promote.yml`", doc)
        self.assertNotIn("`salesforce-ci.yml`", doc)

    def test_production_promotion_requires_release_evidence_ledger(self) -> None:
        if str(SCRIPTS_DIR) not in sys.path:
            sys.path.insert(0, str(SCRIPTS_DIR))
        import check_promotion  # noqa: E402

        def _fake_github_get(path: str) -> dict:
            if "/environments/" in path:
                return {
                    "protection_rules": [{"type": "required_reviewers", "reviewers": [{"id": 1}]}]
                }
            if path.endswith("/branches/main/protection"):
                return {
                    "required_status_checks": {"contexts": ["offline", "sandbox"]},
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                }
            if "/actions/workflows/salesforce-crm-bridge.yml/runs" in path:
                return {
                    "workflow_runs": [
                        {
                            "id": 999,
                            "head_branch": "main",
                            "head_sha": "a" * 40,
                        }
                    ]
                }
            if "/actions/runs/999/jobs" in path:
                return {"jobs": [{"name": "sandbox", "conclusion": "success"}]}
            raise AssertionError(f"Unexpected GitHub API path: {path}")

        base_env = {
            "GITHUB_REPOSITORY": "rafael-arkhe/arkhe-chain",
            "GITHUB_SHA": "a" * 40,
            "GITHUB_TOKEN": "test-token",
            "TARGET_ENVIRONMENT": "production",
        }
        with mock.patch.dict(os.environ, base_env, clear=False):
            with mock.patch.object(check_promotion, "get", side_effect=_fake_github_get):
                with self.assertRaises(SystemExit) as ctx:
                    check_promotion.main()
        self.assertIn("commercial_ga", str(ctx.exception))

        # Subprocess invocation in production must fail closed before any deploy authorization
        proc = subprocess.run(
            [sys.executable, str(CHECK_PROMOTION_SCRIPT)],
            cwd=str(SALESFORCE_DIR),
            env={**os.environ, **base_env},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("commercial_ga", proc.stderr + proc.stdout)

        # Non-production integration-qa promotion remains allowed when QA sandbox checks pass
        qa_env = {**base_env, "TARGET_ENVIRONMENT": "integration-qa"}
        with mock.patch.dict(os.environ, qa_env, clear=False):
            with mock.patch.object(check_promotion, "get", side_effect=_fake_github_get):
                check_promotion.main()


if __name__ == "__main__":
    unittest.main()
