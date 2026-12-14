"""Regression tests for the root Salesforce promotion GitHub Actions workflow."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

SALESFORCE_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SALESFORCE_DIR.parents[2]
ROOT_PROMOTE_WORKFLOW = REPO_ROOT / ".github/workflows/salesforce-promote.yml"
NESTED_PROMOTE_WORKFLOW = SALESFORCE_DIR / ".github/workflows/salesforce-promote.yml"
OPERATIONS_DOC = SALESFORCE_DIR / "docs/OPERATIONS.md"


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


if __name__ == "__main__":
    unittest.main()
