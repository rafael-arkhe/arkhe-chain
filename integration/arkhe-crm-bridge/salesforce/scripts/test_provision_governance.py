"""Unit tests for Salesforce GitHub governance provisioning and audit script."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS_DIR))

import provision_github_governance as gov  # noqa: E402


class GovernanceProvisioningTests(unittest.TestCase):
    def test_diagnoses_http_422_and_403_clearly(self) -> None:
        msg_422 = gov.diagnose_http_error(
            422, "PUT repos/o/r/environments/production", "Plan upgrade required"
        )
        self.assertIn("HTTP 422", msg_422)
        self.assertIn("Upgrade the repository plan", msg_422)

        msg_403 = gov.diagnose_http_error(
            403, "PUT repos/o/r/branches/main/protection", "Resource not accessible"
        )
        self.assertIn("HTTP 403", msg_403)
        self.assertIn("administration permissions", msg_403)

    def test_audit_passes_when_all_protections_and_secrets_configured(self) -> None:
        responses = {
            ("GET", "repos/o/r/branches/main/protection"): (
                200,
                {
                    "required_status_checks": {"contexts": ["offline", "sandbox"]},
                    "required_pull_request_reviews": {"required_approving_review_count": 1},
                },
            ),
            ("GET", "repos/o/r/environments/validation-qa"): (200, {"protection_rules": []}),
            ("GET", "repos/o/r/environments/integration-qa"): (
                200,
                {"protection_rules": [{"type": "required_reviewers", "reviewers": [{"id": 1}]}]},
            ),
            ("GET", "repos/o/r/environments/production"): (
                200,
                {"protection_rules": [{"type": "required_reviewers", "reviewers": [{"id": 1}]}]},
            ),
        }
        for env_name in gov.ENVIRONMENTS:
            responses[("GET", f"repos/o/r/environments/{env_name}/secrets")] = (
                200,
                {
                    "secrets": [
                        {"name": "SF_JWT_KEY"},
                        {"name": "SF_CLIENT_ID"},
                        {"name": "SF_USERNAME"},
                    ]
                },
            )
            responses[("GET", f"repos/o/r/environments/{env_name}/variables")] = (
                200,
                {"variables": [{"name": "SF_INSTANCE_URL"}]},
            )

        def fake_requester(method, path, payload=None):
            return responses[(method, path)]

        report = gov.audit_governance("o/r", fake_requester)
        self.assertTrue(report["ok"], report)
        self.assertEqual(report["findings"], [])

    def test_audit_reports_missing_reviewers_and_secrets(self) -> None:
        def fake_requester(method, path, payload=None):
            if path.endswith("/protection"):
                return 200, {
                    "required_status_checks": {"contexts": ["offline"]},
                    "required_pull_request_reviews": None,
                }
            if path.endswith("/secrets"):
                return 200, {"secrets": []}
            if path.endswith("/variables"):
                return 200, {"variables": []}
            return 200, {"protection_rules": []}

        report = gov.audit_governance("o/r", fake_requester)
        self.assertFalse(report["ok"])
        joined = "\n".join(report["findings"])
        self.assertIn("sandbox", joined)
        self.assertIn("integration-qa lacks required_reviewers", joined)
        self.assertIn("production lacks required_reviewers", joined)
        self.assertIn("SF_JWT_KEY", joined)
        self.assertIn("SF_INSTANCE_URL", joined)


if __name__ == "__main__":
    unittest.main()
