import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "ops/multicloud/charts/arkhe-service"
POLICY_TEMPLATE = CHART / "templates/cluster-image-policy.yaml"
STATIC_POLICY = ROOT / "ops/verification/kubernetes/admission-policy/policy.yaml"
DUMMY_DIGEST = "sha256:" + "a" * 64


class AdmissionPolicyTests(unittest.TestCase):
    def test_static_policy_binds_exact_oidc_without_empty_authorities_or_regex(self):
        text = STATIC_POLICY.read_text(encoding="utf-8")
        self.assertIn("kind: ClusterImagePolicy", text)
        self.assertNotIn("authorities: []", text)
        self.assertNotIn("issuerRegExp", text)
        self.assertNotIn("subjectRegExp", text)
        self.assertIn("https://token.actions.githubusercontent.com", text)
        self.assertIn("arkhe-verify-release.yml@", text)

    def test_helm_template_contains_fail_closed_guards(self):
        tpl = POLICY_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("admissionPolicy.authorities must not be empty", tpl)
        self.assertIn("issuerRegExp", tpl)
        self.assertIn("subjectRegExp", tpl)
        self.assertIn("must not contain wildcard or regex characters", tpl)

    def test_helm_rendering_enforces_exact_authorities_when_helm_available(self):
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        # 1. Valid AWS/Azure values render a concrete ClusterImagePolicy
        for cloud in ("aws", "azure"):
            res = subprocess.run(
                [
                    helm,
                    "template",
                    "arkhe-ask",
                    str(CHART),
                    "-f",
                    str(CHART / f"values-{cloud}.yaml"),
                    "--set",
                    "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                    "--set",
                    f"image.digest={DUMMY_DIGEST}",
                    "--set",
                    "configSecret=arkhe-runtime",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("kind: ClusterImagePolicy", res.stdout)
            self.assertIn("https://token.actions.githubusercontent.com", res.stdout)

        # 2. Empty authorities must fail with non-zero exit code
        empty_res = subprocess.run(
            [
                helm,
                "template",
                "arkhe-ask",
                str(CHART),
                "--set",
                "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                "--set",
                f"image.digest={DUMMY_DIGEST}",
                "--set",
                "configSecret=arkhe-runtime",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(empty_res.returncode, 0, "empty authorities must fail rendering")
        self.assertIn("admissionPolicy.authorities must not be empty", empty_res.stderr)

        # 3. Wildcard subject must fail with non-zero exit code
        wild_res = subprocess.run(
            [
                helm,
                "template",
                "arkhe-ask",
                str(CHART),
                "-f",
                str(CHART / "values-aws.yaml"),
                "--set",
                "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                "--set",
                f"image.digest={DUMMY_DIGEST}",
                "--set",
                "configSecret=arkhe-runtime",
                "--set",
                "admissionPolicy.authorities[0].keyless.identities[0].subject=https://github.com/rafael-arkhe/*",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(wild_res.returncode, 0, "wildcard subject must fail rendering")
        self.assertRegex(wild_res.stderr, re.compile(r"wildcard|regex"))


if __name__ == "__main__":
    unittest.main()
