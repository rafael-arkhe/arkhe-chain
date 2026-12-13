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

    def test_staging_promotion_uses_workflow_call_and_env_backed_probes(self):
        staging_wf = (ROOT / ".github/workflows/staging-promotion.yml").read_text(encoding="utf-8")
        on_section = staging_wf.split("concurrency:")[0]
        self.assertIn("workflow_call:", on_section)
        self.assertIn("workflow_dispatch:", on_section)
        self.assertNotIn("\n  push:", on_section)
        self.assertIn("vars.ARKHE_STAGING_UNSIGNED_PROBE_IMAGE", staging_wf)
        self.assertIn("vars.ARKHE_STAGING_UNAUTHORIZED_PROBE_IMAGE", staging_wf)

        verify_wf = (ROOT / ".github/workflows/arkhe-verify-release.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn("promote-staging:", verify_wf)
        self.assertIn("uses: ./.github/workflows/staging-promotion.yml", verify_wf)
        self.assertIn(
            "image_repository: ${{ needs.docker-image.outputs.oci_image_name }}", verify_wf
        )
        self.assertIn("image_digest: ${{ needs.docker-image.outputs.oci_image_digest }}", verify_wf)

    def test_staging_admission_probe_requires_three_distinct_digests(self):
        import sys

        scripts_dir = str(ROOT / "ops/multicloud/scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import staging_admission_probe  # noqa: E402

        img_a = f"ghcr.io/rafael-arkhe/arkhe-provenance-mcp@{DUMMY_DIGEST}"
        img_b = f"ghcr.io/rafael-arkhe/probe@sha256:{'b' * 64}"
        with self.assertRaises(ValueError):
            staging_admission_probe.run_admission_probes(
                namespace="arkhe-system",
                signed_image=img_a,
                unsigned_image=img_a,
                unauthorized_image=img_b,
            )
        with self.assertRaises(ValueError):
            staging_admission_probe.run_admission_probes(
                namespace="arkhe-system",
                signed_image=img_a,
                unsigned_image="",
                unauthorized_image=img_b,
            )


if __name__ == "__main__":
    unittest.main()
