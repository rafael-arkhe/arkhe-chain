import json
import re
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT / "ops" / "multicloud" / "scripts"))
import staging_admission_probe as probe


def _strip_comments(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip() and not line.strip().startswith("#")]


class AdmissionPolicyContractTests(unittest.TestCase):
    def _assert_valid_policy_text(self, text: str, source_label: str):
        lines = _strip_comments(text)
        joined = "\n".join(lines)
        self.assertIn("mode: enforce", joined, source_label)
        self.assertNotIn("authorities: []", joined, source_label)
        self.assertNotIn("issuerRegExp", joined, source_label)
        self.assertNotIn("subjectRegExp", joined, source_label)
        self.assertIn("url: https://fulcio.sigstore.dev", joined, source_label)
        self.assertIn("url: https://rekor.sigstore.dev", joined, source_label)
        issuers = re.findall(r"^\s*-?\s*issuer:\s*([^\s#]+)", joined, flags=re.MULTILINE)
        subjects = re.findall(r"^\s*-?\s*subject:\s*([^\s#]+)", joined, flags=re.MULTILINE)
        self.assertGreaterEqual(len(issuers), 1, f"{source_label} must specify exact issuer")
        self.assertGreaterEqual(len(subjects), 1, f"{source_label} must specify exact subject")
        for value in issuers + subjects:
            cleaned = value.strip("'\"")
            self.assertTrue(cleaned, source_label)
            self.assertNotIn("*", cleaned, f"{source_label} forbids wildcard identity: {cleaned}")

    def test_root_cluster_image_policy_has_exact_fulcio_authorities(self):
        policy_path = REPO_ROOT / "ops/verification/kubernetes/admission-policy/policy.yaml"
        text = policy_path.read_text(encoding="utf-8")
        self.assertIn("kind: ClusterImagePolicy", text)
        self._assert_valid_policy_text(text, str(policy_path))

    def test_helm_overlays_supply_exact_authorities_and_base_stays_fail_closed(self):
        chart_dir = REPO_ROOT / "ops/multicloud/charts/arkhe-service"
        base_text = (chart_dir / "values.yaml").read_text(encoding="utf-8")
        self.assertIn("enabled: true", base_text)
        self.assertIn("mode: enforce", base_text)
        self.assertIn("authorities: []", base_text)

        template_text = (chart_dir / "templates/cluster-image-policy.yaml").read_text(encoding="utf-8")
        self.assertIn("admissionPolicy.authorities must be non-empty", template_text)
        self.assertIn("forbids regex/wildcard identities", template_text)
        self.assertIn("forbids wildcard '*'", template_text)

        for overlay in [
            "values-aws.yaml",
            "values-azure.yaml",
            "values-aws-staging.yaml",
            "values-azure-staging.yaml",
        ]:
            text = (chart_dir / overlay).read_text(encoding="utf-8")
            self._assert_valid_policy_text(text, overlay)

    def test_staging_promotion_workflow_is_gated_and_never_triggers_on_pr(self):
        wf_path = REPO_ROOT / ".github/workflows/staging-promotion.yml"
        text = "\n".join(_strip_comments(wf_path.read_text(encoding="utf-8")))
        self.assertIsNone(re.search(r"^\s+pull_request\s*:", text, flags=re.MULTILINE))
        self.assertIsNone(re.search(r"^\s+pull_request_target\s*:", text, flags=re.MULTILINE))
        self.assertIsNotNone(re.search(r"^\s+workflow_dispatch\s*:", text, flags=re.MULTILINE))
        self.assertIn("environment: staging-", text)
        self.assertIn("id-token: write", text)

    def test_staging_admission_probe_passes_on_admit_and_rejects(self):
        signed = "ghcr.io/rafael-arkhe/arkhe-provenance-mcp@sha256:" + "a" * 64
        unsigned = "ghcr.io/rafael-arkhe/arkhe-provenance-mcp@sha256:" + "b" * 64
        unauthorized = "ghcr.io/rafael-arkhe/arkhe-provenance-mcp@sha256:" + "c" * 64

        def fake_kubectl(args, stdin_text):
            if args[:2] == ["get", "validatingwebhookconfiguration"]:
                return 0, json.dumps({"webhooks": [{"name": "policy.sigstore.dev", "failurePolicy": "Fail"}]}), ""
            manifest = json.loads(stdin_text)
            image = manifest["spec"]["containers"][0]["image"]
            if image == signed:
                return 0, "pod/arkhe-probe-signed-release-image created (server dry run)", ""
            return 1, "", "admission webhook \"policy.sigstore.dev\" denied the request: no matching signatures"

        report = probe.run_admission_probes(
            namespace="arkhe-system",
            signed_image=signed,
            unsigned_image=unsigned,
            unauthorized_image=unauthorized,
            runner=fake_kubectl,
        )
        self.assertTrue(report["all_passed"])
        self.assertEqual(len(report["probes"]), 3)
        self.assertEqual([p["observed"] for p in report["probes"]], ["ADMITTED", "REJECTED", "REJECTED"])

    def test_staging_admission_probe_fails_closed_when_webhook_not_fail_or_unsigned_admitted(self):
        signed = "ghcr.io/rafael-arkhe/arkhe-provenance-mcp@sha256:" + "a" * 64
        unsigned = "ghcr.io/rafael-arkhe/arkhe-provenance-mcp@sha256:" + "b" * 64
        unauthorized = "ghcr.io/rafael-arkhe/arkhe-provenance-mcp@sha256:" + "c" * 64

        def ignore_webhook(args, _stdin):
            return 0, json.dumps({"webhooks": [{"name": "policy.sigstore.dev", "failurePolicy": "Ignore"}]}), ""

        with self.assertRaisesRegex(RuntimeError, "failurePolicy=Fail"):
            probe.run_admission_probes(
                namespace="arkhe-system",
                signed_image=signed,
                unsigned_image=unsigned,
                unauthorized_image=unauthorized,
                runner=ignore_webhook,
            )

        def permissive_cluster(args, _stdin):
            if args[:2] == ["get", "validatingwebhookconfiguration"]:
                return 0, json.dumps({"webhooks": [{"name": "policy.sigstore.dev", "failurePolicy": "Fail"}]}), ""
            return 0, "pod created (server dry run)", ""

        with self.assertRaisesRegex(RuntimeError, "Staging admission probes failed"):
            probe.run_admission_probes(
                namespace="arkhe-system",
                signed_image=signed,
                unsigned_image=unsigned,
                unauthorized_image=unauthorized,
                runner=permissive_cluster,
            )


if __name__ == "__main__":
    unittest.main()
