import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "ops/multicloud/charts/arkhe-service"
VALUES_FILE = CHART / "values.yaml"
SCHEMA_FILE = CHART / "values.schema.json"
WORKLOAD_TEMPLATE = CHART / "templates/workload.yaml"
HPA_TEMPLATE = CHART / "templates/hpa.yaml"
DUMMY_DIGEST = "sha256:" + "a" * 64


def _split_yaml_docs(rendered: str) -> list[str]:
    return [doc.strip() for doc in re.split(r"(?m)^---\s*$", rendered) if doc.strip()]


def _find_doc_by_kind(docs: list[str], kind: str) -> list[str]:
    pattern = re.compile(rf"(?m)^kind:\s*{re.escape(kind)}\s*$")
    return [doc for doc in docs if pattern.search(doc)]


def _helm_base_args(helm: str, subcommand: str, cloud: str = "aws") -> list[str]:
    args = [helm, subcommand]
    if subcommand == "template":
        args.append("arkhe-ask")
    args.extend(
        [
            str(CHART),
            "-f",
            str(CHART / f"values-{cloud}.yaml"),
            "--set",
            "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
            "--set",
            f"image.digest={DUMMY_DIGEST}",
            "--set",
            "configSecret=arkhe-runtime",
        ]
    )
    return args


class HpaManifestTests(unittest.TestCase):
    def test_values_and_schema_define_autoscaling_defaults_and_invariants(self):
        values = VALUES_FILE.read_text(encoding="utf-8")
        self.assertIn("autoscaling:", values)
        self.assertIn("enabled: false", values)
        self.assertIn("minReplicas: 2", values)
        self.assertIn("maxReplicas: 10", values)
        self.assertIn("targetCPUUtilizationPercentage: 70", values)
        self.assertIn("targetMemoryUtilizationPercentage: 80", values)
        self.assertIn("scaleDownStabilizationWindowSeconds: 300", values)

        schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
        autoscaling = schema["properties"]["autoscaling"]
        self.assertEqual(autoscaling["type"], "object")
        self.assertEqual(autoscaling["properties"]["minReplicas"]["minimum"], 1)
        self.assertEqual(autoscaling["properties"]["maxReplicas"]["minimum"], 1)
        self.assertIn("minReplicas", autoscaling["then"]["required"])
        self.assertIn("maxReplicas", autoscaling["then"]["required"])

    def test_hpa_renders_and_omits_static_replicas_in_deployment(self):
        self.assertTrue(HPA_TEMPLATE.is_file(), "templates/hpa.yaml must exist")
        hpa_tpl = HPA_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("apiVersion: autoscaling/v2", hpa_tpl)
        self.assertIn("kind: HorizontalPodAutoscaler", hpa_tpl)
        self.assertIn("scaleTargetRef:", hpa_tpl)
        self.assertIn("stabilizationWindowSeconds:", hpa_tpl)

        workload_tpl = WORKLOAD_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("if not .Values.autoscaling.enabled", workload_tpl)

        helm = shutil.which("helm")
        if not helm:
            return

        for cloud in ("aws", "azure"):
            lint_res = subprocess.run(
                [*_helm_base_args(helm, "lint", cloud), "--set", "autoscaling.enabled=true"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(lint_res.returncode, 0, lint_res.stderr or lint_res.stdout)

            tpl_res = subprocess.run(
                [*_helm_base_args(helm, "template", cloud), "--set", "autoscaling.enabled=true"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)

            docs = _split_yaml_docs(tpl_res.stdout)
            hpas = _find_doc_by_kind(docs, "HorizontalPodAutoscaler")
            self.assertEqual(len(hpas), 1, f"expected 1 HPA for {cloud}")
            hpa_doc = hpas[0]
            self.assertIn("apiVersion: autoscaling/v2", hpa_doc)
            self.assertIn("kind: Deployment", hpa_doc)
            self.assertIn("name: arkhe-ask", hpa_doc)
            self.assertIn("minReplicas: 2", hpa_doc)
            self.assertIn("maxReplicas: 10", hpa_doc)
            self.assertIn("averageUtilization: 70", hpa_doc)
            self.assertIn("averageUtilization: 80", hpa_doc)
            self.assertIn("stabilizationWindowSeconds: 300", hpa_doc)

            deployments = _find_doc_by_kind(docs, "Deployment")
            self.assertEqual(len(deployments), 1, f"expected 1 Deployment for {cloud}")
            self.assertIsNone(
                re.search(r"(?m)^  replicas:", deployments[0]),
                f"Deployment for {cloud} must omit spec.replicas when autoscaling.enabled=true",
            )

    def test_hpa_disabled_by_default_keeps_static_replicas(self):
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        res = subprocess.run(
            _helm_base_args(helm, "template", "aws"),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

        docs = _split_yaml_docs(res.stdout)
        self.assertEqual(len(_find_doc_by_kind(docs, "HorizontalPodAutoscaler")), 0)
        deployments = _find_doc_by_kind(docs, "Deployment")
        self.assertEqual(len(deployments), 1)
        self.assertRegex(deployments[0], r"(?m)^  replicas:\s*3\s*$")

    def test_hpa_fail_closed_on_invalid_replica_bounds(self):
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        # maxReplicas < minReplicas is enforced fail-closed by templates/hpa.yaml
        # (Helm 3's `helm lint` logs template `fail` calls as [INFO], while `helm template` exits non-zero).
        bounds_res = subprocess.run(
            [
                *_helm_base_args(helm, "template", "aws"),
                "--set",
                "autoscaling.enabled=true",
                "--set",
                "autoscaling.minReplicas=5",
                "--set",
                "autoscaling.maxReplicas=3",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(
            bounds_res.returncode,
            0,
            "helm template must fail closed for maxReplicas < minReplicas",
        )
        self.assertIn(
            "autoscaling.maxReplicas (3) must be >= autoscaling.minReplicas (5)", bounds_res.stderr
        )

        # minReplicas < 1 is enforced fail-closed by values.schema.json (both helm lint and helm template).
        for subcmd in ("lint", "template"):
            min_res = subprocess.run(
                [
                    *_helm_base_args(helm, subcmd, "aws"),
                    "--set",
                    "autoscaling.enabled=true",
                    "--set",
                    "autoscaling.minReplicas=0",
                    "--set",
                    "autoscaling.maxReplicas=5",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                min_res.returncode,
                0,
                f"helm {subcmd} must fail closed for minReplicas < 1",
            )


if __name__ == "__main__":
    unittest.main()
