"""Testes de contrato para o subchart Helm arkhe-ray-cluster (KubeRay ray.io/v1)."""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "ops/multicloud/charts/arkhe-ray-cluster"
CHART_YAML_PATH = CHART / "Chart.yaml"
SCHEMA_PATH = CHART / "values.schema.json"
VALUES_PATH = CHART / "values.yaml"
TEMPLATE_PATH = CHART / "templates/ray-cluster.yaml"
WORKFLOW_PATH = ROOT / ".github/workflows/multicloud-validate.yml"
DUMMY_DIGEST = "sha256:" + "a" * 64


def _helm_cmd(subcommand: str, extra_args: list[str]) -> list[str]:
    helm = shutil.which("helm")
    assert helm is not None
    base = [helm, subcommand]
    if subcommand == "template":
        base.append("arkhe-ray-cluster")
    base.append(str(CHART))
    base.extend(extra_args)
    return base


class RayClusterChartTests(unittest.TestCase):
    def test_chart_metadata_values_and_schema_contract(self) -> None:
        chart_yaml = CHART_YAML_PATH.read_text(encoding="utf-8")
        self.assertIn("apiVersion: v2", chart_yaml)
        self.assertIn("name: arkhe-ray-cluster", chart_yaml)

        values_text = VALUES_PATH.read_text(encoding="utf-8")
        self.assertIn("headGroupSpec:", values_text)
        self.assertIn("serviceType: ClusterIP", values_text)
        self.assertIn("workerGroupSpecs:", values_text)
        self.assertIn("gpuCount: 0", values_text)

        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["type"], "object")
        self.assertIn("headGroupSpec", schema["required"])
        self.assertIn("workerGroupSpecs", schema["required"])
        service_type_enum = schema["properties"]["headGroupSpec"]["properties"]["serviceType"][
            "enum"
        ]
        self.assertEqual(service_type_enum, ["ClusterIP"])
        self.assertNotIn("NodePort", service_type_enum)
        self.assertNotIn("LoadBalancer", service_type_enum)
        self.assertEqual(
            schema["properties"]["worker"]["properties"]["gpuCount"]["minimum"],
            0,
        )
        self.assertIn(
            "nvidia.com/gpu",
            schema["definitions"]["resourceMap"]["properties"],
        )
        self.assertEqual(schema["properties"]["workerGroupSpecs"]["minItems"], 1)

        tpl_text = TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertIn("apiVersion: ray.io/v1", tpl_text)
        self.assertIn("kind: RayCluster", tpl_text)
        self.assertIn("nvidia.com/gpu", tpl_text)
        self.assertEqual(tpl_text.count("readOnlyRootFilesystem: true"), 2)
        head_section, sep, worker_section = tpl_text.partition("workerGroupSpecs:")
        self.assertTrue(sep, "template must declare workerGroupSpecs")
        self.assertIn("readOnlyRootFilesystem: true", head_section)
        self.assertIn("readOnlyRootFilesystem: true", worker_section)

        workflow_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn("ops/multicloud/charts/arkhe-ray-cluster", workflow_text)
        self.assertIn("--set worker.gpuCount=1", workflow_text)
        self.assertIn("kind: RayCluster", workflow_text)
        self.assertIn('nvidia.com/gpu: "1"', workflow_text)

    def test_default_cpu_profile_omits_gpu_resources(self) -> None:
        if not shutil.which("helm"):
            self.skipTest("helm binary not installed in local environment")

        lint_res = subprocess.run(
            _helm_cmd("lint", []),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(lint_res.returncode, 0, lint_res.stderr)

        tpl_res = subprocess.run(
            _helm_cmd("template", []),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)
        self.assertIn("apiVersion: ray.io/v1", tpl_res.stdout)
        self.assertIn("kind: RayCluster", tpl_res.stdout)
        self.assertIn("serviceType: ClusterIP", tpl_res.stdout)
        self.assertEqual(tpl_res.stdout.count("readOnlyRootFilesystem: true"), 2)
        self.assertNotIn("nvidia.com/gpu", tpl_res.stdout)

    def test_gpu_profile_renders_requests_limits_and_toleration(self) -> None:
        if not shutil.which("helm"):
            self.skipTest("helm binary not installed in local environment")

        gpu_args = ["--set", "worker.gpuCount=1"]
        lint_res = subprocess.run(
            _helm_cmd("lint", gpu_args),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(lint_res.returncode, 0, lint_res.stderr)

        tpl_res = subprocess.run(
            _helm_cmd("template", gpu_args),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)
        self.assertIn("apiVersion: ray.io/v1", tpl_res.stdout)
        self.assertIn("kind: RayCluster", tpl_res.stdout)
        # Deve declarar nvidia.com/gpu: "1" em requests e limits (2 ocorrências)
        self.assertEqual(tpl_res.stdout.count('nvidia.com/gpu: "1"'), 2)
        self.assertIn("key: nvidia.com/gpu", tpl_res.stdout)

    def test_immutable_digest_pinning_overrides_tag(self) -> None:
        if not shutil.which("helm"):
            self.skipTest("helm binary not installed in local environment")

        args = ["--set", f"image.digest={DUMMY_DIGEST}", "--set", "worker.gpuCount=2"]
        tpl_res = subprocess.run(
            _helm_cmd("template", args),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)
        self.assertIn(f'image: "rayproject/ray@{DUMMY_DIGEST}"', tpl_res.stdout)
        self.assertEqual(tpl_res.stdout.count('nvidia.com/gpu: "2"'), 2)

    def test_invalid_inputs_fail_closed(self) -> None:
        if not shutil.which("helm"):
            self.skipTest("helm binary not installed in local environment")

        invalid_cases = [
            (["--set", "worker.gpuCount=-1"], "negative worker.gpuCount"),
            (
                [
                    "--set",
                    "workerGroupSpecs[0].replicas=5",
                    "--set",
                    "workerGroupSpecs[0].maxReplicas=4",
                ],
                "replicas > maxReplicas",
            ),
            (
                [
                    "--set",
                    "workerGroupSpecs[0].minReplicas=3",
                    "--set",
                    "workerGroupSpecs[0].maxReplicas=2",
                ],
                "minReplicas > maxReplicas",
            ),
            (
                ["--set", "image.digest=sha256:not-a-valid-digest"],
                "malformed image.digest",
            ),
            (
                ["--set", "headGroupSpec.serviceType=InvalidType"],
                "invalid headGroupSpec.serviceType",
            ),
            (
                ["--set", "headGroupSpec.serviceType=NodePort"],
                "NodePort headGroupSpec.serviceType",
            ),
            (
                ["--set", "headGroupSpec.serviceType=LoadBalancer"],
                "LoadBalancer headGroupSpec.serviceType",
            ),
        ]

        for extra_args, label in invalid_cases:
            for subcommand in ("lint", "template"):
                res = subprocess.run(
                    _helm_cmd(subcommand, extra_args),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertNotEqual(
                    res.returncode,
                    0,
                    f"helm {subcommand} unexpectedly succeeded for {label}",
                )


if __name__ == "__main__":
    unittest.main()
