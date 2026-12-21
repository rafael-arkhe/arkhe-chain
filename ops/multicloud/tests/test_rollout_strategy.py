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
ROLLOUT_TEMPLATE = CHART / "templates/rollout.yaml"
WORKLOAD_TEMPLATE = CHART / "templates/workload.yaml"
APPLICATIONSET_FILE = ROOT / "ops/multicloud/gitops/applicationsets/data-plane.yaml"
SLO_RULES_FILE = ROOT / "ops/prometheus/slo-rules.yml"
DUMMY_DIGEST = "sha256:" + "a" * 64
PROMETHEUS_ADDR = "http://prometheus-operated.monitoring.svc.cluster.local:9090"


def _helm_template(extra_args: list[str], cloud: str = "aws") -> subprocess.CompletedProcess[str]:
    helm = shutil.which("helm")
    assert helm is not None
    return subprocess.run(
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
            *extra_args,
        ],
        capture_output=True,
        text=True,
        check=False,
    )


def _count_kind(rendered: str, kind: str) -> int:
    return len(re.findall(rf"(?m)^kind:\s*{re.escape(kind)}\s*$", rendered))


class RolloutStrategyTests(unittest.TestCase):
    def test_values_and_schema_define_rollout_contract(self):
        schema = json.loads(SCHEMA_FILE.read_text(encoding="utf-8"))
        rollout_schema = schema["properties"]["rollout"]
        self.assertEqual(
            rollout_schema["properties"]["strategy"]["enum"],
            ["deployment", "canary", "blueGreen"],
        )
        self.assertEqual(
            rollout_schema["properties"]["blueGreen"]["properties"]["autoPromotionEnabled"]["type"],
            "boolean",
        )

        values_text = VALUES_FILE.read_text(encoding="utf-8")
        self.assertIn('strategy: "deployment"', values_text)
        self.assertIn("setWeight: 10", values_text)
        self.assertIn("duration: 5m", values_text)
        self.assertIn("setWeight: 50", values_text)
        self.assertIn("duration: 10m", values_text)
        self.assertIn("setWeight: 100", values_text)
        self.assertIn("autoPromotionEnabled: false", values_text)
        self.assertIn('prometheusAddress: ""', values_text)

    def test_canary_renders_rollout_and_slo_analysis_template(self):
        self.assertTrue(
            ROLLOUT_TEMPLATE.is_file(),
            "templates/rollout.yaml must exist for progressive rollout strategies",
        )
        slo_rules = SLO_RULES_FILE.read_text(encoding="utf-8")
        self.assertIn("arkhe:http_request_error_ratio:rate5m", slo_rules)
        self.assertIn("arkhe:http_request_slow_ratio_250ms:rate5m", slo_rules)
        self.assertIn("http_server_request_duration_seconds_bucket", slo_rules)

        tpl_text = ROLLOUT_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("apiVersion: argoproj.io/v1alpha1", tpl_text)
        self.assertIn("kind: Rollout", tpl_text)
        self.assertIn("kind: AnalysisTemplate", tpl_text)
        self.assertIn("arkhe:http_request_error_ratio:rate5m", tpl_text)
        self.assertIn("histogram_quantile(0.99", tpl_text)
        self.assertIn("http_server_request_duration_seconds_bucket", tpl_text)

        workload_text = WORKLOAD_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn('eq $strategy "deployment"', workload_text)

        if not shutil.which("helm"):
            return

        res = _helm_template(
            [
                "--set",
                "rollout.strategy=canary",
                "--set",
                f"rollout.analysis.prometheusAddress={PROMETHEUS_ADDR}",
            ]
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        rendered = res.stdout

        self.assertEqual(_count_kind(rendered, "Rollout"), 1)
        self.assertEqual(_count_kind(rendered, "AnalysisTemplate"), 1)
        self.assertEqual(
            _count_kind(rendered, "Deployment"),
            0,
            "Deployment must be suppressed when rollout.strategy=canary",
        )
        self.assertIn("apiVersion: argoproj.io/v1alpha1", rendered)
        self.assertIn("failureLimit: 1", rendered)
        self.assertIn(PROMETHEUS_ADDR, rendered)
        self.assertIn("arkhe:http_request_error_ratio:rate5m", rendered)
        self.assertIn("arkhe:http_request_slow_ratio_250ms:rate5m", rendered)
        self.assertIn("histogram_quantile(0.99", rendered)
        self.assertIn("http_server_request_duration_seconds_bucket", rendered)
        self.assertIn("setWeight: 10", rendered)
        self.assertIn("duration: 5m", rendered)
        self.assertIn("setWeight: 50", rendered)
        self.assertIn("duration: 10m", rendered)
        self.assertIn("setWeight: 100", rendered)

    def test_canary_without_prometheus_address_fails_closed(self):
        self.assertTrue(ROLLOUT_TEMPLATE.is_file())
        tpl_text = ROLLOUT_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("rollout.analysis.prometheusAddress is required", tpl_text)

        if not shutil.which("helm"):
            return

        res = _helm_template(["--set", "rollout.strategy=canary"])
        self.assertNotEqual(
            res.returncode,
            0,
            "rollout.strategy=canary without analysis.prometheusAddress must fail closed",
        )
        self.assertIn("rollout.analysis.prometheusAddress is required", res.stderr)

    def test_blue_green_renders_rollout_without_auto_promotion(self):
        self.assertTrue(ROLLOUT_TEMPLATE.is_file())
        if not shutil.which("helm"):
            return

        res = _helm_template(["--set", "rollout.strategy=blueGreen"])
        self.assertEqual(res.returncode, 0, res.stderr)
        rendered = res.stdout
        self.assertEqual(_count_kind(rendered, "Rollout"), 1)
        self.assertEqual(_count_kind(rendered, "Deployment"), 0)
        self.assertIn("blueGreen:", rendered)
        self.assertIn("autoPromotionEnabled: false", rendered)
        self.assertIn("previewService: arkhe-ask-preview", rendered)

        # Auto-promotion without Prometheus AnalysisTemplate must fail closed
        fail_res = _helm_template(
            [
                "--set",
                "rollout.strategy=blueGreen",
                "--set",
                "rollout.blueGreen.autoPromotionEnabled=true",
            ]
        )
        self.assertNotEqual(fail_res.returncode, 0)
        self.assertIn("rollout.analysis.prometheusAddress is required", fail_res.stderr)

    def test_deployment_mode_renders_deployment_without_rollout(self):
        if not shutil.which("helm"):
            return

        res = _helm_template(["--set", "rollout.strategy=deployment"])
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertEqual(_count_kind(res.stdout, "Deployment"), 1)
        self.assertEqual(_count_kind(res.stdout, "Rollout"), 0)
        self.assertEqual(_count_kind(res.stdout, "AnalysisTemplate"), 0)

    def test_applicationset_supports_rollout_strategy_annotation(self):
        app_set = APPLICATIONSET_FILE.read_text(encoding="utf-8")
        self.assertIn("arkhe.io/rollout-strategy", app_set)
        self.assertIn("rollout.strategy", app_set)
        self.assertIn("canary", app_set)
        self.assertIn("deployment", app_set)


if __name__ == "__main__":
    unittest.main()
