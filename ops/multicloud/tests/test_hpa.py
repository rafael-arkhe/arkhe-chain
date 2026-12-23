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
ROLLOUT_TEMPLATE = CHART / "templates/rollout.yaml"
HPA_TEMPLATE = CHART / "templates/hpa.yaml"
DUMMY_DIGEST = "sha256:" + "a" * 64
PROMETHEUS_ADDR = "http://prometheus-operated.monitoring.svc.cluster.local:9090"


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

    def test_hpa_targets_rollout_and_omits_static_replicas_for_progressive_strategies(self):
        self.assertTrue(HPA_TEMPLATE.is_file(), "templates/hpa.yaml must exist")
        self.assertTrue(ROLLOUT_TEMPLATE.is_file(), "templates/rollout.yaml must exist")

        hpa_tpl = HPA_TEMPLATE.read_text(encoding="utf-8")
        self.assertRegex(
            hpa_tpl,
            r"\$strategy\s*:=\s*default\s+\"deployment\"",
            "templates/hpa.yaml must derive $strategy with default 'deployment'",
        )
        self.assertIn("canary", hpa_tpl)
        self.assertIn("blueGreen", hpa_tpl)

        scale_target_match = re.search(
            r"(?ms)^  scaleTargetRef:\n(.*?)(?=^  \S|\Z)",
            hpa_tpl,
        )
        self.assertIsNotNone(scale_target_match, "templates/hpa.yaml must define scaleTargetRef")
        scale_target_block = scale_target_match.group(1)
        self.assertIn("apiVersion: argoproj.io/v1alpha1", scale_target_block)
        self.assertIn("kind: Rollout", scale_target_block)
        self.assertIn("apiVersion: apps/v1", scale_target_block)
        self.assertIn("kind: Deployment", scale_target_block)

        rollout_tpl = ROLLOUT_TEMPLATE.read_text(encoding="utf-8")
        self.assertRegex(
            rollout_tpl,
            r"(?m)^\s*\{\{-\s*if not \.Values\.autoscaling\.enabled\s*\}\}\n"
            r"\s*replicas:\s*\{\{\s*\.Values\.replicaCount\s*\}\}\n"
            r"\s*\{\{-\s*end\s*\}\}",
            "templates/rollout.yaml must guard spec.replicas with 'if not .Values.autoscaling.enabled'",
        )

        helm = shutil.which("helm")
        if not helm:
            return

        strategy_cases = (
            (
                "canary",
                [
                    "--set",
                    "rollout.strategy=canary",
                    "--set",
                    f"rollout.analysis.prometheusAddress={PROMETHEUS_ADDR}",
                ],
            ),
            ("blueGreen", ["--set", "rollout.strategy=blueGreen"]),
        )

        for cloud in ("aws", "azure"):
            for strategy, strategy_args in strategy_cases:
                with self.subTest(cloud=cloud, strategy=strategy):
                    lint_res = subprocess.run(
                        [
                            *_helm_base_args(helm, "lint", cloud),
                            "--set",
                            "autoscaling.enabled=true",
                            *strategy_args,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(lint_res.returncode, 0, lint_res.stderr or lint_res.stdout)

                    tpl_res = subprocess.run(
                        [
                            *_helm_base_args(helm, "template", cloud),
                            "--set",
                            "autoscaling.enabled=true",
                            *strategy_args,
                        ],
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)

                    docs = _split_yaml_docs(tpl_res.stdout)
                    hpas = _find_doc_by_kind(docs, "HorizontalPodAutoscaler")
                    self.assertEqual(len(hpas), 1, f"expected 1 HPA for {cloud}/{strategy}")
                    hpa_doc = hpas[0]
                    self.assertIn("apiVersion: argoproj.io/v1alpha1", hpa_doc)
                    self.assertIn("kind: Rollout", hpa_doc)
                    self.assertNotIn("kind: Deployment", hpa_doc)
                    self.assertIn("name: arkhe-ask", hpa_doc)

                    rollouts = _find_doc_by_kind(docs, "Rollout")
                    self.assertEqual(len(rollouts), 1, f"expected 1 Rollout for {cloud}/{strategy}")
                    self.assertIsNone(
                        re.search(r"(?m)^  replicas:", rollouts[0]),
                        f"Rollout for {cloud}/{strategy} must omit spec.replicas when autoscaling.enabled=true",
                    )
                    self.assertEqual(
                        len(_find_doc_by_kind(docs, "Deployment")),
                        0,
                        f"Deployment must not render for {cloud}/{strategy}",
                    )

        # When autoscaling.enabled=false (default), progressive Rollout keeps static replicas.
        disabled_res = subprocess.run(
            [*_helm_base_args(helm, "template", "aws"), "--set", "rollout.strategy=blueGreen"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(disabled_res.returncode, 0, disabled_res.stderr)
        disabled_docs = _split_yaml_docs(disabled_res.stdout)
        self.assertEqual(len(_find_doc_by_kind(disabled_docs, "HorizontalPodAutoscaler")), 0)
        disabled_rollouts = _find_doc_by_kind(disabled_docs, "Rollout")
        self.assertEqual(len(disabled_rollouts), 1)
        self.assertRegex(disabled_rollouts[0], r"(?m)^  replicas:\s*3\s*$")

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

    def test_hpa_targets_rollout_and_omits_static_replicas_for_progressive_strategies(self):
        self.assertTrue(HPA_TEMPLATE.is_file(), "templates/hpa.yaml must exist")
        self.assertTrue(ROLLOUT_TEMPLATE.is_file(), "templates/rollout.yaml must exist")

        hpa_tpl = HPA_TEMPLATE.read_text(encoding="utf-8")
        self.assertRegex(
            hpa_tpl,
            r'\$strategy\s*:=\s*default\s+"deployment"\s+.*rollout.*strategy',
            "templates/hpa.yaml must resolve rollout.strategy with default 'deployment'",
        )
        self.assertIn('"canary"', hpa_tpl)
        self.assertIn('"blueGreen"', hpa_tpl)
        self.assertIn("apiVersion: argoproj.io/v1alpha1", hpa_tpl)
        self.assertIn("kind: Rollout", hpa_tpl)
        self.assertIn("apiVersion: apps/v1", hpa_tpl)
        self.assertIn("kind: Deployment", hpa_tpl)

        rollout_tpl = ROLLOUT_TEMPLATE.read_text(encoding="utf-8")
        self.assertRegex(
            rollout_tpl,
            r"\{\{-?\s*if\s+not\s+\.Values\.autoscaling\.enabled\s*-?\}\}\s*"
            r"replicas:\s*\{\{\s*\.Values\.replicaCount\s*\}\}\s*"
            r"\{\{-?\s*end\s*-?\}\}",
            "templates/rollout.yaml must omit spec.replicas when autoscaling.enabled=true",
        )

        helm = shutil.which("helm")
        if not helm:
            return

        strategy_cases = (
            (
                "canary",
                [
                    "--set",
                    "rollout.strategy=canary",
                    "--set",
                    f"rollout.analysis.prometheusAddress={PROMETHEUS_ADDR}",
                ],
            ),
            (
                "blueGreen",
                [
                    "--set",
                    "rollout.strategy=blueGreen",
                ],
            ),
        )

        for cloud in ("aws", "azure"):
            for strategy, strategy_args in strategy_cases:
                extra_args = ["--set", "autoscaling.enabled=true", *strategy_args]

                lint_res = subprocess.run(
                    [*_helm_base_args(helm, "lint", cloud), *extra_args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(lint_res.returncode, 0, lint_res.stderr or lint_res.stdout)

                tpl_res = subprocess.run(
                    [*_helm_base_args(helm, "template", cloud), *extra_args],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)

                docs = _split_yaml_docs(tpl_res.stdout)
                hpas = _find_doc_by_kind(docs, "HorizontalPodAutoscaler")
                self.assertEqual(len(hpas), 1, f"expected 1 HPA for {cloud}/{strategy}")
                hpa_doc = hpas[0]
                self.assertRegex(
                    hpa_doc,
                    r"(?ms)^  scaleTargetRef:\n"
                    r"    apiVersion:\s*argoproj\.io/v1alpha1\n"
                    r"    kind:\s*Rollout\n"
                    r"    name:\s*arkhe-ask$",
                    f"HPA for {cloud}/{strategy} must target argoproj.io/v1alpha1 Rollout",
                )
                self.assertNotIn(
                    "kind: Deployment",
                    hpa_doc,
                    f"HPA for {cloud}/{strategy} must not target Deployment",
                )

                self.assertEqual(
                    len(_find_doc_by_kind(docs, "Deployment")),
                    0,
                    f"Deployment must be suppressed for {cloud}/{strategy}",
                )
                rollouts = _find_doc_by_kind(docs, "Rollout")
                self.assertEqual(len(rollouts), 1, f"expected 1 Rollout for {cloud}/{strategy}")
                self.assertIsNone(
                    re.search(r"(?m)^  replicas:", rollouts[0]),
                    f"Rollout for {cloud}/{strategy} must omit spec.replicas when autoscaling.enabled=true",
                )

        # When autoscaling is disabled, progressive Rollout keeps static replicas.
        static_res = subprocess.run(
            [*_helm_base_args(helm, "template", "aws"), "--set", "rollout.strategy=blueGreen"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(static_res.returncode, 0, static_res.stderr)
        static_docs = _split_yaml_docs(static_res.stdout)
        self.assertEqual(len(_find_doc_by_kind(static_docs, "HorizontalPodAutoscaler")), 0)
        static_rollouts = _find_doc_by_kind(static_docs, "Rollout")
        self.assertEqual(len(static_rollouts), 1)
        self.assertRegex(static_rollouts[0], r"(?m)^  replicas:\s*3\s*$")


if __name__ == "__main__":
    unittest.main()
