"""Testes de contrato para o subchart Helm arkhe-ray-cluster (KubeRay ray.io/v1)."""

from __future__ import annotations

import json
import shutil
import subprocess
import unittest
from pathlib import Path

import jsonschema
import yaml

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "ops/multicloud/charts/arkhe-ray-cluster"
CHART_YAML_PATH = CHART / "Chart.yaml"
SCHEMA_PATH = CHART / "values.schema.json"
VALUES_PATH = CHART / "values.yaml"
TEMPLATE_PATH = CHART / "templates/ray-cluster.yaml"
NETWORK_POLICY_TEMPLATE_PATH = CHART / "templates/network-policy.yaml"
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
        values = yaml.safe_load(values_text)
        self.assertEqual(values["headGroupSpec"].get("tmpSizeLimit"), "2Gi")
        self.assertEqual(values["workerGroupSpecs"][0].get("tmpSizeLimit"), "4Gi")

        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertEqual(schema["type"], "object")
        self.assertIn("headGroupSpec", schema["required"])
        self.assertIn("workerGroupSpecs", schema["required"])
        self.assertIn("tmpSizeLimit", schema["properties"]["headGroupSpec"]["properties"])
        self.assertIn("tmpSizeLimit", schema["properties"]["headGroupSpec"]["required"])
        self.assertIn(
            "tmpSizeLimit",
            schema["properties"]["workerGroupSpecs"]["items"]["properties"],
        )
        self.assertIn(
            "tmpSizeLimit",
            schema["properties"]["workerGroupSpecs"]["items"]["required"],
        )
        jsonschema.validate(instance=values, schema=schema)
        for bad_limit in ("", "0", "0Gi", "-2Gi", "invalid"):
            bad_head = json.loads(json.dumps(values))
            bad_head["headGroupSpec"]["tmpSizeLimit"] = bad_limit
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(instance=bad_head, schema=schema)
            bad_worker = json.loads(json.dumps(values))
            bad_worker["workerGroupSpecs"][0]["tmpSizeLimit"] = bad_limit
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.validate(instance=bad_worker, schema=schema)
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
        self.assertNotIn("emptyDir: {}", tpl_text)
        self.assertIn("sizeLimit:", head_section)
        self.assertIn("sizeLimit:", worker_section)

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

    def test_ray_cluster_network_policy_and_readonly_rootfs_fail_closed(self) -> None:
        # 1) Verificação estática do contrato (sempre executada, mesmo sem binário helm)
        values = yaml.safe_load(VALUES_PATH.read_text(encoding="utf-8"))
        self.assertEqual(values["headGroupSpec"]["serviceType"], "ClusterIP")
        self.assertIs(values["headGroupSpec"]["allowUnsafeExternalExposure"], False)
        np_values = values["networkPolicy"]
        self.assertIs(np_values["enabled"], True)
        self.assertIs(np_values["defaultDeny"], True)
        self.assertIs(np_values["allowUnsafeDisable"], False)
        self.assertIs(np_values["egress"]["allowDns"], True)

        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        self.assertIn("networkPolicy", schema["properties"])
        self.assertIn(
            "allowUnsafeExternalExposure",
            schema["properties"]["headGroupSpec"]["properties"],
        )

        self.assertTrue(
            NETWORK_POLICY_TEMPLATE_PATH.is_file(),
            "Template obrigatório templates/network-policy.yaml ausente em arkhe-ray-cluster.",
        )
        np_tpl_text = NETWORK_POLICY_TEMPLATE_PATH.read_text(encoding="utf-8")
        for marker in (
            "apiVersion: networking.k8s.io/v1",
            "kind: NetworkPolicy",
            "default-deny",
            "allow-explicit",
            "ingress: []",
            "egress: []",
            "arkhe.io/quarantine",
            "allowUnsafeDisable",
            "6379",
            "8265",
            "10001",
            "port: 53",
        ):
            self.assertIn(marker, np_tpl_text)

        ray_tpl_text = TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertGreaterEqual(
            ray_tpl_text.count("readOnlyRootFilesystem: true"),
            2,
            "readOnlyRootFilesystem: true deve estar configurado em ray-head e ray-worker.",
        )
        self.assertGreaterEqual(ray_tpl_text.count("mountPath: /tmp/ray"), 2)
        self.assertIn("allowUnsafeExternalExposure", ray_tpl_text)

        # 2) Verificação completa de renderização e guardas fail-closed via Helm
        if not shutil.which("helm"):
            return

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
        docs = [d for d in yaml.safe_load_all(tpl_res.stdout) if isinstance(d, dict)]

        ray_clusters = [d for d in docs if d.get("kind") == "RayCluster"]
        self.assertEqual(len(ray_clusters), 1)
        rc_spec = ray_clusters[0]["spec"]
        self.assertEqual(rc_spec["headGroupSpec"]["serviceType"], "ClusterIP")

        head_container = rc_spec["headGroupSpec"]["template"]["spec"]["containers"][0]
        self.assertIs(head_container["securityContext"]["readOnlyRootFilesystem"], True)
        self.assertTrue(
            any(m.get("mountPath") == "/tmp/ray" for m in head_container.get("volumeMounts", []))
        )
        for worker_group in rc_spec["workerGroupSpecs"]:
            worker_container = worker_group["template"]["spec"]["containers"][0]
            self.assertIs(worker_container["securityContext"]["readOnlyRootFilesystem"], True)
            self.assertTrue(
                any(
                    m.get("mountPath") == "/tmp/ray"
                    for m in worker_container.get("volumeMounts", [])
                )
            )

        netpols = {d["metadata"]["name"]: d for d in docs if d.get("kind") == "NetworkPolicy"}
        self.assertIn("arkhe-ray-cluster-default-deny", netpols)
        self.assertIn("arkhe-ray-cluster-allow-explicit", netpols)

        default_deny_spec = netpols["arkhe-ray-cluster-default-deny"]["spec"]
        self.assertEqual(set(default_deny_spec["policyTypes"]), {"Ingress", "Egress"})
        self.assertEqual(default_deny_spec["ingress"], [])
        self.assertEqual(default_deny_spec["egress"], [])

        allow_spec = netpols["arkhe-ray-cluster-allow-explicit"]["spec"]
        self.assertEqual(
            allow_spec["podSelector"]["matchLabels"],
            {"app.kubernetes.io/name": "arkhe-ray-cluster"},
        )
        match_exprs = allow_spec["podSelector"].get("matchExpressions", [])
        self.assertTrue(
            any(
                expr.get("key") == "arkhe.io/quarantine"
                and expr.get("operator") == "NotIn"
                and "true" in (expr.get("values") or [])
                for expr in match_exprs
            ),
            f"allow-explicit deve excluir pods com arkhe.io/quarantine=true: {allow_spec}",
        )
        ingress_ports = {
            p["port"] for rule in allow_spec.get("ingress", []) for p in rule.get("ports", [])
        }
        self.assertEqual(ingress_ports, {6379, 8265, 10001})
        for rule in allow_spec.get("ingress", []):
            peers = rule.get("from", [])
            self.assertTrue(peers)
            for peer in peers:
                self.assertEqual(
                    peer["podSelector"]["matchLabels"],
                    {"app.kubernetes.io/name": "arkhe-ray-cluster"},
                )

        # Seletor de namespace autorizado deve ser refletido na política allow-explicit
        auth_res = subprocess.run(
            _helm_cmd(
                "template",
                [
                    "--set",
                    r"networkPolicy.ingress.authorizedNamespaceSelector.kubernetes\.io/metadata\.name=arkhe-ml",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(auth_res.returncode, 0, auth_res.stderr)
        auth_docs = [d for d in yaml.safe_load_all(auth_res.stdout) if isinstance(d, dict)]
        auth_allow = next(
            d
            for d in auth_docs
            if d.get("kind") == "NetworkPolicy"
            and d["metadata"]["name"] == "arkhe-ray-cluster-allow-explicit"
        )
        auth_peers = auth_allow["spec"]["ingress"][0]["from"]
        self.assertTrue(
            any(
                (p.get("namespaceSelector") or {}).get("matchLabels")
                == {"kubernetes.io/metadata.name": "arkhe-ml"}
                for p in auth_peers
            )
        )

        # Falhas fail-closed obrigatórias
        fail_closed_cases = [
            (["--set", "networkPolicy.enabled=false"], "disable networkPolicy without escape"),
            (["--set", "networkPolicy.defaultDeny=false"], "disable defaultDeny"),
            (
                ["--set", "headGroupSpec.serviceType=LoadBalancer"],
                "LoadBalancer without allowUnsafeExternalExposure",
            ),
            (
                ["--set", "headGroupSpec.serviceType=NodePort"],
                "NodePort without allowUnsafeExternalExposure",
            ),
        ]
        for extra_args, label in fail_closed_cases:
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

        # Escapes explícitos permitidos
        disable_ok = subprocess.run(
            _helm_cmd(
                "template",
                [
                    "--set",
                    "networkPolicy.enabled=false",
                    "--set",
                    "networkPolicy.allowUnsafeDisable=true",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(disable_ok.returncode, 0, disable_ok.stderr)
        self.assertNotIn("kind: NetworkPolicy", disable_ok.stdout)

        expose_ok = subprocess.run(
            _helm_cmd(
                "template",
                [
                    "--set",
                    "headGroupSpec.serviceType=LoadBalancer",
                    "--set",
                    "headGroupSpec.allowUnsafeExternalExposure=true",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(expose_ok.returncode, 0, expose_ok.stderr)
        self.assertIn("serviceType: LoadBalancer", expose_ok.stdout)


if __name__ == "__main__":
    unittest.main()
