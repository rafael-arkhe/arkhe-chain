"""Suíte de contrato de malha zero-trust Cilium eBPF (L3–L7 + WireGuard transparente).

Compatível com `pytest` (incluindo o nó direto
`ops/multicloud/tests/test_network_zerotrust_mesh.py::test_cilium_l7_and_encryption_contract`)
e `python -m unittest discover -s ops/multicloud/tests`.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
CHART = ROOT / "ops/multicloud/charts/arkhe-service"
SCHEMA_PATH = CHART / "values.schema.json"
VALUES_PATH = CHART / "values.yaml"
CILIUM_TEMPLATE_PATH = CHART / "templates/cilium-network-policy.yaml"
WORKLOAD_TEMPLATE_PATH = CHART / "templates/workload.yaml"
AZURE_AKS_TF = ROOT / "ops/multicloud/infra/modules/azure-aks/main.tf"
AWS_EKS_TF = ROOT / "ops/multicloud/infra/modules/aws-eks/main.tf"
DEV_ENV_TF = ROOT / "ops/multicloud/infra/environments/dev/main.tf"
DUMMY_DIGEST = "sha256:" + "a" * 64


def _helm_cmd(subcommand: str, cloud: str, extra_args: list[str]) -> list[str]:
    helm = shutil.which("helm")
    assert helm is not None
    cmd = [helm, subcommand]
    if subcommand == "template":
        cmd.append("arkhe-ask")
    cmd.extend(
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
    cmd.extend(extra_args)
    return cmd


def _verify_cilium_l7_and_encryption_contract() -> None:
    """Valida o contrato ponta a ponta de Cilium eBPF, WireGuard e CiliumNetworkPolicy L3–L7."""
    # 1. Terraform AKS: substitui network_policy = "azure" por Cilium eBPF + WireGuard transparente
    aks_tf = AZURE_AKS_TF.read_text(encoding="utf-8")
    assert not re.search(r'\bnetwork_policy\s*=\s*"azure"', aks_tf), (
        "azure-aks/main.tf não deve manter network_policy = 'azure'; adotar 'cilium'."
    )
    assert re.search(r'\bnetwork_plugin\s*=\s*"azure"', aks_tf), (
        "azure-aks/main.tf deve declarar network_plugin = 'azure'."
    )
    assert re.search(r'\bnetwork_data_plane\s*=\s*"cilium"', aks_tf), (
        "azure-aks/main.tf deve declarar network_data_plane = 'cilium'."
    )
    assert re.search(r'\bnetwork_policy\s*=\s*"cilium"', aks_tf), (
        "azure-aks/main.tf deve declarar network_policy = 'cilium'."
    )
    assert re.search(r'default\s*=\s*"wireguard"', aks_tf), (
        "azure-aks/main.tf deve padronizar criptografia transparente 'wireguard'."
    )
    assert 'output "network_layer"' in aks_tf, (
        "azure-aks/main.tf deve expor output 'network_layer'."
    )
    assert re.search(r"\bsidecarless\s*=\s*true\b", aks_tf), (
        "azure-aks/main.tf deve declarar sidecarless = true no output network_layer."
    )

    # 2. Terraform EKS e ambiente dev: outputs unificados de rede eBPF/WireGuard sem sidecars
    eks_tf = AWS_EKS_TF.read_text(encoding="utf-8")
    assert re.search(r'default\s*=\s*"wireguard"', eks_tf), (
        "aws-eks/main.tf deve padronizar criptografia transparente 'wireguard'."
    )
    assert 'output "network_layer"' in eks_tf, "aws-eks/main.tf deve expor output 'network_layer'."
    assert re.search(r"\bsidecarless\s*=\s*true\b", eks_tf), (
        "aws-eks/main.tf deve declarar sidecarless = true no output network_layer."
    )

    dev_tf = DEV_ENV_TF.read_text(encoding="utf-8")
    assert 'output "eks_network_layer"' in dev_tf, (
        "environments/dev/main.tf deve propagar output 'eks_network_layer'."
    )
    assert 'output "aks_network_layer"' in dev_tf, (
        "environments/dev/main.tf deve propagar output 'aks_network_layer'."
    )

    # 3. Helm schema (values.schema.json) e values.yaml: ciliumL7 opcional e fail-closed
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    assert "ciliumL7" in schema["properties"], "values.schema.json deve definir ciliumL7."
    cilium_schema = schema["properties"]["ciliumL7"]
    assert cilium_schema["additionalProperties"] is False
    assert cilium_schema["properties"]["encryptionMode"]["enum"] == ["wireguard", "ipsec"]
    then_clause = cilium_schema["allOf"][0]["then"]
    assert "encryptionMode" in then_clause["required"]
    assert "ingress" in then_clause["required"]
    assert then_clause["properties"]["ingress"]["properties"]["httpRules"]["minItems"] == 1
    fqdn_match = cilium_schema["properties"]["egress"]["properties"]["toFQDNs"]["items"][
        "properties"
    ]["matchName"]
    assert fqdn_match["pattern"] == "^[^*]+$"

    values = yaml.safe_load(VALUES_PATH.read_text(encoding="utf-8"))
    cilium_vals = values["ciliumL7"]
    assert cilium_vals["enabled"] is False, (
        "ciliumL7.enabled deve ser false por padrão para retrocompatibilidade."
    )
    assert cilium_vals["encryptionMode"] == "wireguard"
    assert len(cilium_vals["ingress"]["httpRules"]) >= 1
    assert cilium_vals["egress"]["allowDns"] is True
    assert cilium_vals["egress"]["toFQDNs"] == []

    # 4. Template CiliumNetworkPolicy L3–L7 presente, fail-closed e sem sidecars de mesh no workload
    assert CILIUM_TEMPLATE_PATH.is_file(), "templates/cilium-network-policy.yaml deve existir."
    tpl = CILIUM_TEMPLATE_PATH.read_text(encoding="utf-8")
    assert "apiVersion: cilium.io/v2" in tpl
    assert "kind: CiliumNetworkPolicy" in tpl
    assert "security.arkhe.io/encryption:" in tpl
    assert "endpointSelector:" in tpl
    assert "ciliumL7.ingress.httpRules must not be empty" in tpl
    assert "ciliumL7.enabled=true requires networkPolicy.enabled=true" in tpl
    assert "must not contain wildcards" in tpl

    workload_tpl = WORKLOAD_TEMPLATE_PATH.read_text(encoding="utf-8")
    for forbidden_mesh_sidecar in ("istio-proxy", "linkerd-proxy", "sidecar.istio.io/inject"):
        assert forbidden_mesh_sidecar not in workload_tpl, (
            f"workload.yaml não deve injetar sidecar de service mesh ({forbidden_mesh_sidecar})."
        )


def test_cilium_l7_and_encryption_contract() -> None:
    """Ponto de entrada direto para pytest."""
    _verify_cilium_l7_and_encryption_contract()


class NetworkZeroTrustMeshTests(unittest.TestCase):
    def test_cilium_l7_and_encryption_contract(self) -> None:
        _verify_cilium_l7_and_encryption_contract()

    def test_helm_omits_cilium_network_policy_by_default(self) -> None:
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        for cloud in ("aws", "azure"):
            res = subprocess.run(
                _helm_cmd("template", cloud, []),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            docs = [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]
            cilium_docs = [d for d in docs if d.get("kind") == "CiliumNetworkPolicy"]
            self.assertEqual(
                cilium_docs,
                [],
                f"CiliumNetworkPolicy não deve ser renderizado por padrão ({cloud}).",
            )

    def test_helm_renders_cilium_l7_and_enforces_fail_closed_guards(self) -> None:
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        for cloud in ("aws", "azure"):
            enable_args = [
                "--set",
                "ciliumL7.enabled=true",
                "--set",
                "ciliumL7.egress.toFQDNs[0].matchName=api.arkhe.internal",
                "--set",
                "ciliumL7.egress.toFQDNs[0].port=443",
            ]
            lint_res = subprocess.run(
                _helm_cmd("lint", cloud, enable_args),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(lint_res.returncode, 0, lint_res.stderr or lint_res.stdout)

            tpl_res = subprocess.run(
                _helm_cmd("template", cloud, enable_args),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)
            docs = [d for d in yaml.safe_load_all(tpl_res.stdout) if isinstance(d, dict)]
            cilium_docs = [d for d in docs if d.get("kind") == "CiliumNetworkPolicy"]
            self.assertEqual(len(cilium_docs), 1, f"Esperado 1 CiliumNetworkPolicy ({cloud}).")
            cnp = cilium_docs[0]
            self.assertEqual(cnp["apiVersion"], "cilium.io/v2")
            self.assertEqual(cnp["metadata"]["labels"]["security.arkhe.io/encryption"], "wireguard")
            self.assertEqual(
                cnp["spec"]["endpointSelector"]["matchLabels"]["app.kubernetes.io/name"],
                "arkhe-ask",
            )
            ingress_http = cnp["spec"]["ingress"][0]["toPorts"][0]["rules"]["http"]
            self.assertTrue(
                any(r["method"] == "GET" and r["path"] == "/healthz" for r in ingress_http)
            )
            fqdn_rules = [e for e in cnp["spec"]["egress"] if "toFQDNs" in e]
            self.assertEqual(len(fqdn_rules), 1)
            self.assertEqual(fqdn_rules[0]["toFQDNs"][0]["matchName"], "api.arkhe.internal")

            # Verifica ausência de sidecars extras no Deployment renderizado
            deployments = [d for d in docs if d.get("kind") == "Deployment"]
            self.assertEqual(len(deployments), 1)
            containers = deployments[0]["spec"]["template"]["spec"]["containers"]
            self.assertEqual([c["name"] for c in containers], ["service"])

        # Negativo 1: encryptionMode inválido deve falhar (fail-closed)
        bad_enc = subprocess.run(
            _helm_cmd(
                "template",
                "aws",
                ["--set", "ciliumL7.enabled=true", "--set", "ciliumL7.encryptionMode=none"],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_enc.returncode, 0)

        # Negativo 2: httpRules vazio deve falhar (fail-closed)
        empty_http = subprocess.run(
            _helm_cmd(
                "template",
                "azure",
                ["--set", "ciliumL7.enabled=true", "--set", "ciliumL7.ingress.httpRules={}"],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(empty_http.returncode, 0)

        # Negativo 3: wildcard em toFQDNs.matchName deve falhar (fail-closed)
        wildcard_fqdn = subprocess.run(
            _helm_cmd(
                "template",
                "aws",
                [
                    "--set",
                    "ciliumL7.enabled=true",
                    "--set",
                    "ciliumL7.egress.toFQDNs[0].matchName=*.example.com",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(wildcard_fqdn.returncode, 0)


if __name__ == "__main__":
    unittest.main()
