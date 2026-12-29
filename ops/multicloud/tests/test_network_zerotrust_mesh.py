"""Suíte de validação Zero-Trust de Rede: VPC/VNet Segmentation, Flow Logs, Service Mesh mTLS L7 e Cilium eBPF.

Compatível com `pytest` (incluindo o nó direto
`ops/multicloud/tests/test_network_zerotrust_mesh.py::test_cilium_l7_and_encryption_contract`)
e `python -m unittest discover -s ops/multicloud/tests`.
Valida de forma fail-closed:
1. Contrato JSON Schema (`values.schema.json`), defaults (`values.yaml`) e template
   `templates/service-mesh-mtls.yaml` para mTLS `STRICT` e `AuthorizationPolicy` default-deny
   por `ServiceAccount`/SPIFFE (Istio, Cilium e Linkerd) complementando `network-policy.yaml`.
2. Segmentação explícita VPC (AWS) e VNet (Azure) em `ops/multicloud/infra/` (sub-redes
   pública, privada de workload e isolada de dados com validação RFC1918 não sobreposta,
   SG/NSG inter-planos e Flow Logs).
3. Contrato ponta a ponta de malha zero-trust Cilium eBPF (`ciliumL7` + WireGuard transparente
   sem sidecars).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = str(ROOT / "ops/multicloud/scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import check_cloud_security_soc as soc  # noqa: E402

CHART = ROOT / "ops/multicloud/charts/arkhe-service"
SCHEMA_PATH = CHART / "values.schema.json"
VALUES_PATH = CHART / "values.yaml"
MESH_TEMPLATE = CHART / "templates/service-mesh-mtls.yaml"
NETPOL_TEMPLATE = CHART / "templates/network-policy.yaml"
CILIUM_TEMPLATE_PATH = CHART / "templates/cilium-network-policy.yaml"
WORKLOAD_TEMPLATE_PATH = CHART / "templates/workload.yaml"

INFRA_DIR = ROOT / "ops/multicloud/infra"
DEV_MAIN_TF = INFRA_DIR / "environments/dev/main.tf"
AWS_EKS_MAIN_TF = INFRA_DIR / "modules/aws-eks/main.tf"
AZURE_AKS_MAIN_TF = INFRA_DIR / "modules/azure-aks/main.tf"
MULTICLOUD_POLICIES_DIR = ROOT / "ops/multicloud/policies"
TERRAFORM_REGO = MULTICLOUD_POLICIES_DIR / "terraform.rego"
ARGOCD_APP_PROJECT = ROOT / "ops/multicloud/gitops/projects/arkhe.yaml.example"
ARGOCD_DATA_PLANE_APPSET = ROOT / "ops/multicloud/gitops/applicationsets/data-plane.yaml"
ENTERPRISE_CADDYFILE = ROOT / "ops/enterprise/Caddyfile"
CLOUD_INGRESS_TLS_WAF = ROOT / "packaging/core/deploy/cloud/ingress-tls-waf.yaml"
WORKFLOW_PATH = ROOT / ".github/workflows/multicloud-validate.yml"

SPIFFE_PRINCIPAL_RE = re.compile(
    r"^spiffe://[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?/ns/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?/sa/[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$"
)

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


def _parse_spiffe_ns_sa(principal: str) -> tuple[str, str]:
    trimmed = principal.removeprefix("spiffe://")
    parts = trimmed.split("/")
    assert len(parts) == 5 and parts[1] == "ns" and parts[3] == "sa", (
        f"Principal SPIFFE inválido: {principal!r}"
    )
    return parts[2], parts[4]


def _assert_consolidated_cilium_mtls_l7_policy(
    docs: list[dict],
    expected_principals: list[str],
    context: str,
) -> dict:
    """Valida emissão de uma única CiliumNetworkPolicy consolidada (mTLS STRICT + SPIFFE + L7 HTTP)."""
    cilium_docs = [d for d in docs if d.get("kind") == "CiliumNetworkPolicy"]
    assert len(cilium_docs) == 1, (
        f"{context} deve renderizar exatamente 1 CiliumNetworkPolicy consolidada "
        f"(sem duplicar <release>-mesh-mtls + <release>-cilium-l7); obtido {len(cilium_docs)}: "
        f"{[d.get('metadata', {}).get('name') for d in cilium_docs]}"
    )
    cnp = cilium_docs[0]
    labels = cnp.get("metadata", {}).get("labels", {})
    assert labels.get("security.arkhe.io/mesh-provider") == "cilium", (
        f"{context} deve rotular a CiliumNetworkPolicy consolidada com security.arkhe.io/mesh-provider=cilium."
    )
    assert labels.get("security.arkhe.io/mtls-mode") == "strict", (
        f"{context} deve rotular a CiliumNetworkPolicy consolidada com security.arkhe.io/mtls-mode=strict."
    )
    assert labels.get("security.arkhe.io/policy") == "cilium-l7", (
        f"{context} deve preservar security.arkhe.io/policy=cilium-l7 na CiliumNetworkPolicy consolidada."
    )
    assert labels.get("security.arkhe.io/encryption") in {"wireguard", "ipsec"}, (
        f"{context} deve preservar security.arkhe.io/encryption na CiliumNetworkPolicy consolidada."
    )

    ingress_rules = cnp.get("spec", {}).get("ingress")
    assert isinstance(ingress_rules, list), f"{context} deve declarar spec.ingress como lista."

    expected_pairs = {_parse_spiffe_ns_sa(p) for p in expected_principals}
    if not expected_pairs:
        assert ingress_rules == [], (
            f"{context} deve permanecer fail-closed (ingress: []) quando allowedPrincipals está vazio."
        )
    else:
        assert len(ingress_rules) == len(expected_pairs), (
            f"{context} deve renderizar 1 regra ingress consolidada por principal SPIFFE "
            f"({len(expected_pairs)}), obtido {len(ingress_rules)}."
        )
        observed_pairs: set[tuple[str, str]] = set()
        for idx, rule in enumerate(ingress_rules):
            assert rule.get("authentication", {}).get("mode") == "required", (
                f"{context} regra ingress[{idx}] deve exigir authentication.mode=required "
                f"(sem bypass HTTP sem mTLS)."
            )
            from_endpoints = rule.get("fromEndpoints")
            assert isinstance(from_endpoints, list) and len(from_endpoints) == 1, (
                f"{context} regra ingress[{idx}] deve declarar fromEndpoints explícito."
            )
            match_labels = from_endpoints[0].get("matchLabels", {})
            ns = match_labels.get("io.kubernetes.pod.namespace")
            sa = match_labels.get("io.cilium.k8s.policy.serviceaccount")
            assert ns and sa, (
                f"{context} regra ingress[{idx}] deve restringir io.kubernetes.pod.namespace e "
                f"io.cilium.k8s.policy.serviceaccount; obtido {match_labels!r}."
            )
            observed_pairs.add((ns, sa))

            to_ports = rule.get("toPorts")
            assert isinstance(to_ports, list) and len(to_ports) >= 1, (
                f"{context} regra ingress[{idx}] deve declarar toPorts."
            )
            for pidx, tp in enumerate(to_ports):
                http_rules = tp.get("rules", {}).get("http")
                assert isinstance(http_rules, list) and len(http_rules) >= 1, (
                    f"{context} regra ingress[{idx}].toPorts[{pidx}] deve exigir rules.http "
                    f"(sem bypass L4 sem inspeção L7)."
                )
                for hidx, hr in enumerate(http_rules):
                    assert hr.get("method") and hr.get("path"), (
                        f"{context} regra ingress[{idx}].toPorts[{pidx}].rules.http[{hidx}] "
                        f"deve declarar method e path explícitos."
                    )
        assert observed_pairs == expected_pairs, (
            f"{context} principals SPIFFE em ingress divergem: esperado {expected_pairs!r}, "
            f"obtido {observed_pairs!r}."
        )

    egress_rules = cnp.get("spec", {}).get("egress")
    assert isinstance(egress_rules, list) and len(egress_rules) >= 1, (
        f"{context} deve preservar regras de egress DNS/FQDN na CiliumNetworkPolicy consolidada."
    )
    return cnp


def _verify_cilium_l7_and_encryption_contract() -> None:
    """Valida o contrato ponta a ponta de Cilium eBPF, WireGuard e CiliumNetworkPolicy L3–L7."""
    # 1. Terraform AKS: substitui network_policy = "azure" por Cilium eBPF + WireGuard transparente
    aks_tf = AZURE_AKS_MAIN_TF.read_text(encoding="utf-8")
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
    eks_tf = AWS_EKS_MAIN_TF.read_text(encoding="utf-8")
    assert re.search(r'default\s*=\s*"wireguard"', eks_tf), (
        "aws-eks/main.tf deve padronizar criptografia transparente 'wireguard'."
    )
    assert 'output "network_layer"' in eks_tf, "aws-eks/main.tf deve expor output 'network_layer'."
    assert re.search(r"\bsidecarless\s*=\s*true\b", eks_tf), (
        "aws-eks/main.tf deve declarar sidecarless = true no output network_layer."
    )

    dev_tf = DEV_MAIN_TF.read_text(encoding="utf-8")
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


def _verify_terraform_sg_nsg_attachment_and_prod_mesh_enabled() -> None:
    """Valida anexo real de SG/NSG em EKS/AKS e ativação de mTLS STRICT + Cilium L7 em produção."""
    # 1. AWS EKS: aws_security_group.workload_plane anexado ao node group arkhe + egress/ingress PgBouncer 6432
    aws_tf = AWS_EKS_MAIN_TF.read_text(encoding="utf-8")
    arkhe_ng_match = re.search(
        r"eks_managed_node_groups\s*=\s*\{(?P<body>.*?)\n\s{2}\}",
        aws_tf,
        flags=re.DOTALL,
    )
    assert arkhe_ng_match is not None, (
        "aws-eks/main.tf deve declarar eks_managed_node_groups.arkhe."
    )
    arkhe_ng_body = arkhe_ng_match.group("body")
    assert re.search(
        r"vpc_security_group_ids\s*=\s*\[\s*aws_security_group\.workload_plane\.id\s*\]",
        arkhe_ng_body,
    ), (
        "module.eks.eks_managed_node_groups.arkhe deve anexar "
        "vpc_security_group_ids = [aws_security_group.workload_plane.id]."
    )

    workload_sg_match = re.search(
        r'resource\s+"aws_security_group"\s+"workload_plane"\s*\{(?P<body>.*?)\n\}',
        aws_tf,
        flags=re.DOTALL,
    )
    assert workload_sg_match is not None
    assert re.search(
        r"egress\s*\{[^}]*from_port\s*=\s*6432[^}]*to_port\s*=\s*6432[^}]*cidr_blocks\s*=\s*var\.data_subnet_cidrs",
        workload_sg_match.group("body"),
        flags=re.DOTALL,
    ), (
        "aws_security_group.workload_plane deve permitir egress TCP 6432 (PgBouncer) para data_subnet_cidrs."
    )

    data_sg_match = re.search(
        r'resource\s+"aws_security_group"\s+"data_plane"\s*\{(?P<body>.*?)\n\}',
        aws_tf,
        flags=re.DOTALL,
    )
    assert data_sg_match is not None
    assert re.search(
        r"ingress\s*\{[^}]*from_port\s*=\s*6432[^}]*to_port\s*=\s*6432[^}]*security_groups\s*=\s*\[\s*aws_security_group\.workload_plane\.id\s*\]",
        data_sg_match.group("body"),
        flags=re.DOTALL,
    ), (
        "aws_security_group.data_plane deve restringir ingress TCP 6432 a aws_security_group.workload_plane.id."
    )

    # 2. Azure AKS: variable data_subnet_id + NSG data_plane (TCP 6432 PgBouncer) + associações workload_plane e data_plane
    azure_tf = AZURE_AKS_MAIN_TF.read_text(encoding="utf-8")
    assert re.search(r'variable\s+"data_subnet_id"\s*\{', azure_tf), (
        "azure-aks/main.tf deve declarar variable 'data_subnet_id'."
    )

    azure_data_nsg = re.search(
        r'resource\s+"azurerm_network_security_group"\s+"data_plane"\s*\{(?P<body>.*?)\n\}',
        azure_tf,
        flags=re.DOTALL,
    )
    assert azure_data_nsg is not None, (
        "azure-aks/main.tf deve declarar azurerm_network_security_group.data_plane."
    )
    assert re.search(
        r"security_rule\s*\{[^}]*"
        r'name\s*=\s*"AllowWorkloadToDataPgBouncer"[^}]*'
        r"priority\s*=\s*110[^}]*"
        r'direction\s*=\s*"Inbound"[^}]*'
        r'access\s*=\s*"Allow"[^}]*'
        r'protocol\s*=\s*"Tcp"[^}]*'
        r'destination_port_range\s*=\s*"6432"[^}]*'
        r"source_address_prefixes\s*=\s*var\.private_subnet_cidrs[^}]*"
        r"destination_address_prefixes\s*=\s*var\.data_subnet_cidrs",
        azure_data_nsg.group("body"),
        flags=re.DOTALL,
    ), (
        "azurerm_network_security_group.data_plane deve permitir ingress TCP 6432 "
        "(AllowWorkloadToDataPgBouncer, prioridade 110) de var.private_subnet_cidrs "
        "para var.data_subnet_cidrs."
    )

    workload_assoc = re.search(
        r'resource\s+"azurerm_subnet_network_security_group_association"\s+"workload_plane"\s*\{(?P<body>.*?)\n\}',
        azure_tf,
        flags=re.DOTALL,
    )
    assert workload_assoc is not None, (
        "azure-aks/main.tf deve declarar azurerm_subnet_network_security_group_association.workload_plane."
    )
    assert re.search(r"subnet_id\s*=\s*var\.subnet_id\b", workload_assoc.group("body")), (
        "azurerm_subnet_network_security_group_association.workload_plane deve associar var.subnet_id."
    )
    assert re.search(
        r"network_security_group_id\s*=\s*azurerm_network_security_group\.workload_plane\.id\b",
        workload_assoc.group("body"),
    ), (
        "azurerm_subnet_network_security_group_association.workload_plane deve referenciar "
        "azurerm_network_security_group.workload_plane.id."
    )

    data_assoc = re.search(
        r'resource\s+"azurerm_subnet_network_security_group_association"\s+"data_plane"\s*\{(?P<body>.*?)\n\}',
        azure_tf,
        flags=re.DOTALL,
    )
    assert data_assoc is not None, (
        "azure-aks/main.tf deve declarar azurerm_subnet_network_security_group_association.data_plane."
    )
    assert re.search(r"subnet_id\s*=\s*var\.data_subnet_id\b", data_assoc.group("body")), (
        "azurerm_subnet_network_security_group_association.data_plane deve associar var.data_subnet_id."
    )
    assert re.search(
        r"network_security_group_id\s*=\s*azurerm_network_security_group\.data_plane\.id\b",
        data_assoc.group("body"),
    ), (
        "azurerm_subnet_network_security_group_association.data_plane deve referenciar "
        "azurerm_network_security_group.data_plane.id."
    )

    dev_tf = DEV_MAIN_TF.read_text(encoding="utf-8")
    assert re.search(r'variable\s+"azure_data_subnet_id"\s*\{', dev_tf), (
        "environments/dev/main.tf deve declarar variable 'azure_data_subnet_id'."
    )
    assert re.search(r"data_subnet_id\s*=\s*var\.azure_data_subnet_id\b", dev_tf), (
        "environments/dev/main.tf deve propagar data_subnet_id = var.azure_data_subnet_id para module.aks."
    )

    # 3. Overlays de produção (values-aws.yaml e values-azure.yaml): serviceMesh Cilium mTLS STRICT + ciliumL7 ativos
    helm = shutil.which("helm")
    for cloud in ("aws", "azure"):
        overlay_path = CHART / f"values-{cloud}.yaml"
        overlay = yaml.safe_load(overlay_path.read_text(encoding="utf-8"))
        sm = overlay.get("serviceMesh")
        assert isinstance(sm, dict) and sm.get("enabled") is True, (
            f"values-{cloud}.yaml deve ativar serviceMesh.enabled: true em produção."
        )
        assert sm.get("provider") == "cilium", (
            f"values-{cloud}.yaml deve definir serviceMesh.provider: cilium (compatível com CNI sidecarless)."
        )
        assert sm.get("mtlsMode") == "STRICT", (
            f"values-{cloud}.yaml deve exigir serviceMesh.mtlsMode: STRICT em produção."
        )
        principals = sm.get("allowedPrincipals")
        assert isinstance(principals, list) and len(principals) >= 1, (
            f"values-{cloud}.yaml deve declarar lista não-vazia de serviceMesh.allowedPrincipals SPIFFE."
        )
        for principal in principals:
            assert isinstance(principal, str) and SPIFFE_PRINCIPAL_RE.match(principal), (
                f"values-{cloud}.yaml contém principal SPIFFE inválido em serviceMesh.allowedPrincipals: {principal!r}"
            )
        cilium = overlay.get("ciliumL7")
        assert isinstance(cilium, dict) and cilium.get("enabled") is True, (
            f"values-{cloud}.yaml deve ativar ciliumL7.enabled: true em produção."
        )

        if helm:
            tpl_res = subprocess.run(
                _helm_cmd("template", cloud, []),
                capture_output=True,
                text=True,
                check=False,
            )
            assert tpl_res.returncode == 0, tpl_res.stderr
            docs = [d for d in yaml.safe_load_all(tpl_res.stdout) if isinstance(d, dict)]
            _assert_consolidated_cilium_mtls_l7_policy(
                docs,
                principals,
                f"values-{cloud}.yaml",
            )

    # 4. ArgoCD AppProject: permite sync de cilium.io/CiliumNetworkPolicy no namespace alvo
    app_project = yaml.safe_load(ARGOCD_APP_PROJECT.read_text(encoding="utf-8"))
    ns_whitelist = {
        (item.get("group"), item.get("kind"))
        for item in app_project.get("spec", {}).get("namespaceResourceWhitelist", [])
    }
    assert ("cilium.io", "CiliumNetworkPolicy") in ns_whitelist, (
        "ops/multicloud/gitops/projects/arkhe.yaml.example deve autorizar "
        "{ group: cilium.io, kind: CiliumNetworkPolicy } em spec.namespaceResourceWhitelist."
    )


def test_terraform_sg_nsg_attachment_and_prod_mesh_enabled() -> None:
    """Ponto de entrada direto para pytest."""
    _verify_terraform_sg_nsg_attachment_and_prod_mesh_enabled()


class NetworkZeroTrustMeshTests(unittest.TestCase):
    def test_cilium_l7_and_encryption_contract(self) -> None:
        _verify_cilium_l7_and_encryption_contract()

    def test_terraform_sg_nsg_attachment_and_prod_mesh_enabled(self) -> None:
        _verify_terraform_sg_nsg_attachment_and_prod_mesh_enabled()

    def test_helm_omits_cilium_network_policy_by_default(self) -> None:
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        for cloud in ("aws", "azure"):
            res = subprocess.run(
                _helm_cmd(
                    "template",
                    cloud,
                    ["--set", "ciliumL7.enabled=false", "--set", "serviceMesh.enabled=false"],
                ),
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
                f"CiliumNetworkPolicy não deve ser renderizado quando ciliumL7.enabled=false ({cloud}).",
            )

    def test_helm_renders_cilium_l7_and_enforces_fail_closed_guards(self) -> None:
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        for cloud in ("aws", "azure"):
            enable_args = [
                "--set",
                "serviceMesh.enabled=false",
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

    def test_mtls_strict_and_l7_authz_fail_closed(self) -> None:
        # 1. Contrato de schema (`values.schema.json`) deve exigir mTLS STRICT por padrão
        #    e exigir escape explícito `allowUnsafePermissive: true` para PERMISSIVE.
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        mesh_schema = schema["properties"].get("serviceMesh")
        self.assertIsInstance(
            mesh_schema,
            dict,
            "values.schema.json deve declarar o bloco `serviceMesh`.",
        )
        props = mesh_schema["properties"]
        self.assertEqual(props["provider"]["enum"], ["istio", "cilium", "linkerd"])
        self.assertEqual(props["mtlsMode"]["enum"], ["STRICT", "PERMISSIVE"])
        self.assertIn("allowedPrincipals", props)
        self.assertIn("allowUnsafePermissive", props)

        all_of = mesh_schema.get("allOf") or []
        self.assertTrue(
            any(
                clause.get("if", {}).get("properties", {}).get("mtlsMode", {}).get("const")
                == "PERMISSIVE"
                and clause.get("then", {})
                .get("properties", {})
                .get("allowUnsafePermissive", {})
                .get("const")
                is True
                for clause in all_of
            ),
            "values.schema.json deve bloquear mtlsMode=PERMISSIVE sem allowUnsafePermissive=true.",
        )

        # 2. Defaults em `values.yaml` devem manter mtlsMode=STRICT e allowUnsafePermissive=false.
        values = yaml.safe_load(VALUES_PATH.read_text(encoding="utf-8"))
        sm_defaults = values.get("serviceMesh")
        self.assertIsInstance(sm_defaults, dict)
        self.assertEqual(sm_defaults["enabled"], False)
        self.assertEqual(sm_defaults["provider"], "istio")
        self.assertEqual(sm_defaults["mtlsMode"], "STRICT")
        self.assertEqual(sm_defaults["allowUnsafePermissive"], False)
        self.assertEqual(sm_defaults["allowedPrincipals"], [])

        # 3. Template `templates/service-mesh-mtls.yaml` deve existir, impor fail-closed
        #    e complementar `templates/network-policy.yaml` sem duplicar `kind: NetworkPolicy`.
        self.assertTrue(
            MESH_TEMPLATE.is_file(),
            "Template obrigatório templates/service-mesh-mtls.yaml ausente.",
        )
        self.assertTrue(NETPOL_TEMPLATE.is_file())
        tpl_text = MESH_TEMPLATE.read_text(encoding="utf-8")
        self.assertIn("kind: PeerAuthentication", tpl_text)
        self.assertIn("kind: AuthorizationPolicy", tpl_text)
        self.assertIn("kind: CiliumNetworkPolicy", tpl_text)
        self.assertIn("kind: MeshTLSAuthentication", tpl_text)
        self.assertIn(
            "serviceMesh.mtlsMode=PERMISSIVE requires explicit serviceMesh.allowUnsafePermissive=true",
            tpl_text,
        )
        self.assertNotIn(
            "kind: NetworkPolicy",
            tpl_text,
            "service-mesh-mtls.yaml não deve duplicar NetworkPolicy L3/L4 de network-policy.yaml.",
        )

        # 4. Workflow `multicloud-validate.yml` deve conter cobertura fail-closed de serviceMesh.
        wf_text = WORKFLOW_PATH.read_text(encoding="utf-8")
        self.assertIn("serviceMesh.enabled=true", wf_text)
        self.assertIn("kind: PeerAuthentication", wf_text)
        self.assertIn("serviceMesh.mtlsMode=PERMISSIVE", wf_text)

        # 5. Renderização real via Helm (quando binário `helm` estiver instalado).
        helm = shutil.which("helm")
        if not helm:
            return

        # 5a. AWS e Azure com `serviceMesh.enabled=true` (Istio STRICT + default-deny + allow-explicit)
        principal = "cluster.local/ns/arkhe-edge/sa/envoy-gateway"
        istio_args = [
            "--set",
            "serviceMesh.enabled=true",
            "--set",
            "serviceMesh.provider=istio",
            "--set",
            "serviceMesh.mtlsMode=STRICT",
            "--set",
            f"serviceMesh.allowedPrincipals[0]={principal}",
        ]
        for cloud in ("aws", "azure"):
            lint_res = subprocess.run(
                _helm_cmd("lint", cloud, istio_args),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(lint_res.returncode, 0, lint_res.stderr)

            tpl_res = subprocess.run(
                _helm_cmd("template", cloud, istio_args),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)
            docs = [d for d in yaml.safe_load_all(tpl_res.stdout) if isinstance(d, dict)]

            # NetworkPolicy L3/L4 continua presente (complementaridade)
            self.assertTrue(any(d.get("kind") == "NetworkPolicy" for d in docs))

            # PeerAuthentication STRICT
            peer_auths = [d for d in docs if d.get("kind") == "PeerAuthentication"]
            self.assertEqual(len(peer_auths), 1)
            self.assertEqual(peer_auths[0]["apiVersion"], "security.istio.io/v1")
            self.assertEqual(peer_auths[0]["spec"]["mtls"]["mode"], "STRICT")

            # AuthorizationPolicy default-deny + allow-explicit por SPIFFE/ServiceAccount
            authz_policies = [d for d in docs if d.get("kind") == "AuthorizationPolicy"]
            self.assertEqual(len(authz_policies), 2)
            default_deny = next(
                p for p in authz_policies if p["metadata"]["name"].endswith("-l7-default-deny")
            )
            self.assertNotIn("rules", default_deny["spec"])

            allow_explicit = next(
                p for p in authz_policies if p["metadata"]["name"].endswith("-l7-allow-explicit")
            )
            self.assertEqual(allow_explicit["spec"]["action"], "ALLOW")
            principals = allow_explicit["spec"]["rules"][0]["from"][0]["source"]["principals"]
            self.assertEqual(principals, [principal])

        # 5b. Provedores alternativos declarados no contrato: cilium e linkerd
        for provider, expected_kind in (
            ("cilium", "CiliumNetworkPolicy"),
            ("linkerd", "MeshTLSAuthentication"),
        ):
            alt_args = [
                "--set",
                "serviceMesh.enabled=true",
                "--set",
                f"serviceMesh.provider={provider}",
                "--set",
                "serviceMesh.mtlsMode=STRICT",
                "--set",
                f"serviceMesh.allowedPrincipals[0]=spiffe://{principal}",
            ]
            alt_res = subprocess.run(
                _helm_cmd("template", "aws", alt_args),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(alt_res.returncode, 0, alt_res.stderr)
            docs = [d for d in yaml.safe_load_all(alt_res.stdout) if isinstance(d, dict)]
            self.assertTrue(
                any(d.get("kind") == expected_kind for d in docs),
                f"Provedor {provider} deveria renderizar {expected_kind}.",
            )

        # 5c. Teste negativo: `mtlsMode=PERMISSIVE` sem `allowUnsafePermissive=true` DEVE falhar
        permissive_denied = subprocess.run(
            _helm_cmd(
                "template",
                "aws",
                [
                    "--set",
                    "serviceMesh.enabled=true",
                    "--set",
                    "serviceMesh.mtlsMode=PERMISSIVE",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(
            permissive_denied.returncode,
            0,
            "helm template aceitou indevidamente serviceMesh.mtlsMode=PERMISSIVE sem escape explícito",
        )

        # 5d. Teste negativo: wildcard em `allowedPrincipals` DEVE falhar
        wildcard_denied = subprocess.run(
            _helm_cmd(
                "template",
                "azure",
                [
                    "--set",
                    "serviceMesh.enabled=true",
                    "--set",
                    "serviceMesh.allowedPrincipals[0]=cluster.local/ns/default/sa/*",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(
            wildcard_denied.returncode,
            0,
            "helm template aceitou indevidamente wildcard em serviceMesh.allowedPrincipals",
        )

        # 5e. Escape explícito `allowUnsafePermissive=true` é aceito quando auditado
        permissive_escaped = subprocess.run(
            _helm_cmd(
                "template",
                "aws",
                [
                    "--set",
                    "serviceMesh.enabled=true",
                    "--set",
                    "serviceMesh.provider=istio",
                    "--set",
                    "serviceMesh.mtlsMode=PERMISSIVE",
                    "--set",
                    "serviceMesh.allowUnsafePermissive=true",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(permissive_escaped.returncode, 0, permissive_escaped.stderr)
        self.assertIn("mode: PERMISSIVE", permissive_escaped.stdout)

    def test_terraform_vpc_vnet_segmentation_and_flow_logs(self) -> None:
        dev_tf = DEV_MAIN_TF.read_text(encoding="utf-8")
        aws_tf = AWS_EKS_MAIN_TF.read_text(encoding="utf-8")
        azure_tf = AZURE_AKS_MAIN_TF.read_text(encoding="utf-8")

        # 1. Variáveis e outputs obrigatórios de segmentação nos módulos AWS EKS e Azure AKS
        for name, text in (("aws-eks", aws_tf), ("azure-aks", azure_tf)):
            for var_name in (
                "public_subnet_cidrs",
                "private_subnet_cidrs",
                "data_subnet_cidrs",
                "enable_flow_logs",
            ):
                self.assertRegex(
                    text,
                    re.compile(rf'variable\s+"{var_name}"\s*\{{'),
                    f"Módulo {name} deve declarar variable {var_name}.",
                )
            self.assertIn(
                "validation {",
                text,
                f"Módulo {name} deve conter blocos validation para CIDRs RFC1918 não sobrepostos.",
            )
            self.assertIn("RFC1918", text, f"Módulo {name} deve validar CIDRs RFC1918.")
            self.assertIn(
                "não podem se sobrepor",
                text,
                f"Módulo {name} deve validar não sobreposição entre sub-redes.",
            )
            self.assertRegex(
                text,
                re.compile(r'output\s+"network_segmentation"\s*\{'),
                f"Módulo {name} deve expor output network_segmentation.",
            )

        # 2. Recursos concretos de SG/NSG inter-planos e Flow Logs
        self.assertIn('resource "aws_security_group" "workload_plane"', aws_tf)
        self.assertIn('resource "aws_security_group" "data_plane"', aws_tf)
        self.assertIn('resource "aws_flow_log" "this"', aws_tf)
        self.assertIn('resource "aws_cloudwatch_log_group" "vpc_flow_logs"', aws_tf)

        self.assertIn('resource "azurerm_network_security_group" "workload_plane"', azure_tf)
        self.assertIn('resource "azurerm_network_security_group" "data_plane"', azure_tf)
        self.assertIn('resource "azurerm_network_watcher_flow_log" "workload_plane"', azure_tf)
        self.assertIn('resource "azurerm_network_watcher_flow_log" "data_plane"', azure_tf)
        self.assertNotIn(
            'var.flow_logs_storage_account_id != ""',
            azure_tf,
            "azure-aks/main.tf não pode manter guarda fail-open var.flow_logs_storage_account_id != '' no count.",
        )
        self.assertIn("precondition {", azure_tf)
        self.assertIn("workload_flow_log_id", azure_tf)
        self.assertIn("data_flow_log_id", azure_tf)
        self.assertIn("AllowWorkloadToDataPgBouncer", azure_tf)
        self.assertIn("DenyPublicToData", azure_tf)
        self.assertIn("DenyInternetOutbound", azure_tf)

        # 3. Ambiente `dev` deve validar e propagar segmentação explícita VPC/VNet (não apenas IDs opacos)
        for dev_var in (
            "aws_public_subnet_cidrs",
            "aws_private_subnet_cidrs",
            "aws_data_subnet_cidrs",
            "aws_enable_flow_logs",
            "azure_public_subnet_cidrs",
            "azure_private_subnet_cidrs",
            "azure_data_subnet_cidrs",
            "azure_enable_flow_logs",
        ):
            self.assertRegex(
                dev_tf,
                re.compile(rf'variable\s+"{dev_var}"\s*\{{'),
                f"environments/dev/main.tf deve declarar variable {dev_var}.",
            )
        self.assertIn("RFC1918", dev_tf)
        self.assertIn("não podem se sobrepor", dev_tf)
        self.assertIn('output "eks_network_segmentation"', dev_tf)
        self.assertIn('output "aks_network_segmentation"', dev_tf)

        # 4. Auditoria Cloud Security & SOC (IAM least-privilege + SG/NSG sem exposição pública)
        soc_findings = soc.audit_terraform_iam_and_sg(INFRA_DIR, base=ROOT)
        self.assertEqual(
            soc_findings,
            [],
            f"Novos recursos Terraform violaram auditoria IAM/SG/NSG: {soc_findings}",
        )

        # 5. Formatação e validação Terraform quando `terraform` estiver disponível
        terraform = shutil.which("terraform")
        if not terraform:
            return
        fmt_res = subprocess.run(
            [terraform, "fmt", "-recursive", "-check", str(INFRA_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            fmt_res.returncode,
            0,
            f"terraform fmt falhou:\n{fmt_res.stdout}\n{fmt_res.stderr}",
        )
        if (INFRA_DIR / "environments/dev/.terraform").is_dir():
            val_res = subprocess.run(
                [terraform, f"-chdir={INFRA_DIR / 'environments/dev'}", "validate"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                val_res.returncode,
                0,
                f"terraform validate falhou:\n{val_res.stdout}\n{val_res.stderr}",
            )

    def test_azure_aks_flow_logs_fail_closed_contract(self) -> None:
        azure_tf = AZURE_AKS_MAIN_TF.read_text(encoding="utf-8")
        dev_tf = DEV_MAIN_TF.read_text(encoding="utf-8")
        tf_rego = TERRAFORM_REGO.read_text(encoding="utf-8")

        # (a) Ausência da guarda fail-open no count e presença de count = var.enable_flow_logs ? 1 : 0
        #     + (b) lifecycle.precondition obrigatória nos dois recursos azurerm_network_watcher_flow_log
        self.assertNotIn(
            'var.flow_logs_storage_account_id != ""',
            azure_tf,
            "azure-aks/main.tf não pode condicionar silenciosamente count a flow_logs_storage_account_id != ''.",
        )
        for resource_name in ("workload_plane", "data_plane"):
            fl_match = re.search(
                rf'resource\s+"azurerm_network_watcher_flow_log"\s+"{resource_name}"\s*\{{(?P<body>.*?)\n\}}',
                azure_tf,
                flags=re.DOTALL,
            )
            self.assertIsNotNone(
                fl_match,
                f"azure-aks/main.tf deve declarar azurerm_network_watcher_flow_log.{resource_name}.",
            )
            fl_body = fl_match.group("body")
            self.assertRegex(
                fl_body,
                r"count\s*=\s*var\.enable_flow_logs\s*\?\s*1\s*:\s*0",
                f"azurerm_network_watcher_flow_log.{resource_name} deve usar count = var.enable_flow_logs ? 1 : 0.",
            )
            self.assertNotRegex(
                fl_body,
                r"count\s*=[^\n]*flow_logs_storage_account_id",
                f"azurerm_network_watcher_flow_log.{resource_name} não pode referenciar flow_logs_storage_account_id em count.",
            )
            self.assertRegex(
                fl_body,
                r"lifecycle\s*\{[^}]*precondition\s*\{[^}]*length\(trimspace\(var\.flow_logs_storage_account_id\)\)\s*>\s*0",
                f"azurerm_network_watcher_flow_log.{resource_name} deve declarar lifecycle.precondition validando flow_logs_storage_account_id.",
            )

        # Validação de formato ARM fechado (sem placeholders) em azure-aks e environments/dev
        arm_regex_token = (
            r"^/subscriptions/[^/]+/resourceGroups/[^/]+/providers/"
            r"Microsoft\\.Storage/storageAccounts/[a-z0-9]{3,24}$"
        )
        aks_var_match = re.search(
            r'variable\s+"flow_logs_storage_account_id"\s*\{(?P<body>.*?)\n\}',
            azure_tf,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(aks_var_match)
        self.assertIn("validation {", aks_var_match.group("body"))
        self.assertIn(arm_regex_token, aks_var_match.group("body"))

        dev_var_match = re.search(
            r'variable\s+"azure_flow_logs_storage_account_id"\s*\{(?P<body>.*?)\n\}',
            dev_tf,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(dev_var_match)
        dev_var_body = dev_var_match.group("body")
        self.assertNotRegex(
            dev_var_body,
            r'default\s*=\s*""',
            "environments/dev/main.tf não pode manter default = '' silencioso em azure_flow_logs_storage_account_id.",
        )
        self.assertIn("validation {", dev_var_body)
        self.assertIn("var.azure_enable_flow_logs", dev_var_body)
        self.assertIn(arm_regex_token, dev_var_body)

        # (c) output.enable_flow_logs e output.network_segmentation derivados dos recursos criados
        #     e expondo workload_flow_log_id e data_flow_log_id
        effective_expr = (
            "length(azurerm_network_watcher_flow_log.workload_plane) == 1 && "
            "length(azurerm_network_watcher_flow_log.data_plane) == 1"
        )
        enable_out_match = re.search(
            r'output\s+"enable_flow_logs"\s*\{(?P<body>.*?)\n\}',
            azure_tf,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(enable_out_match)
        self.assertIn(
            effective_expr,
            enable_out_match.group("body"),
            "output.enable_flow_logs deve derivar dos recursos azurerm_network_watcher_flow_log efetivamente criados.",
        )
        self.assertNotIn(
            "var.enable_flow_logs",
            enable_out_match.group("body"),
            "output.enable_flow_logs não pode apenas espelhar var.enable_flow_logs.",
        )

        seg_out_match = re.search(
            r'output\s+"network_segmentation"\s*\{(?P<body>.*?)\n\}',
            azure_tf,
            flags=re.DOTALL,
        )
        self.assertIsNotNone(seg_out_match)
        seg_body = seg_out_match.group("body")
        self.assertIn(effective_expr, seg_body)
        self.assertNotIn("enable_flow_logs            = var.enable_flow_logs", seg_body)
        self.assertRegex(
            seg_body,
            r"workload_flow_log_id\s*=\s*length\(azurerm_network_watcher_flow_log\.workload_plane\)\s*>\s*0",
            "output.network_segmentation deve expor workload_flow_log_id derivado do recurso criado.",
        )
        self.assertRegex(
            seg_body,
            r"data_flow_log_id\s*=\s*length\(azurerm_network_watcher_flow_log\.data_plane\)\s*>\s*0",
            "output.network_segmentation deve expor data_flow_log_id derivado do recurso criado.",
        )

        # (d) Regra OPA/Rego em terraform.rego bloqueando regressão fail-open e ausência de precondition
        self.assertIn("input.resource.azurerm_network_watcher_flow_log", tf_rego)
        self.assertIn("flow_logs_storage_account_id", tf_rego)
        self.assertIn("flow_log_has_storage_precondition", tf_rego)

        conftest_bin = shutil.which("conftest")
        if not conftest_bin:
            return

        # Positivo: módulos reais devem passar no Conftest
        pos_res = subprocess.run(
            [
                conftest_bin,
                "test",
                "-p",
                str(MULTICLOUD_POLICIES_DIR),
                "--namespace",
                "terraform",
                str(AZURE_AKS_MAIN_TF),
                str(DEV_MAIN_TF),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(
            pos_res.returncode,
            0,
            f"conftest test rejeitou módulos válidos:\n{pos_res.stdout}\n{pos_res.stderr}",
        )

        # Negativos: módulo sintético com guarda fail-open no count e módulo sem precondition devem ser rejeitados
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)

            fail_open_tf = tmp_path / "fail_open_flow_log.tf"
            fail_open_tf.write_text(
                "\n".join(
                    [
                        "locals {",
                        "  finops_tags = {",
                        '    cost_center = "arkhe-platform"',
                        '    environment = "dev"',
                        '    module      = "azure-aks"',
                        "  }",
                        "}",
                        'resource "azurerm_network_watcher_flow_log" "workload_plane" {',
                        '  count              = var.enable_flow_logs && var.flow_logs_storage_account_id != "" ? 1 : 0',
                        "  storage_account_id = var.flow_logs_storage_account_id",
                        "  tags               = local.finops_tags",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            bad_fail_open = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "terraform",
                    str(fail_open_tf),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                bad_fail_open.returncode,
                0,
                "conftest test aceitou indevidamente azurerm_network_watcher_flow_log com count fail-open.",
            )
            self.assertIn("azurerm_network_watcher_flow_log.workload_plane", bad_fail_open.stdout)

            no_precond_tf = tmp_path / "no_precondition_flow_log.tf"
            no_precond_tf.write_text(
                "\n".join(
                    [
                        "locals {",
                        "  finops_tags = {",
                        '    cost_center = "arkhe-platform"',
                        '    environment = "dev"',
                        '    module      = "azure-aks"',
                        "  }",
                        "}",
                        'resource "azurerm_network_watcher_flow_log" "data_plane" {',
                        "  count              = var.enable_flow_logs ? 1 : 0",
                        "  storage_account_id = var.flow_logs_storage_account_id",
                        "  tags               = local.finops_tags",
                        "}",
                        "",
                    ]
                ),
                encoding="utf-8",
                newline="\n",
            )
            bad_no_precond = subprocess.run(
                [
                    conftest_bin,
                    "test",
                    "-p",
                    str(MULTICLOUD_POLICIES_DIR),
                    "--namespace",
                    "terraform",
                    str(no_precond_tf),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                bad_no_precond.returncode,
                0,
                "conftest test aceitou indevidamente azurerm_network_watcher_flow_log sem lifecycle.precondition.",
            )
            self.assertIn("azurerm_network_watcher_flow_log.data_plane", bad_no_precond.stdout)

    def test_staging_overlays_enable_cilium_mtls_and_l7(self) -> None:
        helm = shutil.which("helm")
        for cloud in ("aws", "azure"):
            overlay_path = CHART / f"values-{cloud}-staging.yaml"
            with self.subTest(overlay=overlay_path.name):
                self.assertTrue(overlay_path.is_file(), f"Overlay ausente: {overlay_path}")
                raw = overlay_path.read_bytes()
                self.assertNotIn(b"\r\n", raw, f"{overlay_path.name} não deve conter CRLF")

                overlay = yaml.safe_load(raw.decode("utf-8"))
                sm = overlay.get("serviceMesh")
                self.assertIsInstance(
                    sm,
                    dict,
                    f"{overlay_path.name} deve declarar bloco serviceMesh em paridade com produção.",
                )
                self.assertIs(
                    sm.get("enabled"),
                    True,
                    f"{overlay_path.name} deve ativar serviceMesh.enabled: true.",
                )
                self.assertEqual(
                    sm.get("provider"),
                    "cilium",
                    f"{overlay_path.name} deve definir serviceMesh.provider: cilium.",
                )
                self.assertEqual(
                    sm.get("mtlsMode"),
                    "STRICT",
                    f"{overlay_path.name} deve exigir serviceMesh.mtlsMode: STRICT.",
                )
                principals = sm.get("allowedPrincipals")
                self.assertIsInstance(
                    principals,
                    list,
                    f"{overlay_path.name} deve declarar serviceMesh.allowedPrincipals como lista.",
                )
                self.assertGreaterEqual(
                    len(principals),
                    1,
                    f"{overlay_path.name} deve declarar ao menos 1 principal SPIFFE concreto.",
                )
                for principal in principals:
                    self.assertTrue(
                        isinstance(principal, str) and SPIFFE_PRINCIPAL_RE.match(principal),
                        f"{overlay_path.name} contém principal SPIFFE inválido em serviceMesh.allowedPrincipals: {principal!r}",
                    )

                cilium = overlay.get("ciliumL7")
                self.assertIsInstance(
                    cilium,
                    dict,
                    f"{overlay_path.name} deve declarar bloco ciliumL7 em paridade com produção.",
                )
                self.assertIs(
                    cilium.get("enabled"),
                    True,
                    f"{overlay_path.name} deve ativar ciliumL7.enabled: true.",
                )

                if helm:
                    tpl_res = subprocess.run(
                        [
                            helm,
                            "template",
                            "arkhe-ask",
                            str(CHART),
                            "-f",
                            str(overlay_path),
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
                    self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)
                    docs = [d for d in yaml.safe_load_all(tpl_res.stdout) if isinstance(d, dict)]
                    _assert_consolidated_cilium_mtls_l7_policy(
                        docs,
                        principals,
                        overlay_path.name,
                    )

    def test_cilium_mtls_and_l7_unified_and_allowed_methods_paths(self) -> None:
        # 1. Contrato estático dos templates Cilium (falha mesmo sem binário helm):
        #    - service-mesh-mtls.yaml deve suprimir <release>-mesh-mtls quando ciliumL7.enabled=true
        #      e refletir allowedMethods/allowedPaths em rules.http quando ciliumL7.enabled=false.
        #    - cilium-network-policy.yaml deve compor authentication.mode=required + serviceaccount
        #      SPIFFE dentro da mesma regra ingress que contém toPorts[*].rules.http.
        mesh_tpl = MESH_TEMPLATE.read_text(encoding="utf-8")
        cilium_tpl = CILIUM_TEMPLATE_PATH.read_text(encoding="utf-8")
        self.assertIn(
            "ciliumL7",
            mesh_tpl,
            "service-mesh-mtls.yaml deve verificar ciliumL7.enabled para evitar CiliumNetworkPolicy duplicada.",
        )
        self.assertIn(
            "http:",
            mesh_tpl,
            "service-mesh-mtls.yaml deve renderizar rules.http no branch Cilium para allowedMethods/allowedPaths.",
        )
        self.assertIn(
            "io.cilium.k8s.policy.serviceaccount",
            cilium_tpl,
            "cilium-network-policy.yaml deve injetar io.cilium.k8s.policy.serviceaccount quando serviceMesh Cilium estiver ativo.",
        )
        self.assertIn(
            "authentication:",
            cilium_tpl,
            "cilium-network-policy.yaml deve injetar authentication.mode=required quando serviceMesh Cilium STRICT estiver ativo.",
        )

        helm = shutil.which("helm")
        if not helm:
            return

        # 2. Composição simultânea (serviceMesh Cilium STRICT + ciliumL7) com múltiplos principals + egress FQDN
        principals = [
            "spiffe://cluster.local/ns/ingress-nginx/sa/ingress-nginx",
            "spiffe://cluster.local/ns/arkhe-edge/sa/envoy-gateway",
        ]
        unified_args = [
            "--set",
            "serviceMesh.enabled=true",
            "--set",
            "serviceMesh.provider=cilium",
            "--set",
            "serviceMesh.mtlsMode=STRICT",
            "--set",
            f"serviceMesh.allowedPrincipals[0]={principals[0]}",
            "--set",
            f"serviceMesh.allowedPrincipals[1]={principals[1]}",
            "--set",
            "ciliumL7.enabled=true",
            "--set",
            "ciliumL7.egress.toFQDNs[0].matchName=api.arkhe.internal",
            "--set",
            "ciliumL7.egress.toFQDNs[0].port=443",
        ]
        tpl_res = subprocess.run(
            _helm_cmd("template", "aws", unified_args),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(tpl_res.returncode, 0, tpl_res.stderr)
        docs = [d for d in yaml.safe_load_all(tpl_res.stdout) if isinstance(d, dict)]
        cnp = _assert_consolidated_cilium_mtls_l7_policy(
            docs,
            principals,
            "cilium-unified-multi-principal",
        )
        fqdn_rules = [e for e in cnp["spec"]["egress"] if "toFQDNs" in e]
        self.assertEqual(len(fqdn_rules), 1)
        self.assertEqual(fqdn_rules[0]["toFQDNs"][0]["matchName"], "api.arkhe.internal")

        # 3. Fail-closed: serviceMesh Cilium STRICT + ciliumL7 com allowedPrincipals vazio -> ingress: []
        empty_principals_res = subprocess.run(
            _helm_cmd(
                "template",
                "aws",
                [
                    "--set",
                    "serviceMesh.enabled=true",
                    "--set",
                    "serviceMesh.provider=cilium",
                    "--set",
                    "serviceMesh.mtlsMode=STRICT",
                    "--set-json",
                    "serviceMesh.allowedPrincipals=[]",
                    "--set",
                    "ciliumL7.enabled=true",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(empty_principals_res.returncode, 0, empty_principals_res.stderr)
        empty_docs = [
            d for d in yaml.safe_load_all(empty_principals_res.stdout) if isinstance(d, dict)
        ]
        _assert_consolidated_cilium_mtls_l7_policy(
            empty_docs,
            [],
            "cilium-unified-empty-principals",
        )

        # 4. Branch Cilium de service-mesh-mtls.yaml (ciliumL7.enabled=false) respeita allowedMethods e allowedPaths
        for case_name, extra_sets, expected_http in (
            (
                "methods-and-paths",
                [
                    "--set",
                    "serviceMesh.allowedMethods[0]=GET",
                    "--set",
                    "serviceMesh.allowedMethods[1]=POST",
                    "--set",
                    "serviceMesh.allowedPaths[0]=/healthz",
                    "--set",
                    "serviceMesh.allowedPaths[1]=/v1/ask",
                ],
                [
                    {"method": "GET", "path": "/healthz"},
                    {"method": "GET", "path": "/v1/ask"},
                    {"method": "POST", "path": "/healthz"},
                    {"method": "POST", "path": "/v1/ask"},
                ],
            ),
            (
                "methods-only",
                ["--set", "serviceMesh.allowedMethods[0]=GET"],
                [{"method": "GET"}],
            ),
            (
                "paths-only",
                ["--set", "serviceMesh.allowedPaths[0]=/readyz"],
                [{"path": "/readyz"}],
            ),
        ):
            with self.subTest(cilium_mesh_l7_case=case_name):
                mesh_only_res = subprocess.run(
                    _helm_cmd(
                        "template",
                        "aws",
                        [
                            "--set",
                            "ciliumL7.enabled=false",
                            "--set",
                            "serviceMesh.enabled=true",
                            "--set",
                            "serviceMesh.provider=cilium",
                            "--set",
                            "serviceMesh.mtlsMode=STRICT",
                            "--set",
                            "serviceMesh.allowedPrincipals[0]=spiffe://cluster.local/ns/arkhe-edge/sa/envoy-gateway",
                            *extra_sets,
                        ],
                    ),
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(mesh_only_res.returncode, 0, mesh_only_res.stderr)
                mesh_docs = [
                    d for d in yaml.safe_load_all(mesh_only_res.stdout) if isinstance(d, dict)
                ]
                cnps = [d for d in mesh_docs if d.get("kind") == "CiliumNetworkPolicy"]
                self.assertEqual(len(cnps), 1)
                ingress_rule = cnps[0]["spec"]["ingress"][0]
                self.assertEqual(ingress_rule["authentication"]["mode"], "required")
                self.assertEqual(
                    ingress_rule["fromEndpoints"][0]["matchLabels"],
                    {
                        "io.kubernetes.pod.namespace": "arkhe-edge",
                        "io.cilium.k8s.policy.serviceaccount": "envoy-gateway",
                    },
                )
                self.assertEqual(
                    ingress_rule["toPorts"][0].get("rules", {}).get("http"),
                    expected_http,
                )

    def test_argocd_staging_overlay_and_edge_tls_timeouts(self) -> None:
        # 1. ArgoCD ApplicationSet data-plane.yaml deve selecionar overlay staging quando
        #    arkhe.io/environment == "staging" e manter fallback values-<cloud>.yaml para prod/outros.
        self.assertTrue(
            ARGOCD_DATA_PLANE_APPSET.is_file(),
            f"ApplicationSet ausente: {ARGOCD_DATA_PLANE_APPSET}",
        )
        appset_raw = ARGOCD_DATA_PLANE_APPSET.read_bytes()
        self.assertNotIn(b"\r\n", appset_raw, "data-plane.yaml não deve conter CRLF.")
        appset = yaml.safe_load(appset_raw.decode("utf-8"))
        value_files = (
            appset.get("spec", {})
            .get("template", {})
            .get("spec", {})
            .get("source", {})
            .get("helm", {})
            .get("valueFiles", [])
        )
        self.assertIsInstance(value_files, list)
        self.assertIn("values.yaml", value_files)
        dynamic_entries = [vf for vf in value_files if isinstance(vf, str) and vf != "values.yaml"]
        self.assertEqual(
            len(dynamic_entries),
            2,
            f"data-plane.yaml deve empilhar base por nuvem + overlay condicional em valueFiles, obtido: {value_files!r}",
        )
        cloud_base_expr, overlay_expr = dynamic_entries
        self.assertEqual(
            cloud_base_expr,
            'values-{{ index .metadata.labels "arkhe.io/cloud" }}.yaml',
            "data-plane.yaml deve manter values-<cloud>.yaml como camada base antes do overlay de staging.",
        )
        self.assertIn(
            "arkhe.io/environment",
            overlay_expr,
            "data-plane.yaml deve inspecionar o label arkhe.io/environment em valueFiles.",
        )
        self.assertIn(
            '"staging"',
            overlay_expr,
            "data-plane.yaml deve selecionar overlay dedicado quando arkhe.io/environment == 'staging'.",
        )
        self.assertIn(
            "-staging.yaml",
            overlay_expr,
            "data-plane.yaml deve referenciar values-<cloud>-staging.yaml para staging.",
        )
        self.assertIn(
            "values-%s.yaml",
            overlay_expr,
            "data-plane.yaml deve manter fallback values-<cloud>.yaml para prod/outros ambientes.",
        )

        # 2. Hardening de borda TLS 1.3, HSTS com includeSubDomains e timeouts de transporte no Caddyfile.
        self.assertTrue(
            ENTERPRISE_CADDYFILE.is_file(),
            f"Caddyfile ausente: {ENTERPRISE_CADDYFILE}",
        )
        caddy_raw = ENTERPRISE_CADDYFILE.read_bytes()
        self.assertNotIn(b"\r\n", caddy_raw, "ops/enterprise/Caddyfile não deve conter CRLF.")
        caddy = caddy_raw.decode("utf-8")
        self.assertRegex(
            caddy,
            re.compile(
                r"tls\s+\{\$ARKHE_TLS_EMAIL\}\s*\{[^}]*protocols\s+tls1\.3[^}]*\}", re.DOTALL
            ),
            "ops/enterprise/Caddyfile deve restringir tls {$ARKHE_TLS_EMAIL} a protocols tls1.3.",
        )
        self.assertIn(
            'Strict-Transport-Security "max-age=63072000; includeSubDomains"',
            caddy,
            "ops/enterprise/Caddyfile deve impor HSTS max-age=63072000; includeSubDomains.",
        )
        self.assertRegex(
            caddy,
            re.compile(
                r"transport\s+http\s*\{[^}]*dial_timeout\s+5s[^}]*response_header_timeout\s+15s[^}]*\}",
                re.DOTALL,
            ),
            "ops/enterprise/Caddyfile deve declarar transport http com dial_timeout 5s e response_header_timeout 15s.",
        )

        # 3. Hardening de borda no Ingress NGINX (TLS 1.3 + timeouts e retry upstream).
        self.assertTrue(
            CLOUD_INGRESS_TLS_WAF.is_file(),
            f"Ingress ausente: {CLOUD_INGRESS_TLS_WAF}",
        )
        ingress = yaml.safe_load(CLOUD_INGRESS_TLS_WAF.read_text(encoding="utf-8"))
        annotations = ingress.get("metadata", {}).get("annotations", {})
        self.assertEqual(annotations.get("nginx.ingress.kubernetes.io/ssl-protocols"), "TLSv1.3")
        self.assertEqual(annotations.get("nginx.ingress.kubernetes.io/proxy-connect-timeout"), "5")
        self.assertEqual(annotations.get("nginx.ingress.kubernetes.io/proxy-read-timeout"), "30")
        self.assertEqual(annotations.get("nginx.ingress.kubernetes.io/proxy-send-timeout"), "30")
        self.assertEqual(
            annotations.get("nginx.ingress.kubernetes.io/proxy-next-upstream"),
            "error timeout http_502 http_503",
        )

    def test_staging_admission_probe_rejects_duplicate_json_keys(self) -> None:
        test_staging_admission_probe_rejects_duplicate_json_keys()

    def test_cilium_host_quarantine_ccnp_contract_and_control_plane_preservation(self) -> None:
        test_cilium_host_quarantine_ccnp_contract_and_control_plane_preservation()


def test_staging_admission_probe_rejects_duplicate_json_keys() -> None:
    """staging_admission_probe rejeita ValidatingWebhookConfiguration com chave JSON duplicada ou NaN."""
    import staging_admission_probe  # noqa: PLC0415
    import strict_io  # noqa: PLC0415

    duplicate_webhook_json = (
        '{"webhooks": [{"name": "policy.sigstore.dev", '
        '"failurePolicy": "Ignore", "failurePolicy": "Fail"}]}'
    )
    nan_webhook_json = (
        '{"webhooks": [{"name": "policy.sigstore.dev", '
        '"failurePolicy": "Fail", "timeoutSeconds": NaN}]}'
    )

    def _dup_runner(_args: list[str], _stdin: str | None = None) -> tuple[int, str, str]:
        return 0, duplicate_webhook_json, ""

    def _nan_runner(_args: list[str], _stdin: str | None = None) -> tuple[int, str, str]:
        return 0, nan_webhook_json, ""

    try:
        staging_admission_probe.check_policy_controller_fail_closed(
            "policy.sigstore.dev",
            runner=_dup_runner,
        )
    except strict_io.StrictDuplicateKeyError:
        pass
    else:
        raise AssertionError(
            "check_policy_controller_fail_closed deveria rejeitar chave JSON duplicada em ValidatingWebhookConfiguration."
        )

    try:
        staging_admission_probe.check_policy_controller_fail_closed(
            "policy.sigstore.dev",
            runner=_nan_runner,
        )
    except strict_io.StrictNonFiniteNumberError:
        pass
    else:
        raise AssertionError(
            "check_policy_controller_fail_closed deveria rejeitar NaN em ValidatingWebhookConfiguration."
        )


def test_cilium_host_quarantine_ccnp_contract_and_control_plane_preservation() -> None:
    """Valida template CiliumClusterwideNetworkPolicy de quarentena de host e preservação do plano de controle."""
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    cilium_props = schema["properties"]["ciliumL7"]["properties"]
    assert "hostQuarantine" in cilium_props, (
        "values.schema.json deve declarar ciliumL7.properties.hostQuarantine."
    )
    hq_schema = cilium_props["hostQuarantine"]
    assert hq_schema.get("additionalProperties") is False
    assert "quarantinedNodes" in hq_schema["properties"]
    assert "controlPlanePort" in hq_schema["properties"]

    values = yaml.safe_load(VALUES_PATH.read_text(encoding="utf-8"))
    hq_vals = values["ciliumL7"].get("hostQuarantine")
    assert isinstance(hq_vals, dict), "values.yaml deve declarar ciliumL7.hostQuarantine."
    assert hq_vals.get("enabled") is False, (
        "ciliumL7.hostQuarantine.enabled deve ser false por padrão."
    )
    assert hq_vals.get("quarantinedNodes") == []
    assert hq_vals.get("controlPlanePort") == 6443

    tpl = CILIUM_TEMPLATE_PATH.read_text(encoding="utf-8")
    for required_marker in (
        "kind: CiliumClusterwideNetworkPolicy",
        "host-quarantine-",
        "nodeSelector:",
        "kubernetes.io/hostname:",
        "ingress: []",
        "kube-apiserver",
        "arkhe.io/host-quarantine",
    ):
        assert required_marker in tpl, (
            f"templates/cilium-network-policy.yaml deve conter {required_marker!r} "
            "para quarentena de host fail-closed preservando plano de controle."
        )

    app_project = yaml.safe_load(ARGOCD_APP_PROJECT.read_text(encoding="utf-8"))
    cluster_whitelist = {
        (item.get("group"), item.get("kind"))
        for item in app_project.get("spec", {}).get("clusterResourceWhitelist", [])
    }
    assert ("cilium.io", "CiliumClusterwideNetworkPolicy") in cluster_whitelist, (
        "ops/multicloud/gitops/projects/arkhe.yaml.example deve autorizar "
        "{ group: cilium.io, kind: CiliumClusterwideNetworkPolicy } em spec.clusterResourceWhitelist."
    )

    helm = shutil.which("helm")
    if helm:
        res = subprocess.run(
            _helm_cmd(
                "template",
                "aws",
                [
                    "--set",
                    "ciliumL7.enabled=true",
                    "--set",
                    "ciliumL7.hostQuarantine.enabled=true",
                    "--set",
                    "ciliumL7.hostQuarantine.quarantinedNodes[0]=ip-10-0-12-45.ec2.internal",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr
        docs = [d for d in yaml.safe_load_all(res.stdout) if isinstance(d, dict)]
        ccnps = [d for d in docs if d.get("kind") == "CiliumClusterwideNetworkPolicy"]
        assert len(ccnps) == 1
        ccnp = ccnps[0]
        assert ccnp["apiVersion"] == "cilium.io/v2"
        assert ccnp["metadata"]["name"] == "host-quarantine-ip-10-0-12-45-ec2-internal"
        assert ccnp["spec"]["nodeSelector"] == {
            "matchLabels": {"kubernetes.io/hostname": "ip-10-0-12-45.ec2.internal"}
        }
        assert ccnp["spec"]["ingress"] == []
        assert any(
            "kube-apiserver" in (rule.get("toEntities") or []) for rule in ccnp["spec"]["egress"]
        )

        # Negativo fail-closed: hostQuarantine.enabled=true sem nós deve falhar
        empty_nodes = subprocess.run(
            _helm_cmd(
                "template",
                "aws",
                [
                    "--set",
                    "ciliumL7.enabled=true",
                    "--set",
                    "ciliumL7.hostQuarantine.enabled=true",
                ],
            ),
            capture_output=True,
            text=True,
            check=False,
        )
        assert empty_nodes.returncode != 0


if __name__ == "__main__":
    unittest.main()
