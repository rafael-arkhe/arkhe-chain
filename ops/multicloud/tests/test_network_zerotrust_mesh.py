"""Suíte de validação Zero-Trust de Rede: VPC/VNet Segmentation, Flow Logs e Service Mesh mTLS L7.

Compatível com `pytest` e `python -m unittest discover -s ops/multicloud/tests`.
Valida de forma fail-closed:
1. Contrato JSON Schema (`values.schema.json`), defaults (`values.yaml`) e template
   `templates/service-mesh-mtls.yaml` para mTLS `STRICT` e `AuthorizationPolicy` default-deny
   por `ServiceAccount`/SPIFFE (Istio, Cilium e Linkerd) complementando `network-policy.yaml`.
2. Segmentação explícita VPC (AWS) e VNet (Azure) em `ops/multicloud/infra/` (sub-redes
   pública, privada de workload e isolada de dados com validação RFC1918 não sobreposta,
   SG/NSG inter-planos e Flow Logs).
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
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

INFRA_DIR = ROOT / "ops/multicloud/infra"
DEV_MAIN_TF = INFRA_DIR / "environments/dev/main.tf"
AWS_EKS_MAIN_TF = INFRA_DIR / "modules/aws-eks/main.tf"
AZURE_AKS_MAIN_TF = INFRA_DIR / "modules/azure-aks/main.tf"
WORKFLOW_PATH = ROOT / ".github/workflows/multicloud-validate.yml"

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


class NetworkZeroTrustMeshTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
