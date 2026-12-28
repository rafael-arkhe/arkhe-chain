#!/usr/bin/env python3
"""Validador automatizado de Cloud Security & SOC (NetworkPolicy, Falco/SIEM, IAM e SG/NSG).

Audita de forma fail-closed:
1. Helm chart `ops/multicloud/charts/arkhe-service/`:
   - `NetworkPolicy` default-deny para `Ingress` e `Egress` habilitada por padrão;
   - escape somente via `networkPolicy.allowUnsafeDisable=true`;
   - ausência de CIDRs irrestritos (`0.0.0.0/0` ou `::/0`) sem exceção explícita;
   - renderização `helm template` quando o binário `helm` estiver disponível.
2. Manifestos Terraform em `ops/multicloud/infra/`:
   - least-privilege em políticas IAM (rejeita `Action: "*"` ou `Resource: "*"` em `Allow`);
   - Security Groups (AWS) e NSGs (Azure) (rejeita ingress `0.0.0.0/0`, `::/0`, `*` ou `Internet`
     em portas sensíveis/administrativas, permitindo apenas 80/443 em LB público);
   - postura privada de clusters EKS/AKS.
3. Stack Falco/SIEM, Prometheus, Alertmanager e Playbooks IR em `ops/`:
   - validade sintática e cobertura das 7 regras de detecção em runtime Falco;
   - alertas Prometheus correspondentes em `soc-security-rules.yml`, incluindo `runbook_url`
     apontando para seção existente em `ops/runbooks/ir-playbooks.md` e metas `mttd_target`/`mttr_target`;
   - wiring de `rule_files` e scrape `falco-exporter` em `prometheus.yml`;
   - rota dedicada `soc="true"` / `pager="oncall-soc"` e receivers `soc-webhook-*` em `alertmanager.yml`.
"""

from __future__ import annotations

import argparse
import ast
import dataclasses
import ipaddress
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from check_stride_threat_models import (  # noqa: E402, F401
    SECURITY_BOUNDARIES_MANIFEST_INVALID_JSON,
    SECURITY_BOUNDARIES_MANIFEST_MISSING,
    SECURITY_BOUNDARIES_MANIFEST_REL_PATH,
    SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID,
    load_security_boundaries_manifest,
)
from strict_io import (  # noqa: E402
    StrictParseError,
    strict_json_load_object,
    strict_yaml_safe_load,
    strict_yaml_safe_load_all,
)

try:
    import yaml  # type: ignore[import-untyped]
except ModuleNotFoundError:  # pragma: no cover - fallback when running markdown-only audits
    yaml = None

ROOT = Path(__file__).resolve().parents[3]
ALLOWLIST_MARKER = "soc-allowlist:"
DUMMY_DIGEST = "sha256:" + "a" * 64

PUBLIC_WEB_PORTS: frozenset[int] = frozenset({80, 443})
SENSITIVE_PORTS: frozenset[int] = frozenset(
    {
        22,  # SSH
        23,  # Telnet
        1433,  # MSSQL
        2379,  # etcd client
        2380,  # etcd peer
        3306,  # MySQL
        3389,  # RDP
        5432,  # PostgreSQL
        6379,  # Redis
        6443,  # Kubernetes API
        9090,  # Prometheus
        9093,  # Alertmanager
        9200,  # Elasticsearch
        10250,  # Kubelet
        11211,  # Memcached
        27017,  # MongoDB
    }
)

VALID_FALCO_PRIORITIES: frozenset[str] = frozenset(
    {
        "EMERGENCY",
        "ALERT",
        "CRITICAL",
        "ERROR",
        "WARNING",
        "NOTICE",
        "INFORMATIONAL",
        "DEBUG",
    }
)

REQUIRED_FALCO_RULES: tuple[str, ...] = (
    "Arkhe Terminal Shell in Container",
    "Arkhe Read Sensitive Secrets or Credentials",
    "Arkhe Write Below System Binary Dir",
    "Arkhe Unexpected Egress Connection",
    "Arkhe Container Privilege Escalation",
    "Arkhe Audit Log or Evidence Tampering",
    "Arkhe Cloud Metadata or K8s Discovery",
)

REQUIRED_INDICATOR_REMOVAL_ALERT = (
    "ArkheSocIndicatorRemovalDetected",
    "Arkhe Audit Log or Evidence Tampering",
)

REQUIRED_DISCOVERY_ALERT = (
    "ArkheSocFalcoDiscoveryDetected",
    "Arkhe Cloud Metadata or K8s Discovery",
)

REQUIRED_L10_SIDECAR_ALERTS: tuple[tuple[str, str], ...] = (
    ("ArkheSocL10QuarantineActive", "arkhe_jules_daemon_l10_quarantine_active"),
    ("ArkheSocSafetySidecarUnhealthy", "arkhe_safety_sidecar_health_ready"),
    ("ArkheSocSafetySidecarVetoSpike", "arkhe_safety_sidecar_decisions_total"),
)

REQUIRED_PB_IR_05_LOOPBACK_JOBS: tuple[str, ...] = (
    "arkhe-jules-daemon",
    "arkhe-jules-safety-sidecar",
)

REQUIRED_PB_IR_05_BLINDSPOT_ALERTS: tuple[tuple[str, str], ...] = (
    ("ArkheSocJulesDaemonDown", 'up{job="arkhe-jules-daemon"} == 0'),
    ("ArkheSocSafetySidecarDown", 'up{job="arkhe-jules-safety-sidecar"} == 0'),
)

REQUIRED_AI_COST_DOS_RAG_ALERTS: tuple[tuple[str, str], ...] = (
    ("ArkheSocAiCostHarvestingSpike", "arkhe_gateway_tenant_tokens_total"),
    ("ArkheSocAiDenialOfServiceSaturation", "arkhe_gateway_quota_rejections_total"),
    ("ArkheSocRagChaffPoisoningSpike", "arkhe_rag_chaff_rejections_total"),
)

REQUIRED_AI_EXFIL_RAG_SECURITY_ALERTS: tuple[tuple[str, str, str, str], ...] = (
    (
        "ArkheSocAiEgressDlpExfiltrationDetected",
        "arkhe_serving_egress_dlp_blocks_total",
        "ai-exfiltration",
        "critical",
    ),
    (
        "ArkheSocRagSecurityCollectionSpike",
        "arkhe_rag_security_rejections_total",
        "rag-collection-violation",
        "warning",
    ),
)

REQUIRED_AI_ATLAS_SCRAPE_JOBS: tuple[str, ...] = (
    "arkhe-serving-gateway",
    "arkhe-ask",
)

REQUIRED_AI_ATLAS_BLINDSPOT_ALERTS: tuple[tuple[str, str], ...] = (
    ("ArkheSocAiGatewayScrapeDown", 'up{job="arkhe-serving-gateway"} == 0'),
    ("ArkheSocArkheAskScrapeDown", 'up{job="arkhe-ask"} == 0'),
)

SOC_MITRE_ATLAS_TACTIC_MISSING = "SOC_MITRE_ATLAS_TACTIC_MISSING"
AM_SOC_INHIBIT_SUPPRESSION = "AM_SOC_INHIBIT_SUPPRESSION"
PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT = "PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT"
PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT = "PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT"
FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING = "FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING"
FALCO_PMATCH_GLOB_INVALID = "FALCO_PMATCH_GLOB_INVALID"
SOC_ENDPOINT_ISOLATION_SCRIPT_MISSING = "SOC_ENDPOINT_ISOLATION_SCRIPT_MISSING"
SOC_ENDPOINT_ISOLATION_ALERT_UNCOVERED = "SOC_ENDPOINT_ISOLATION_ALERT_UNCOVERED"
SOC_ENDPOINT_ISOLATION_PLAYBOOK_MISSING = "SOC_ENDPOINT_ISOLATION_PLAYBOOK_MISSING"
SOC_ENDPOINT_ISOLATION_CONTRACT_DRIFT = "SOC_ENDPOINT_ISOLATION_CONTRACT_DRIFT"
IR_QUARANTINE_SCRIPT_REL_PATH = "ops/multicloud/scripts/ir_quarantine_forensics.py"
REQUIRED_ENDPOINT_ISOLATION_ALERTS: tuple[str, ...] = (
    "ArkheSocFalcoPrivilegeEscalation",
    "ArkheSocFalcoSystemBinaryWrite",
    "ArkheSocFalcoExporterDown",
)
FALCO_REQUIRED_PATH_FIELDS: tuple[str, ...] = (
    "fs.path.name",
    "fs.path.source",
    "fs.path.target",
)

_INTERPOLATED_LABEL_RE = re.compile(r"\$labels\.([a-zA-Z_][a-zA-Z0-9_]*)")
_PROMQL_SERIES_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*"([^"]*)"')
_FALCO_PMATCH_RE = re.compile(r"\bpmatch\s*\(([^)]*)\)")
_FALCO_GLOB_CHARS: frozenset[str] = frozenset({"*", "?", "[", "]"})
_FALCO_SINGLE_PATH_SYSCALL_RE = re.compile(r"\b(?:unlink|unlinkat|truncate)\b")
_FALCO_RENAME_SYSCALL_RE = re.compile(r"\b(?:rename|renameat|renameat2)\b")

REQUIRED_MITRE_ATLAS_TACTICS: tuple[str, ...] = (
    "collection",
    "discovery",
    "defense_evasion",
    "exfiltration",
    "impact",
)

REQUIRED_MITRE_ATLAS_TACTIC_ALERTS: dict[str, tuple[str, ...]] = {
    "collection": ("ArkheSocRagSecurityCollectionSpike",),
    "discovery": ("ArkheSocFalcoDiscoveryDetected",),
    "defense_evasion": ("ArkheSocIndicatorRemovalDetected",),
    "exfiltration": ("ArkheSocAiEgressDlpExfiltrationDetected",),
    "impact": (
        "ArkheSocAiCostHarvestingSpike",
        "ArkheSocAiDenialOfServiceSaturation",
        "ArkheSocRagChaffPoisoningSpike",
        "ArkheSocL10QuarantineActive",
    ),
}

ZERO_TRUST_MATRIX_REL_PATH = "docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md"
SECURITY_MODEL_REL_PATH = "docs/SECURITY-MODEL.md"
PR_TEMPLATE_REL_PATH = ".github/PULL_REQUEST_TEMPLATE.md"
ZERO_TRUST_MATRIX_MTLS_DRIFT = "ZERO_TRUST_MATRIX_MTLS_DRIFT"
SECURITY_BOUNDARIES_MATRIX_LINK_MISSING = "SECURITY_BOUNDARIES_MATRIX_LINK_MISSING"

CHART_CLOUD_VALUES_REL_PATHS: tuple[str, ...] = (
    "ops/multicloud/charts/arkhe-service/values-aws.yaml",
    "ops/multicloud/charts/arkhe-service/values-azure.yaml",
)
_MARKDOWN_DECORATION_RE = re.compile(r"[*`]+")
ZERO_TRUST_MATRIX_STALE_MTLS_RE = re.compile(
    r"mtls[^\n]*n[ãa]o\s+implantad[ao][^\n]*chart",
    flags=re.IGNORECASE,
)

REQUIRED_ZERO_TRUST_BOUNDARIES: tuple[str, ...] = (
    "Ingress Edge",
    "Data Plane HTTP/API",
    "IPC/Unix Socket & MCP",
    "RAG & Cognition Boundary",
    "Evidence Plane & WormGraph",
    "P2P/Consensus & Signers",
    "On-Chain EVM/CosmWasm & Relayers",
)

REQUIRED_ZERO_TRUST_COLUMNS: tuple[str, ...] = (
    "Fronteira",
    "Identidade de Workload",
    "Custódia e Ciclo de Vida de Chaves",
    "Domínios Criptográficos PQC",
    "Estado Atual Comprovado",
    "Lacuna Aberta",
)

REQUIRED_ZERO_TRUST_REFERENCES: tuple[str, ...] = (
    "ExternalSecret",
    "FIPS 204",
    "KMS/HSM",
    "mTLS",
    "ContextPolicy::Strict",
    "fips-204-contexts-v1.md",
)

REQUIRED_PR_TEMPLATE_SECTION = "Revisão Arquitetural de Segurança"

REQUIRED_PR_TEMPLATE_ITEMS: tuple[tuple[str, str], ...] = (
    ("STRIDE", "impacto no Threat Model STRIDE"),
    ("Zero-Trust", "alteração de fronteira Zero-Trust"),
    ("PKI", "alteração de PKI/identidade"),
    ("KMS", "alteração de custódia KMS/HSM"),
    ("FIPS 204", "alteração de contexto FIPS 204"),
    ("Falco", "impacto em regras Falco"),
    ("Prometheus", "impacto em alertas Prometheus"),
    ("IR", "impacto em playbooks IR"),
    ("teste negativo", "teste negativo/consumidor que falha se o controle for removido"),
)


@dataclasses.dataclass(frozen=True)
class Finding:
    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


def _rel(path: Path, base: Path) -> str:
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def _check_extra_rules_for_wide_cidr(
    rules: Any, section: str, peer_key: str, rel_path: str
) -> list[Finding]:
    findings: list[Finding] = []
    if not isinstance(rules, list):
        return findings
    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue
        peers = rule.get(peer_key, [])
        if not isinstance(peers, list):
            continue
        for pidx, peer in enumerate(peers):
            if not isinstance(peer, dict):
                continue
            ip_block = peer.get("ipBlock")
            if not isinstance(ip_block, dict):
                continue
            cidr = str(ip_block.get("cidr", "")).strip()
            except_list = ip_block.get("except") or []
            if cidr in {"0.0.0.0/0", "::/0"} and not except_list:
                findings.append(
                    Finding(
                        code="NETPOL_UNRESTRICTED_CIDR",
                        path=rel_path,
                        message=(
                            f"networkPolicy.{section}.extraRules[{idx}].{peer_key}[{pidx}] "
                            f"permite CIDR irrestrito {cidr} sem cláusula `except`."
                        ),
                    )
                )
    return findings


def _audit_rendered_network_policies(chart_dir: Path, base: Path) -> list[Finding]:
    helm = shutil.which("helm")
    if not helm:
        return []

    findings: list[Finding] = []
    render_targets: list[tuple[str, list[str]]] = []
    for cloud in ("aws", "azure"):
        values_cloud = chart_dir / f"values-{cloud}.yaml"
        if not values_cloud.is_file():
            continue
        render_targets.append(
            (
                cloud,
                [
                    helm,
                    "template",
                    "arkhe-soc-audit",
                    str(chart_dir),
                    "-f",
                    str(values_cloud),
                    "--set",
                    "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
                    "--set",
                    f"image.digest={DUMMY_DIGEST}",
                    "--set",
                    "configSecret=arkhe-runtime",
                ],
            )
        )
    if not render_targets:
        render_targets.append(
            (
                "default",
                [helm, "template", "arkhe-soc-audit", str(chart_dir)],
            )
        )

    for profile, cmd in render_targets:
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0:
            findings.append(
                Finding(
                    code="NETPOL_HELM_RENDER_FAILED",
                    path=_rel(chart_dir, base),
                    message=f"helm template falhou para {profile}: {res.stderr.strip()}",
                )
            )
            continue

        try:
            docs = [
                d
                for d in strict_yaml_safe_load_all(
                    res.stdout, source=f"{_rel(chart_dir, base)} ({profile})"
                )
                if isinstance(d, dict)
            ]
        except StrictParseError as exc:
            findings.append(
                Finding(
                    code="NETPOL_HELM_RENDER_FAILED",
                    path=_rel(chart_dir, base),
                    message=f"YAML inválido renderizado pelo helm template ({profile}): {exc}",
                )
            )
            continue
        netpols = [d for d in docs if d.get("kind") == "NetworkPolicy"]
        if not netpols:
            findings.append(
                Finding(
                    code="NETPOL_RENDER_MISSING",
                    path=_rel(chart_dir, base),
                    message=f"helm template ({profile}) não renderizou nenhum NetworkPolicy.",
                )
            )
            continue

        has_default_deny = False
        for np in netpols:
            spec = np.get("spec") or {}
            policy_types = set(spec.get("policyTypes") or [])
            if (
                {"Ingress", "Egress"}.issubset(policy_types)
                and spec.get("ingress") == []
                and spec.get("egress") == []
            ):
                has_default_deny = True
            for direction, peer_key in (("ingress", "from"), ("egress", "to")):
                findings.extend(
                    _check_extra_rules_for_wide_cidr(
                        spec.get(direction),
                        direction,
                        peer_key,
                        f"{_rel(chart_dir, base)} ({profile})",
                    )
                )
        if not has_default_deny:
            findings.append(
                Finding(
                    code="NETPOL_RENDER_NO_DEFAULT_DENY",
                    path=_rel(chart_dir, base),
                    message=(
                        f"helm template ({profile}) não renderizou NetworkPolicy default-deny "
                        "(policyTypes=[Ingress, Egress], ingress=[], egress=[])."
                    ),
                )
            )
    return findings


def audit_network_policy(
    chart_dir: Path, *, base: Path = ROOT, run_helm: bool = True
) -> list[Finding]:
    """Audita NetworkPolicy default-deny em Helm charts Arkhe."""
    if yaml is None:
        raise RuntimeError("PyYAML é obrigatório para auditar NetworkPolicy do Helm chart.")
    findings: list[Finding] = []
    values_path = chart_dir / "values.yaml"
    schema_path = chart_dir / "values.schema.json"
    tpl_path = chart_dir / "templates/network-policy.yaml"

    if not values_path.is_file():
        return [Finding("NETPOL_VALUES_MISSING", _rel(values_path, base), "values.yaml ausente.")]

    try:
        values = strict_yaml_safe_load(values_path, source=_rel(values_path, base))
    except (OSError, StrictParseError) as exc:
        return [
            Finding(
                "NETPOL_VALUES_INVALID_YAML",
                _rel(values_path, base),
                f"YAML inválido em values.yaml: {exc}",
            )
        ]

    np_cfg = values.get("networkPolicy") if isinstance(values, dict) else None
    if not isinstance(np_cfg, dict):
        findings.append(
            Finding(
                "NETPOL_VALUES_MISSING_SECTION",
                _rel(values_path, base),
                "values.yaml deve definir a seção `networkPolicy`.",
            )
        )
    else:
        if np_cfg.get("enabled") is not True:
            findings.append(
                Finding(
                    "NETPOL_DISABLED_BY_DEFAULT",
                    _rel(values_path, base),
                    "networkPolicy.enabled deve ser `true` por padrão (fail-closed).",
                )
            )
        if np_cfg.get("defaultDeny") is not True:
            findings.append(
                Finding(
                    "NETPOL_DEFAULT_DENY_DISABLED",
                    _rel(values_path, base),
                    "networkPolicy.defaultDeny deve ser `true` por padrão.",
                )
            )
        if np_cfg.get("allowUnsafeDisable") is not False:
            findings.append(
                Finding(
                    "NETPOL_UNSAFE_DISABLE_DEFAULT",
                    _rel(values_path, base),
                    "networkPolicy.allowUnsafeDisable deve ser `false` por padrão.",
                )
            )
        ingress_cfg = np_cfg.get("ingress") or {}
        egress_cfg = np_cfg.get("egress") or {}
        if not isinstance(egress_cfg, dict) or egress_cfg.get("allowDns") is not True:
            findings.append(
                Finding(
                    "NETPOL_DNS_EGRESS_MISSING",
                    _rel(values_path, base),
                    "networkPolicy.egress.allowDns deve ser `true` para DNS explícito (porta 53).",
                )
            )
        findings.extend(
            _check_extra_rules_for_wide_cidr(
                ingress_cfg.get("extraRules") if isinstance(ingress_cfg, dict) else [],
                "ingress",
                "from",
                _rel(values_path, base),
            )
        )
        findings.extend(
            _check_extra_rules_for_wide_cidr(
                egress_cfg.get("extraRules") if isinstance(egress_cfg, dict) else [],
                "egress",
                "to",
                _rel(values_path, base),
            )
        )

    if not schema_path.is_file():
        findings.append(
            Finding(
                "NETPOL_SCHEMA_MISSING",
                _rel(schema_path, base),
                "values.schema.json ausente.",
            )
        )
    else:
        try:
            schema = strict_json_load_object(schema_path, source=_rel(schema_path, base))
        except (OSError, StrictParseError) as exc:
            findings.append(
                Finding(
                    "NETPOL_SCHEMA_INVALID_JSON",
                    _rel(schema_path, base),
                    f"JSON inválido em values.schema.json: {exc}",
                )
            )
        else:
            np_schema = (schema.get("properties") or {}).get("networkPolicy")
            if not isinstance(np_schema, dict):
                findings.append(
                    Finding(
                        "NETPOL_SCHEMA_MISSING_SECTION",
                        _rel(schema_path, base),
                        "values.schema.json deve validar a propriedade `networkPolicy`.",
                    )
                )

    if not tpl_path.is_file():
        findings.append(
            Finding(
                "NETPOL_TEMPLATE_MISSING",
                _rel(tpl_path, base),
                "Template obrigatório templates/network-policy.yaml não encontrado.",
            )
        )
    else:
        tpl_text = tpl_path.read_text(encoding="utf-8")
        required_markers = (
            ("apiVersion: networking.k8s.io/v1", "apiVersion networking.k8s.io/v1 ausente"),
            ("kind: NetworkPolicy", "kind: NetworkPolicy ausente"),
            ("- Ingress", "policyTypes deve incluir Ingress"),
            ("- Egress", "policyTypes deve incluir Egress"),
            ("ingress: []", "regra default-deny `ingress: []` ausente"),
            ("egress: []", "regra default-deny `egress: []` ausente"),
            ("port: 53", "regra explícita de DNS porta 53 ausente"),
            (
                "allowUnsafeDisable",
                "guarda fail-closed `allowUnsafeDisable` ausente no template",
            ),
        )
        for marker, err_msg in required_markers:
            if marker not in tpl_text:
                findings.append(
                    Finding("NETPOL_TEMPLATE_INCOMPLETE", _rel(tpl_path, base), err_msg)
                )

    if run_helm and not findings:
        findings.extend(_audit_rendered_network_policies(chart_dir, base))

    return findings


def _strip_hcl_comments(text: str) -> str:
    """Remove comentários HCL mantendo contagem de linhas."""
    cleaned_lines: list[str] = []
    for line in text.splitlines():
        in_str = False
        escaped = False
        cut = len(line)
        for idx, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_str:
                escaped = True
                continue
            if ch == '"':
                in_str = not in_str
                continue
            if not in_str:
                if ch == "#":
                    cut = idx
                    break
                if ch == "/" and idx + 1 < len(line) and line[idx + 1] == "/":
                    cut = idx
                    break
        cleaned_lines.append(line[:cut])
    return "\n".join(cleaned_lines)


def _extract_brace_block_at(text: str, open_idx: int) -> str | None:
    """Extrai o bloco `{ ... }` balanceado iniciando exatamente em `open_idx`."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return None
    depth = 0
    in_str = False
    escaped = False
    for idx in range(open_idx, len(text)):
        ch = text[idx]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str:
            escaped = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if not in_str:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[open_idx : idx + 1]
    return None


def _extract_brace_blocks(text: str, header_pattern: str) -> list[tuple[int, str]]:
    """Extrai blocos delimitados por `{ ... }` precedidos por `header_pattern`."""
    blocks: list[tuple[int, str]] = []
    for match in re.finditer(header_pattern, text, flags=re.MULTILINE):
        search_from = max(0, match.end() - 1)
        open_idx = text.find("{", search_from)
        if open_idx == -1:
            continue
        body = _extract_brace_block_at(text, open_idx)
        if body is not None:
            line_no = text.count("\n", 0, match.start()) + 1
            blocks.append((line_no, text[match.start() : open_idx] + body))
    return blocks


def _has_allowlist(raw_text: str, line_no: int, block_text: str) -> bool:
    if ALLOWLIST_MARKER in block_text:
        return True
    lines = raw_text.splitlines()
    start = max(0, line_no - 3)
    end = min(len(lines), line_no + block_text.count("\n") + 2)
    return any(ALLOWLIST_MARKER in ln for ln in lines[start:end])


def _extract_ports_from_range(spec: str) -> set[int] | None:
    """Converte especificação de porta ('22', '80-443', '*') em conjunto ou None se amplo/wildcard."""
    cleaned = spec.strip().strip("\"'")
    if cleaned in {"*", "0-65535", "-1"}:
        return None
    if "-" in cleaned:
        parts = cleaned.split("-", 1)
        if parts[0].isdigit() and parts[1].isdigit():
            lo, hi = int(parts[0]), int(parts[1])
            if lo == 0 and hi in {0, 65535}:
                return None
            if hi - lo > 100:
                return None
            return set(range(lo, hi + 1))
        return None
    if cleaned.isdigit():
        port = int(cleaned)
        if port == 0:
            return None
        return {port}
    return None


def _audit_tf_iam_block(block: str, raw_text: str, line_no: int, rel_path: str) -> list[Finding]:
    findings: list[Finding] = []
    if _has_allowlist(raw_text, line_no, block):
        return findings

    cleaned = _strip_hcl_comments(block)
    effect_match = re.search(
        r"""(?:["']?Effect["']?|effect)\s*[:=]\s*["'](Allow|Deny)["']""",
        cleaned,
        flags=re.IGNORECASE,
    )
    effect = effect_match.group(1).lower() if effect_match else "allow"
    if effect == "deny":
        return findings

    # Wildcard Action em Allow: Action = "*", Action = ["*"], actions = ["*"], Action = "s3:*" / "*:*"
    action_wildcard = re.search(
        r"""(?:["']?Actions?["']?|actions)\s*[:=]\s*(?:\[\s*[^\]]*["'](?:\*|\*:\*|[a-z0-9_-]+:\*)["'][^\]]*\]|["'](?:\*|\*:\*|[a-z0-9_-]+:\*)["'])""",
        cleaned,
        flags=re.IGNORECASE,
    )
    if action_wildcard:
        findings.append(
            Finding(
                code="IAM_WILDCARD_ACTION",
                path=f"{rel_path}:{line_no}",
                message=(
                    "Política IAM com Effect=Allow contém Action wildcard (`*` ou `<serviço>:*`) "
                    "sem justificativa `# soc-allowlist:`."
                ),
            )
        )

    resource_wildcard = re.search(
        r"""(?:["']?Resources?["']?|resources)\s*[:=]\s*(?:\[\s*[^\]]*["']\*["'][^\]]*\]|["']\*["'])""",
        cleaned,
        flags=re.IGNORECASE,
    )
    if resource_wildcard:
        findings.append(
            Finding(
                code="IAM_WILDCARD_RESOURCE",
                path=f"{rel_path}:{line_no}",
                message=(
                    "Política IAM com Effect=Allow contém Resource wildcard (`*`) "
                    "sem justificativa `# soc-allowlist:`."
                ),
            )
        )

    return findings


def _audit_tf_aws_sg_block(block: str, raw_text: str, line_no: int, rel_path: str) -> list[Finding]:
    if _has_allowlist(raw_text, line_no, block):
        return []
    cleaned = _strip_hcl_comments(block)

    # Para aws_security_group_rule, ignorar regras de egress
    type_match = re.search(r"""\btype\s*=\s*["'](\w+)["']""", cleaned)
    if type_match and type_match.group(1).lower() != "ingress":
        return []

    has_public_cidr = bool(re.search(r"""["'](?:0\.0\.0\.0/0|::/0)["']""", cleaned))
    if not has_public_cidr:
        return []

    proto_match = re.search(r"""\b(?:protocol|ip_protocol)\s*=\s*["']?(-1|\w+)["']?""", cleaned)
    if proto_match and proto_match.group(1) == "-1":
        return [
            Finding(
                code="SG_OPEN_ALL_TRAFFIC",
                path=f"{rel_path}:{line_no}",
                message="Security Group AWS expõe todos os protocolos/portas (-1) para 0.0.0.0/0 ou ::/0.",
            )
        ]

    from_match = re.search(r"""\bfrom_port\s*=\s*(-?\d+)""", cleaned)
    to_match = re.search(r"""\bto_port\s*=\s*(-?\d+)""", cleaned)
    if not from_match or not to_match:
        return [
            Finding(
                code="SG_OPEN_UNSPECIFIED_PORT",
                path=f"{rel_path}:{line_no}",
                message="Security Group AWS expõe 0.0.0.0/0 ou ::/0 sem restrição explícita de porta.",
            )
        ]

    from_port = int(from_match.group(1))
    to_port = int(to_match.group(1))
    if from_port <= 0 or to_port < from_port or (to_port - from_port) > 100:
        return [
            Finding(
                code="SG_OPEN_SENSITIVE_PORT",
                path=f"{rel_path}:{line_no}",
                message=(
                    f"Security Group AWS expõe faixa ampla ({from_port}-{to_port}) para 0.0.0.0/0 ou ::/0."
                ),
            )
        ]

    ports = set(range(from_port, to_port + 1))
    if ports.issubset(PUBLIC_WEB_PORTS):
        return []

    exposed_sensitive = sorted(ports & SENSITIVE_PORTS)
    detail = (
        f"portas sensíveis {exposed_sensitive}"
        if exposed_sensitive
        else f"portas não-públicas {sorted(ports)}"
    )
    return [
        Finding(
            code="SG_OPEN_SENSITIVE_PORT",
            path=f"{rel_path}:{line_no}",
            message=f"Security Group AWS expõe {detail} para 0.0.0.0/0 ou ::/0.",
        )
    ]


def _audit_tf_azure_nsg_block(
    block: str, raw_text: str, line_no: int, rel_path: str
) -> list[Finding]:
    if _has_allowlist(raw_text, line_no, block):
        return []
    cleaned = _strip_hcl_comments(block)

    direction = re.search(r"""\bdirection\s*=\s*["'](\w+)["']""", cleaned, flags=re.IGNORECASE)
    access = re.search(r"""\baccess\s*=\s*["'](\w+)["']""", cleaned, flags=re.IGNORECASE)
    if direction and direction.group(1).lower() != "inbound":
        return []
    if access and access.group(1).lower() != "allow":
        return []

    public_src = re.search(
        r"""\bsource_address_prefix(?:es)?\s*=\s*(?:\[[^\]]*["'](?:\*|0\.0\.0\.0/0|::/0|Internet)["'][^\]]*\]|["'](?:\*|0\.0\.0\.0/0|::/0|Internet)["'])""",
        cleaned,
        flags=re.IGNORECASE,
    )
    if not public_src:
        return []

    port_specs: list[str] = []
    single_port = re.search(r"""\bdestination_port_range\s*=\s*["']([^"']+)["']""", cleaned)
    if single_port:
        port_specs.append(single_port.group(1))
    multi_ports = re.search(r"""\bdestination_port_ranges\s*=\s*\[([^\]]*)\]""", cleaned)
    if multi_ports:
        port_specs.extend(re.findall(r"""["']([^"']+)["']""", multi_ports.group(1)))

    if not port_specs:
        return [
            Finding(
                code="NSG_OPEN_SENSITIVE_PORT",
                path=f"{rel_path}:{line_no}",
                message="NSG Azure permite tráfego Inbound público sem destination_port_range restrito.",
            )
        ]

    for spec in port_specs:
        ports = _extract_ports_from_range(spec)
        if ports is None or not ports.issubset(PUBLIC_WEB_PORTS):
            return [
                Finding(
                    code="NSG_OPEN_SENSITIVE_PORT",
                    path=f"{rel_path}:{line_no}",
                    message=f"NSG Azure expõe porta/faixa `{spec}` para origem pública (`*`/Internet/0.0.0.0/0).",
                )
            ]
    return []


def audit_terraform_iam_and_sg(infra_dir: Path, *, base: Path = ROOT) -> list[Finding]:
    """Audita least-privilege de IAM e Security Groups/NSGs em manifestos Terraform."""
    findings: list[Finding] = []
    tf_files = sorted(infra_dir.rglob("*.tf")) if infra_dir.is_dir() else []
    if not tf_files:
        return [
            Finding(
                "TF_NO_FILES",
                _rel(infra_dir, base),
                "Nenhum arquivo Terraform (*.tf) encontrado sob o diretório de infraestrutura.",
            )
        ]

    for tf_path in tf_files:
        raw_text = tf_path.read_text(encoding="utf-8")
        rel_path = _rel(tf_path, base)

        # 1. Políticas IAM em jsonencode(Statement=[{...}]), aws_iam_policy_document (statement {...}),
        #    ou azurerm_role_definition (permissions {...})
        iam_blocks: list[tuple[int, str]] = []
        iam_blocks.extend(_extract_brace_blocks(raw_text, r"""\bstatement\s*\{"""))
        iam_blocks.extend(_extract_brace_blocks(raw_text, r"""\bpermissions\s*\{"""))
        # Blocos dentro de Statement = [ { ... } ] ou "Statement": [ { ... } ]
        for stmt_list_match in re.finditer(r"""["']?Statement["']?\s*[:=]\s*\[""", raw_text):
            tail = raw_text[stmt_list_match.end() :]
            # Extrai objetos { ... } até o fechamento de ]
            bracket_depth = 1
            idx = 0
            in_str = False
            escaped = False
            while idx < len(tail) and bracket_depth > 0:
                ch = tail[idx]
                if escaped:
                    escaped = False
                    idx += 1
                    continue
                if ch == "\\" and in_str:
                    escaped = True
                    idx += 1
                    continue
                if ch == '"':
                    in_str = not in_str
                    idx += 1
                    continue
                if not in_str:
                    if ch == "[":
                        bracket_depth += 1
                    elif ch == "]":
                        bracket_depth -= 1
                    elif ch == "{" and bracket_depth == 1:
                        obj_start = stmt_list_match.end() + idx
                        obj_text = _extract_brace_block_at(raw_text, obj_start)
                        if obj_text is not None:
                            line_no = raw_text.count("\n", 0, obj_start) + 1
                            iam_blocks.append((line_no, obj_text))
                            idx += len(obj_text)
                            continue
                idx += 1

        for line_no, block in iam_blocks:
            findings.extend(_audit_tf_iam_block(block, raw_text, line_no, rel_path))

        # 2. Anexação de políticas gerenciadas administrativas amplas
        cleaned_full = _strip_hcl_comments(raw_text)
        for broad_match in re.finditer(
            r"""(?:arn:aws:iam::aws:policy/AdministratorAccess|role_definition_name\s*=\s*["']Owner["'])""",
            cleaned_full,
        ):
            line_no = cleaned_full.count("\n", 0, broad_match.start()) + 1
            if not _has_allowlist(raw_text, line_no, broad_match.group(0)):
                findings.append(
                    Finding(
                        code="IAM_BROAD_MANAGED_POLICY",
                        path=f"{rel_path}:{line_no}",
                        message=(
                            f"Atribuição administrativa ampla detectada ({broad_match.group(0)}) "
                            "sem justificativa `# soc-allowlist:`."
                        ),
                    )
                )

        # 3. AWS Security Groups (blocos ingress {}, aws_security_group_rule, aws_vpc_security_group_ingress_rule)
        aws_sg_blocks: list[tuple[int, str]] = []
        aws_sg_blocks.extend(_extract_brace_blocks(raw_text, r"""\bingress\s*\{"""))
        aws_sg_blocks.extend(
            _extract_brace_blocks(
                raw_text,
                r"""resource\s+"aws_(?:security_group_rule|vpc_security_group_ingress_rule)"\s+"[^"]+"\s*\{""",
            )
        )
        for line_no, block in aws_sg_blocks:
            findings.extend(_audit_tf_aws_sg_block(block, raw_text, line_no, rel_path))

        # 4. Azure NSG (blocos security_rule {} e azurerm_network_security_rule)
        azure_nsg_blocks: list[tuple[int, str]] = []
        azure_nsg_blocks.extend(_extract_brace_blocks(raw_text, r"""\bsecurity_rule\s*\{"""))
        azure_nsg_blocks.extend(
            _extract_brace_blocks(
                raw_text,
                r"""resource\s+"azurerm_network_security_rule"\s+"[^"]+"\s*\{""",
            )
        )
        for line_no, block in azure_nsg_blocks:
            findings.extend(_audit_tf_azure_nsg_block(block, raw_text, line_no, rel_path))

        # 5. Baseline de isolamento de cluster EKS / AKS
        if tf_path.name == "main.tf" and tf_path.parent.name == "aws-eks":
            if not re.search(r"""\bcluster_endpoint_public_access\s*=\s*false\b""", cleaned_full):
                findings.append(
                    Finding(
                        code="EKS_PUBLIC_ENDPOINT_ENABLED",
                        path=rel_path,
                        message="Módulo aws-eks deve manter `cluster_endpoint_public_access = false`.",
                    )
                )
        if tf_path.name == "main.tf" and tf_path.parent.name == "azure-aks":
            if not re.search(r"""\bprivate_cluster_enabled\s*=\s*true\b""", cleaned_full):
                findings.append(
                    Finding(
                        code="AKS_PUBLIC_CLUSTER_ENABLED",
                        path=rel_path,
                        message="Módulo azure-aks deve manter `private_cluster_enabled = true`.",
                    )
                )
            if not re.search(
                r"""\bnetwork_policy\s*=\s*["'](?:azure|calico|cilium)["']""", cleaned_full
            ):
                findings.append(
                    Finding(
                        code="AKS_NETWORK_POLICY_MISSING",
                        path=rel_path,
                        message="Módulo azure-aks deve habilitar `network_policy` (azure/calico/cilium).",
                    )
                )

    return findings


IR_PLAYBOOK_REL_PATH = "ops/runbooks/ir-playbooks.md"
LEGACY_SLO_RUNBOOK_REL_PATH = "ops/runbooks/slo-alerts.md"


def _github_heading_slug(heading: str) -> str:
    """Converte um título Markdown em âncora compatível com GitHub."""
    cleaned = heading.strip().lower()
    cleaned = re.sub(r"[^\w\s-]", "", cleaned)
    return re.sub(r"\s+", "-", cleaned)


def _normalize_matcher(matcher: Any) -> str:
    return re.sub(r"\s+", "", str(matcher).strip())


_AM_MATCHER_RE = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(=~|!~|=|!=)\s*(.*?)\s*$")
_CompiledMatcher = tuple[str, str, str, re.Pattern[str] | None]


def _unquote_matcher_value(raw: str) -> str:
    if len(raw) >= 2 and raw[0] == '"' and raw[-1] == '"':
        return raw[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if len(raw) >= 2 and raw[0] == "'" and raw[-1] == "'":
        return raw[1:-1]
    return raw


def _compile_inhibit_matchers(
    rule: dict[str, Any], side: str
) -> tuple[list[_CompiledMatcher], str | None]:
    """Compila matchers de `source`/`target` (modernos e legados) fora do loop de alertas."""
    compiled: list[_CompiledMatcher] = []

    raw_matchers = rule.get(f"{side}_matchers")
    if raw_matchers is not None:
        if not isinstance(raw_matchers, list):
            return [], f"`{side}_matchers` deve ser uma lista."
        for raw in raw_matchers:
            if not isinstance(raw, str):
                return [], f"matcher inválido em `{side}_matchers`: {raw!r}."
            match = _AM_MATCHER_RE.match(raw)
            if not match:
                return [], f"sintaxe de matcher inválida em `{side}_matchers`: `{raw}`."
            label_name, op, raw_val = match.groups()
            val = _unquote_matcher_value(raw_val)
            if op in {"=~", "!~"}:
                try:
                    pattern = re.compile(val)
                except re.error as exc:
                    return [], f"regex inválida em `{side}_matchers` (`{raw}`): {exc}."
                compiled.append((label_name, op, val, pattern))
            else:
                compiled.append((label_name, op, val, None))

    legacy_match = rule.get(f"{side}_match")
    if legacy_match is not None:
        if not isinstance(legacy_match, dict):
            return [], f"`{side}_match` deve ser um mapeamento."
        for key, val in legacy_match.items():
            compiled.append((str(key), "=", str(val), None))

    legacy_match_re = rule.get(f"{side}_match_re")
    if legacy_match_re is not None:
        if not isinstance(legacy_match_re, dict):
            return [], f"`{side}_match_re` deve ser um mapeamento."
        for key, val in legacy_match_re.items():
            val_str = str(val)
            try:
                pattern = re.compile(val_str)
            except re.error as exc:
                return [], f"regex inválida em `{side}_match_re[{key!r}]`: {exc}."
            compiled.append((str(key), "=~", val_str, pattern))

    return compiled, None


def _alert_matches_all(alert_labels: dict[str, str], matchers: list[_CompiledMatcher]) -> bool:
    """Avalia matchers com a semântica exata do Alertmanager (label ausente == '')."""
    for label_name, op, expected, pattern in matchers:
        actual = alert_labels.get(label_name, "")
        if op == "=":
            if actual != expected:
                return False
        elif op == "!=":
            if actual == expected:
                return False
        elif op == "=~":
            if pattern is None or pattern.fullmatch(actual) is None:
                return False
        elif op == "!~":
            if pattern is None or pattern.fullmatch(actual) is not None:
                return False
    return True


def _audit_alertmanager_inhibit_rules(
    am_cfg: dict[str, Any],
    soc_alerts: list[dict[str, str]],
    am_rel: str,
) -> list[Finding]:
    """Audita fail-closed que nenhuma regra em `inhibit_rules` pode suprimir alertas SOC."""
    raw_rules = am_cfg.get("inhibit_rules")
    if raw_rules is None:
        return []
    if not isinstance(raw_rules, list):
        return [
            Finding(
                AM_SOC_INHIBIT_SUPPRESSION,
                am_rel,
                "`inhibit_rules` em alertmanager.yml deve ser uma lista.",
            )
        ]
    if not soc_alerts:
        return []

    findings: list[Finding] = []
    for idx, rule in enumerate(raw_rules):
        if not isinstance(rule, dict):
            findings.append(
                Finding(
                    AM_SOC_INHIBIT_SUPPRESSION,
                    am_rel,
                    f"inhibit_rules[{idx}] deve ser um mapeamento YAML.",
                )
            )
            continue

        source_matchers, src_err = _compile_inhibit_matchers(rule, "source")
        if src_err is not None:
            findings.append(
                Finding(
                    AM_SOC_INHIBIT_SUPPRESSION,
                    am_rel,
                    f"inhibit_rules[{idx}] inválido (fail-closed): {src_err}",
                )
            )
            continue

        target_matchers, tgt_err = _compile_inhibit_matchers(rule, "target")
        if tgt_err is not None:
            findings.append(
                Finding(
                    AM_SOC_INHIBIT_SUPPRESSION,
                    am_rel,
                    f"inhibit_rules[{idx}] inválido (fail-closed): {tgt_err}",
                )
            )
            continue

        raw_equal = rule.get("equal")
        if raw_equal is None:
            equal_labels: list[str] = []
        elif isinstance(raw_equal, list) and all(
            isinstance(lbl, str) and lbl.strip() for lbl in raw_equal
        ):
            equal_labels = [lbl.strip() for lbl in raw_equal]
        else:
            findings.append(
                Finding(
                    AM_SOC_INHIBIT_SUPPRESSION,
                    am_rel,
                    f"inhibit_rules[{idx}].equal deve ser uma lista de nomes de labels.",
                )
            )
            continue

        # Cenário 1: labels estáticos reais de soc-security-rules.yml (ausentes == "")
        # + alerta crítico não-SOC sem labels `equal`.
        scenarios: list[tuple[str, list[dict[str, str]], list[dict[str, str]]]] = [
            (
                "labels estáticos",
                [*soc_alerts, {"alertname": "__SyntheticNonSocCritical__", "severity": "critical"}],
                soc_alerts,
            )
        ]

        # Cenário 2: alertas SOC enriquecidos em runtime com labels da métrica listados em `equal`
        # + alerta crítico não-SOC com os mesmos valores não vazios.
        if equal_labels:
            enriched_extra = {lbl: f"arkhe-runtime-{lbl}" for lbl in equal_labels if lbl != "soc"}
            enriched_soc = [{**enriched_extra, **alert} for alert in soc_alerts]
            enriched_non_soc = {
                "alertname": "__SyntheticNonSocCritical__",
                "severity": "critical",
                **enriched_extra,
            }
            scenarios.append(
                (
                    "labels enriquecidos em runtime",
                    [*enriched_soc, enriched_non_soc],
                    enriched_soc,
                )
            )

        suppressed_detail: str | None = None
        for scenario_name, source_pool, target_pool in scenarios:
            matching_sources = [
                alert for alert in source_pool if _alert_matches_all(alert, source_matchers)
            ]
            if not matching_sources:
                continue
            matching_targets = [
                alert for alert in target_pool if _alert_matches_all(alert, target_matchers)
            ]
            if not matching_targets:
                continue

            for src in matching_sources:
                src_name = src.get("alertname", "<desconhecido>")
                for tgt in matching_targets:
                    tgt_name = tgt.get("alertname", "<desconhecido>")
                    if src_name == tgt_name:
                        continue
                    if all(src.get(lbl, "") == tgt.get(lbl, "") for lbl in equal_labels):
                        suppressed_detail = (
                            f"inhibit_rules[{idx}] pode suprimir o alerta SOC `{tgt_name}` "
                            f"quando `{src_name}` dispara ({scenario_name}, equal={equal_labels}). "
                            'Restrinja source_matchers e target_matchers com `soc!="true"` '
                            "e matchers não vazios para os labels em `equal`."
                        )
                        break
                if suppressed_detail is not None:
                    break
            if suppressed_detail is not None:
                break

        if suppressed_detail is not None:
            findings.append(Finding(AM_SOC_INHIBIT_SUPPRESSION, am_rel, suppressed_detail))

    return findings


def _is_loopback_target(target: Any) -> bool:
    """Valida fail-closed se um target Prometheus ``host:port`` é estritamente loopback (CG-7)."""
    if not isinstance(target, str):
        return False
    cleaned = target.strip()
    if not cleaned or "://" in cleaned or any(ch.isspace() for ch in cleaned):
        return False

    if cleaned.startswith("["):
        close_idx = cleaned.find("]")
        if close_idx == -1 or close_idx + 2 > len(cleaned) or cleaned[close_idx + 1] != ":":
            return False
        host = cleaned[1:close_idx]
        port_raw = cleaned[close_idx + 2 :]
    else:
        if cleaned.count(":") != 1:
            return False
        host, port_raw = cleaned.split(":", 1)

    if not port_raw.isdigit():
        return False
    port = int(port_raw)
    if not (1 <= port <= 65535):
        return False

    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_loopback


def _collect_route_receivers(route_obj: dict[str, Any]) -> list[str]:
    receivers: list[str] = []
    rec = route_obj.get("receiver")
    if isinstance(rec, str) and rec.strip():
        receivers.append(rec.strip())
    for sub in route_obj.get("routes") or []:
        if isinstance(sub, dict):
            receivers.extend(_collect_route_receivers(sub))
    return receivers


def _find_soc_routes(route_obj: dict[str, Any]) -> list[dict[str, Any]]:
    matched: list[dict[str, Any]] = []
    raw_matchers = route_obj.get("matchers") or []
    norm_matchers = (
        {_normalize_matcher(m) for m in raw_matchers} if isinstance(raw_matchers, list) else set()
    )
    if 'soc="true"' in norm_matchers and 'pager="oncall-soc"' in norm_matchers:
        matched.append(route_obj)
    for sub in route_obj.get("routes") or []:
        if isinstance(sub, dict):
            matched.extend(_find_soc_routes(sub))
    return matched


def _extract_interpolated_labels(annotations: Any) -> set[str]:
    """Extrai nomes de labels interpolados via `$labels.<nome>` nas annotations de um alerta."""
    if not isinstance(annotations, dict):
        return set()
    found: set[str] = set()
    for val in annotations.values():
        if isinstance(val, str):
            found.update(_INTERPOLATED_LABEL_RE.findall(val))
    return found


def _parse_promql_series_labels(series_spec: str) -> dict[str, str]:
    """Extrai pares `label="valor"` declarados em uma série de `input_series` do promtool."""
    brace_start = series_spec.find("{")
    brace_end = series_spec.rfind("}")
    if brace_start == -1 or brace_end <= brace_start:
        return {}
    body = series_spec[brace_start + 1 : brace_end]
    return {m.group(1): m.group(2) for m in _PROMQL_SERIES_LABEL_RE.finditer(body)}


def _audit_soc_interpolated_label_test_parity(
    found_alert_rules_by_name: dict[str, dict[str, Any]],
    soc_test_path: Path,
    base: Path,
) -> list[Finding]:
    """Valida paridade entre `$labels.<label>` interpolados e fixtures em `soc-security-rules.test.yml`."""
    findings: list[Finding] = []
    if not soc_test_path.is_file():
        return [
            Finding(
                PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT,
                _rel(soc_test_path, base),
                "Suíte promtool `ops/prometheus/soc-security-rules.test.yml` ausente para validar paridade de labels interpolados.",
            )
        ]

    try:
        test_doc = strict_yaml_safe_load(soc_test_path, source=_rel(soc_test_path, base))
    except (OSError, StrictParseError) as exc:
        return [
            Finding(
                PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT,
                _rel(soc_test_path, base),
                f"YAML inválido em soc-security-rules.test.yml: {exc}",
            )
        ]

    if not isinstance(test_doc, dict) or not isinstance(test_doc.get("tests"), list):
        return [
            Finding(
                PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT,
                _rel(soc_test_path, base),
                "soc-security-rules.test.yml deve declarar lista `tests`.",
            )
        ]

    positive_cases_by_alert: dict[str, list[tuple[list[dict[str, str]], list[dict[str, Any]]]]] = {}
    for block in test_doc.get("tests") or []:
        if not isinstance(block, dict):
            continue
        series_label_maps = [
            _parse_promql_series_labels(str(entry.get("series", "")))
            for entry in (block.get("input_series") or [])
            if isinstance(entry, dict)
        ]
        for case in block.get("alert_rule_test") or []:
            if not isinstance(case, dict):
                continue
            alert_name = str(case.get("alertname", "")).strip()
            exp_alerts = case.get("exp_alerts")
            if alert_name and isinstance(exp_alerts, list) and exp_alerts:
                positive_cases_by_alert.setdefault(alert_name, []).append(
                    (series_label_maps, exp_alerts)
                )

    for alert_name, rule_obj in found_alert_rules_by_name.items():
        if not isinstance(rule_obj, dict):
            continue
        static_labels = {
            str(k)
            for k in (rule_obj.get("labels") or {}).keys()
            if isinstance(rule_obj.get("labels"), dict)
        }
        interpolated = _extract_interpolated_labels(rule_obj.get("annotations")) - static_labels
        if not interpolated:
            continue

        cases = positive_cases_by_alert.get(alert_name) or []
        if not cases:
            findings.append(
                Finding(
                    PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT,
                    _rel(soc_test_path, base),
                    (
                        f"Alerta `{alert_name}` interpola labels {sorted(interpolated)} em "
                        "`annotations`, mas não possui caso positivo com `exp_alerts` em "
                        "soc-security-rules.test.yml."
                    ),
                )
            )
            continue

        for label_name in sorted(interpolated):
            for series_label_maps, exp_alerts in cases:
                in_input_series = any(
                    bool(str(lbls.get(label_name, "")).strip()) for lbls in series_label_maps
                )
                in_exp_labels = all(
                    isinstance(exp, dict)
                    and isinstance(exp.get("exp_labels"), dict)
                    and bool(str(exp["exp_labels"].get(label_name, "")).strip())
                    for exp in exp_alerts
                )
                if not in_input_series or not in_exp_labels:
                    findings.append(
                        Finding(
                            PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT,
                            _rel(soc_test_path, base),
                            (
                                f"Deriva de paridade de label: alerta `{alert_name}` interpola "
                                f"`$labels.{label_name}`, mas o fixture em soc-security-rules.test.yml "
                                "não fornece esse label em `input_series` e `exp_labels`."
                            ),
                        )
                    )
                    break

    return findings


def audit_soc_producer_label_parity(
    root: Path, *, base: Path | None = None, require_sources: bool | None = None
) -> list[Finding]:
    """Audita paridade do produtor Rust e contrato de cardinalidade de `arkhe_rag_chaff_rejections_total`."""
    if yaml is None:
        raise RuntimeError("PyYAML é obrigatório para auditar paridade de produtor SOC.")
    base_dir = root if base is None else base
    findings: list[Finding] = []
    soc_rules_path = root / "ops/prometheus/soc-security-rules.yml"
    telemetry_path = root / "apps/arkhe-ask/src/telemetry.rs"
    retrieval_path = root / "cognition/arkhe-rag/src/retrieval.rs"

    if not soc_rules_path.is_file():
        return findings

    must_check_sources = (
        require_sources
        if require_sources is not None
        else (
            root.resolve() == ROOT.resolve()
            or (root / "apps").exists()
            or (root / "cognition").exists()
        )
    )
    if not must_check_sources:
        return findings

    try:
        soc_doc = strict_yaml_safe_load(soc_rules_path, source=_rel(soc_rules_path, base_dir))
    except (OSError, StrictParseError):
        return findings

    chaff_rule: dict[str, Any] | None = None
    if isinstance(soc_doc, dict):
        for grp in soc_doc.get("groups") or []:
            if not isinstance(grp, dict):
                continue
            for rule in grp.get("rules") or []:
                if isinstance(rule, dict) and rule.get("alert") == "ArkheSocRagChaffPoisoningSpike":
                    chaff_rule = rule
                    break

    if chaff_rule is None:
        return findings

    interpolated = _extract_interpolated_labels(chaff_rule.get("annotations"))
    if "tenant_id" not in interpolated:
        findings.append(
            Finding(
                PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT,
                _rel(soc_rules_path, base_dir),
                (
                    "Deriva produtor/alerta: `ArkheSocRagChaffPoisoningSpike` não interpola "
                    "`$labels.tenant_id` em suas anotações, mas o produtor "
                    "`apps/arkhe-ask/src/telemetry.rs` emite `arkhe_rag_chaff_rejections_total` "
                    'com o label `"tenant_id"`.'
                ),
            )
        )
    if not telemetry_path.is_file():
        findings.append(
            Finding(
                PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT,
                _rel(telemetry_path, base_dir),
                "Produtor `apps/arkhe-ask/src/telemetry.rs` ausente para validar exportação de `tenant_id` em `arkhe_rag_chaff_rejections_total`.",
            )
        )
    else:
        telemetry_text = telemetry_path.read_text(encoding="utf-8")
        has_labeled_export = bool(
            re.search(
                r'metrics::counter!\s*\(\s*arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL\s*,\s*"tenant_id"\s*=>',
                telemetry_text,
                flags=re.DOTALL,
            )
        )
        has_unlabeled_export = bool(
            re.search(
                r"metrics::counter!\s*\(\s*arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL\s*\)\s*\.absolute\s*\(",
                telemetry_text,
                flags=re.DOTALL,
            )
        )
        if not has_labeled_export or has_unlabeled_export:
            findings.append(
                Finding(
                    PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT,
                    _rel(telemetry_path, base_dir),
                    (
                        "Deriva de contrato produtor/alerta (`ArkheSocRagChaffPoisoningSpike`): "
                        "`apps/arkhe-ask/src/telemetry.rs` não exporta "
                        '`arkhe_rag_chaff_rejections_total` com o label `"tenant_id"` '
                        "(ou mantém emissão sem labels)."
                    ),
                )
            )

    if not retrieval_path.is_file():
        findings.append(
            Finding(
                PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT,
                _rel(retrieval_path, base_dir),
                "Módulo `cognition/arkhe-rag/src/retrieval.rs` ausente para validar registro limitado por tenant.",
            )
        )
    else:
        retrieval_text = retrieval_path.read_text(encoding="utf-8")
        for required_symbol in (
            "pub fn rag_chaff_rejections_by_tenant",
            "pub const MAX_TRACKED_CHAFF_TENANTS",
            '"__other__"',
        ):
            if required_symbol not in retrieval_text:
                findings.append(
                    Finding(
                        PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT,
                        _rel(retrieval_path, base_dir),
                        (
                            "Contrato de cardinalidade anti-chaff incompleto em "
                            f"`cognition/arkhe-rag/src/retrieval.rs`: símbolo `{required_symbol}` ausente."
                        ),
                    )
                )

    return findings


def _falco_has_field(condition: str, field_name: str) -> bool:
    """Verifica se a condição Falco referencia exatamente `field_name`."""
    pattern = rf"(?<![a-zA-Z0-9_.]){re.escape(field_name)}(?![a-zA-Z0-9_.])"
    return re.search(pattern, condition) is not None


def _expand_falco_condition(
    condition: str,
    macros_by_name: dict[str, str],
    *,
    max_depth: int = 8,
) -> str:
    """Expande macros Falco referenciadas em uma condição com proteção contra ciclos."""
    expanded = condition
    if not macros_by_name:
        return expanded
    macro_names = sorted(macros_by_name.keys(), key=len, reverse=True)
    macro_re = re.compile(
        r"(?<![a-zA-Z0-9_.])("
        + "|".join(re.escape(name) for name in macro_names)
        + r")(?![a-zA-Z0-9_.])"
    )
    for _ in range(max_depth):
        next_expanded = macro_re.sub(lambda m: f"({macros_by_name[m.group(1)]})", expanded)
        if next_expanded == expanded:
            break
        expanded = next_expanded
    return expanded


def _resolve_falco_list_items(
    list_name: str,
    lists_by_name: dict[str, list[str]],
    visited: set[str] | None = None,
) -> list[str]:
    """Resolve itens de uma lista Falco, expandindo referências aninhadas sem ciclos."""
    seen = set() if visited is None else set(visited)
    if list_name in seen:
        return []
    seen.add(list_name)
    resolved: list[str] = []
    for raw_item in lists_by_name.get(list_name, []):
        item = str(raw_item).strip().strip("\"'")
        if item in lists_by_name:
            resolved.extend(_resolve_falco_list_items(item, lists_by_name, seen))
        else:
            resolved.append(item)
    return resolved


def _audit_falco_pmatch_globs(
    falco_entries: list[Any],
    falco_path: Path,
    base: Path,
) -> list[Finding]:
    """Bloqueia globs (`*`, `?`, `[`, `]`) em expressões `pmatch` ou listas usadas por `pmatch`."""
    findings: list[Finding] = []
    lists_by_name: dict[str, list[str]] = {}
    for entry in falco_entries:
        if isinstance(entry, dict) and "list" in entry:
            list_name = str(entry.get("list", "")).strip()
            items = entry.get("items")
            if list_name and isinstance(items, list):
                lists_by_name[list_name] = [str(it) for it in items]

    reported: set[tuple[str, str]] = set()
    for entry in falco_entries:
        if not isinstance(entry, dict):
            continue
        cond = entry.get("condition")
        if not isinstance(cond, str) or "pmatch" not in cond:
            continue
        entry_label = (
            f"rule `{entry['rule']}`"
            if "rule" in entry
            else f"macro `{entry.get('macro', '<desconhecida>')}`"
        )
        for match in _FALCO_PMATCH_RE.finditer(cond):
            raw_args = match.group(1)
            for token in raw_args.split(","):
                item = token.strip().strip("\"'")
                if not item:
                    continue
                if item in lists_by_name:
                    candidates = [
                        (f"lista `{item}`", resolved_item)
                        for resolved_item in _resolve_falco_list_items(item, lists_by_name)
                    ]
                else:
                    candidates = [(entry_label, item)]
                for source_label, candidate in candidates:
                    if any(ch in _FALCO_GLOB_CHARS for ch in candidate):
                        dedup_key = (source_label, candidate)
                        if dedup_key in reported:
                            continue
                        reported.add(dedup_key)
                        findings.append(
                            Finding(
                                FALCO_PMATCH_GLOB_INVALID,
                                _rel(falco_path, base),
                                (
                                    f"Glob inválido `{candidate}` detectado em `pmatch` "
                                    f"({source_label}); `pmatch` aceita apenas prefixos de "
                                    "caminho sem curingas (`*`, `?`, `[`, `]`)."
                                ),
                            )
                        )
    return findings


def _audit_falco_indicator_removal_path_fields(
    falco_entries: list[Any],
    falco_path: Path,
    base: Path,
) -> list[Finding]:
    """Garante cobertura de campos path-based (`fs.path.*` ou `evt.arg.*path`) em Indicator Removal."""
    findings: list[Finding] = []
    macros_by_name: dict[str, str] = {}
    target_rule_name = REQUIRED_INDICATOR_REMOVAL_ALERT[1]
    target_rule: dict[str, Any] | None = None

    for entry in falco_entries:
        if not isinstance(entry, dict):
            continue
        if "macro" in entry and isinstance(entry.get("condition"), str):
            macro_name = str(entry.get("macro", "")).strip()
            if macro_name:
                macros_by_name[macro_name] = entry["condition"]
        elif entry.get("rule") == target_rule_name:
            target_rule = entry

    if target_rule is None or not isinstance(target_rule.get("condition"), str):
        return findings

    expanded = _expand_falco_condition(target_rule["condition"], macros_by_name)
    has_single_path_syscalls = _FALCO_SINGLE_PATH_SYSCALL_RE.search(expanded) is not None
    has_rename_syscalls = _FALCO_RENAME_SYSCALL_RE.search(expanded) is not None
    uses_modern_fs_path = any(_falco_has_field(expanded, f) for f in FALCO_REQUIRED_PATH_FIELDS)

    if has_single_path_syscalls:
        covers_modern = _falco_has_field(expanded, "fs.path.name")
        covers_legacy = _falco_has_field(expanded, "evt.arg.path")
        if (uses_modern_fs_path and not covers_modern) or (
            not uses_modern_fs_path and not covers_legacy
        ):
            findings.append(
                Finding(
                    FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING,
                    _rel(falco_path, base),
                    (
                        f"Regra Falco `{target_rule_name}` monitora syscalls path-based "
                        "(`unlink`/`unlinkat`/`truncate`) sem cobertura completa de `fs.path.name` "
                        "ou fallback legado `evt.arg.path`."
                    ),
                )
            )

    if has_rename_syscalls:
        covers_modern_rename = _falco_has_field(expanded, "fs.path.source") and _falco_has_field(
            expanded, "fs.path.target"
        )
        covers_legacy_rename = _falco_has_field(expanded, "evt.arg.oldpath") and _falco_has_field(
            expanded, "evt.arg.newpath"
        )
        if (uses_modern_fs_path and not covers_modern_rename) or (
            not uses_modern_fs_path and not covers_legacy_rename
        ):
            findings.append(
                Finding(
                    FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING,
                    _rel(falco_path, base),
                    (
                        f"Regra Falco `{target_rule_name}` monitora syscalls de renomeação "
                        "(`rename`/`renameat`/`renameat2`) sem cobertura completa de "
                        "`fs.path.source`/`fs.path.target` ou fallback legado "
                        "`evt.arg.oldpath`/`evt.arg.newpath`."
                    ),
                )
            )

    return findings


def audit_falco_and_prometheus_soc(
    prometheus_dir: Path,
    *,
    base: Path = ROOT,
    runbooks_dir: Path | None = None,
) -> list[Finding]:
    """Audita regras Falco/SIEM, alertas Prometheus SOC, playbooks IR e Alertmanager SOC."""
    if yaml is None:
        raise RuntimeError("PyYAML é obrigatório para auditar regras Falco/Prometheus SOC.")
    findings: list[Finding] = []
    falco_path = prometheus_dir / "falco/arkhe-runtime-rules.yaml"
    soc_rules_path = prometheus_dir / "soc-security-rules.yml"
    prom_path = prometheus_dir / "prometheus.yml"
    am_path = prometheus_dir / "alertmanager.yml"
    resolved_runbooks_dir = (
        runbooks_dir if runbooks_dir is not None else prometheus_dir.parent / "runbooks"
    )
    ir_playbook_path = resolved_runbooks_dir / "ir-playbooks.md"

    ir_playbook_sections: set[str] | None = None
    if not ir_playbook_path.is_file():
        findings.append(
            Finding(
                "IR_PLAYBOOK_MISSING",
                _rel(ir_playbook_path, base),
                "Playbook IR versionado (`ops/runbooks/ir-playbooks.md`) ausente.",
            )
        )
    else:
        playbook_text = ir_playbook_path.read_text(encoding="utf-8")
        ir_playbook_sections = set()
        for raw_heading in re.findall(r"^##\s+(.+?)\s*$", playbook_text, flags=re.MULTILINE):
            ir_playbook_sections.add(raw_heading.strip())
            ir_playbook_sections.add(_github_heading_slug(raw_heading))

    # 1. Regras Falco
    found_falco_rules: set[str] = set()
    if not falco_path.is_file():
        findings.append(
            Finding(
                "FALCO_RULES_MISSING",
                _rel(falco_path, base),
                "Arquivo de regras Falco/SIEM não encontrado.",
            )
        )
    else:
        try:
            falco_entries = strict_yaml_safe_load(falco_path, source=_rel(falco_path, base))
        except (OSError, StrictParseError) as exc:
            findings.append(
                Finding(
                    "FALCO_RULES_INVALID_YAML",
                    _rel(falco_path, base),
                    f"YAML inválido nas regras Falco: {exc}",
                )
            )
            falco_entries = None

        if not isinstance(falco_entries, list) or not falco_entries:
            findings.append(
                Finding(
                    "FALCO_RULES_EMPTY",
                    _rel(falco_path, base),
                    "Regras Falco devem ser uma lista YAML não vazia.",
                )
            )
        else:
            for idx, entry in enumerate(falco_entries):
                if not isinstance(entry, dict):
                    findings.append(
                        Finding(
                            "FALCO_ENTRY_INVALID",
                            _rel(falco_path, base),
                            f"Entrada Falco[{idx}] deve ser um mapeamento YAML.",
                        )
                    )
                    continue
                if "rule" not in entry:
                    continue
                rule_name = str(entry.get("rule", "")).strip()
                found_falco_rules.add(rule_name)
                for req_field in ("desc", "condition", "output", "priority"):
                    val = entry.get(req_field)
                    if not isinstance(val, str) or not val.strip():
                        findings.append(
                            Finding(
                                "FALCO_RULE_FIELD_MISSING",
                                _rel(falco_path, base),
                                f"Regra Falco `{rule_name}` sem campo obrigatório `{req_field}`.",
                            )
                        )
                priority = str(entry.get("priority", "")).upper()
                if priority not in VALID_FALCO_PRIORITIES:
                    findings.append(
                        Finding(
                            "FALCO_RULE_INVALID_PRIORITY",
                            _rel(falco_path, base),
                            f"Regra Falco `{rule_name}` possui priority inválida: `{priority}`.",
                        )
                    )
                if entry.get("enabled") is False:
                    findings.append(
                        Finding(
                            "FALCO_RULE_DISABLED",
                            _rel(falco_path, base),
                            f"Regra Falco `{rule_name}` está desabilitada (`enabled: false`).",
                        )
                    )
                tags = entry.get("tags")
                if not isinstance(tags, list) or "soc" not in tags:
                    findings.append(
                        Finding(
                            "FALCO_RULE_TAGS_MISSING",
                            _rel(falco_path, base),
                            f"Regra Falco `{rule_name}` deve incluir tag `soc`.",
                        )
                    )

            for req_rule in REQUIRED_FALCO_RULES:
                if req_rule not in found_falco_rules:
                    findings.append(
                        Finding(
                            "FALCO_REQUIRED_RULE_MISSING",
                            _rel(falco_path, base),
                            f"Regra Falco obrigatória ausente: `{req_rule}`.",
                        )
                    )

            findings.extend(_audit_falco_pmatch_globs(falco_entries, falco_path, base))
            findings.extend(
                _audit_falco_indicator_removal_path_fields(falco_entries, falco_path, base)
            )

    # 2. Alertas Prometheus SOC
    soc_alerts: list[dict[str, str]] = []
    if not soc_rules_path.is_file():
        findings.append(
            Finding(
                "PROM_SOC_RULES_MISSING",
                _rel(soc_rules_path, base),
                "Arquivo de alertas Prometheus SOC (`soc-security-rules.yml`) ausente.",
            )
        )
    else:
        try:
            soc_doc = strict_yaml_safe_load(soc_rules_path, source=_rel(soc_rules_path, base))
        except (OSError, StrictParseError) as exc:
            findings.append(
                Finding(
                    "PROM_SOC_RULES_INVALID_YAML",
                    _rel(soc_rules_path, base),
                    f"YAML inválido em soc-security-rules.yml: {exc}",
                )
            )
            soc_doc = None

        groups = soc_doc.get("groups") if isinstance(soc_doc, dict) else None
        if not isinstance(groups, list) or not groups:
            findings.append(
                Finding(
                    "PROM_SOC_GROUPS_MISSING",
                    _rel(soc_rules_path, base),
                    "soc-security-rules.yml deve declarar lista não vazia `groups`.",
                )
            )
        else:
            all_exprs: list[str] = []
            found_alerts_by_name: dict[str, str] = {}
            found_alert_rules_by_name: dict[str, dict[str, Any]] = {}
            for group in groups:
                if not isinstance(group, dict):
                    continue
                for rule in group.get("rules") or []:
                    if not isinstance(rule, dict) or "alert" not in rule:
                        continue
                    alert_name = str(rule.get("alert", "")).strip()
                    expr = str(rule.get("expr", "")).strip()
                    all_exprs.append(expr)
                    found_alerts_by_name[alert_name] = expr
                    found_alert_rules_by_name[alert_name] = rule
                    labels = rule.get("labels") or {}
                    annotations = rule.get("annotations") or {}
                    alert_labels: dict[str, str] = {"alertname": alert_name}
                    if isinstance(labels, dict):
                        for k, v in labels.items():
                            if k is None or v is None:
                                continue
                            if isinstance(v, bool):
                                alert_labels[str(k)] = "true" if v else "false"
                            else:
                                alert_labels[str(k)] = str(v)
                    soc_alerts.append(alert_labels)
                    if not expr:
                        findings.append(
                            Finding(
                                "PROM_SOC_EXPR_MISSING",
                                _rel(soc_rules_path, base),
                                f"Alerta `{alert_name}` sem expressão `expr`.",
                            )
                        )
                    if labels.get("severity") not in {"critical", "warning"}:
                        findings.append(
                            Finding(
                                "PROM_SOC_SEVERITY_INVALID",
                                _rel(soc_rules_path, base),
                                f"Alerta `{alert_name}` deve definir `labels.severity` (critical/warning).",
                            )
                        )
                    if str(labels.get("soc", "")).lower() != "true":
                        findings.append(
                            Finding(
                                "PROM_SOC_LABEL_MISSING",
                                _rel(soc_rules_path, base),
                                f'Alerta `{alert_name}` deve definir `labels.soc: "true"`.',
                            )
                        )
                    if not annotations.get("summary") or not annotations.get("description"):
                        findings.append(
                            Finding(
                                "PROM_SOC_ANNOTATIONS_MISSING",
                                _rel(soc_rules_path, base),
                                f"Alerta `{alert_name}` deve definir `summary` e `description`.",
                            )
                        )
                    runbook_url = str(annotations.get("runbook_url", "")).strip()
                    if not runbook_url:
                        findings.append(
                            Finding(
                                "PROM_SOC_RUNBOOK_URL_MISSING",
                                _rel(soc_rules_path, base),
                                f"Alerta `{alert_name}` deve definir `annotations.runbook_url`.",
                            )
                        )
                    else:
                        prefix = f"{IR_PLAYBOOK_REL_PATH}#"
                        if not runbook_url.startswith(prefix) or len(runbook_url) == len(prefix):
                            findings.append(
                                Finding(
                                    "PROM_SOC_RUNBOOK_URL_INVALID",
                                    _rel(soc_rules_path, base),
                                    (
                                        f"Alerta `{alert_name}` possui `runbook_url` inválido (`{runbook_url}`); "
                                        f"esperado `{prefix}<AlertName>`."
                                    ),
                                )
                            )
                        elif ir_playbook_sections is not None:
                            anchor = runbook_url[len(prefix) :]
                            if anchor not in ir_playbook_sections:
                                findings.append(
                                    Finding(
                                        "PROM_SOC_RUNBOOK_SECTION_MISSING",
                                        _rel(ir_playbook_path, base),
                                        (
                                            f"Seção `## {anchor}` referenciada por `{alert_name}` "
                                            "não encontrada em `ops/runbooks/ir-playbooks.md`."
                                        ),
                                    )
                                )
                    if (
                        not str(annotations.get("mttd_target", "")).strip()
                        or not str(annotations.get("mttr_target", "")).strip()
                    ):
                        findings.append(
                            Finding(
                                "PROM_SOC_SLA_TARGET_MISSING",
                                _rel(soc_rules_path, base),
                                f"Alerta `{alert_name}` deve definir `annotations.mttd_target` e `annotations.mttr_target`.",
                            )
                        )

            joined_exprs = "\n".join(all_exprs)
            for req_rule in REQUIRED_FALCO_RULES:
                if req_rule not in joined_exprs:
                    findings.append(
                        Finding(
                            "PROM_SOC_RULE_UNMAPPED",
                            _rel(soc_rules_path, base),
                            f"Regra Falco `{req_rule}` não está coberta por alerta em soc-security-rules.yml.",
                        )
                    )
            if 'job="falco-exporter"' not in joined_exprs:
                findings.append(
                    Finding(
                        "PROM_SOC_EXPORTER_DOWN_ALERT_MISSING",
                        _rel(soc_rules_path, base),
                        'Falta alerta de indisponibilidade para `up{job="falco-exporter"} == 0`.',
                    )
                )
            for req_alert, req_metric in REQUIRED_L10_SIDECAR_ALERTS:
                if (
                    req_alert not in found_alerts_by_name
                    or req_metric not in found_alerts_by_name[req_alert]
                ):
                    findings.append(
                        Finding(
                            "PROM_SOC_L10_SIDECAR_ALERT_MISSING",
                            _rel(soc_rules_path, base),
                            (
                                f"Alerta obrigatório L10/Safety Sidecar `{req_alert}` "
                                f"(métrica `{req_metric}`) ausente em soc-security-rules.yml."
                            ),
                        )
                    )
            for req_alert, req_expr in REQUIRED_PB_IR_05_BLINDSPOT_ALERTS:
                if (
                    req_alert not in found_alerts_by_name
                    or req_expr not in found_alerts_by_name[req_alert]
                ):
                    findings.append(
                        Finding(
                            "PROM_SOC_PB_IR_05_BLINDSPOT_ALERT_MISSING",
                            _rel(soc_rules_path, base),
                            (
                                f"Alerta de ponto cego PB-IR-05 `{req_alert}` "
                                f"(`{req_expr}`) ausente em soc-security-rules.yml."
                            ),
                        )
                    )
            for req_alert, req_metric in REQUIRED_AI_COST_DOS_RAG_ALERTS:
                if (
                    req_alert not in found_alerts_by_name
                    or req_metric not in found_alerts_by_name[req_alert]
                ):
                    findings.append(
                        Finding(
                            "PROM_SOC_AI_SECURITY_ALERT_MISSING",
                            _rel(soc_rules_path, base),
                            (
                                f"Alerta obrigatório MITRE ATLAS SOC `{req_alert}` "
                                f"(métrica `{req_metric}`) ausente em soc-security-rules.yml."
                            ),
                        )
                    )
            for (
                req_alert,
                req_metric,
                req_category,
                req_severity,
            ) in REQUIRED_AI_EXFIL_RAG_SECURITY_ALERTS:
                rule_obj = found_alert_rules_by_name.get(req_alert)
                rule_labels = (rule_obj.get("labels") or {}) if isinstance(rule_obj, dict) else {}
                rule_annotations = (
                    (rule_obj.get("annotations") or {}) if isinstance(rule_obj, dict) else {}
                )
                expected_runbook = f"{IR_PLAYBOOK_REL_PATH}#{req_alert}"
                if (
                    req_alert not in found_alerts_by_name
                    or req_metric not in found_alerts_by_name[req_alert]
                    or rule_labels.get("category") != req_category
                    or rule_labels.get("severity") != req_severity
                    or str(rule_labels.get("soc", "")).lower() != "true"
                    or rule_labels.get("pager") != "oncall-soc"
                    or str(rule_annotations.get("runbook_url", "")).strip() != expected_runbook
                ):
                    findings.append(
                        Finding(
                            "PROM_SOC_AI_EXFIL_RAG_SECURITY_ALERT_MISSING",
                            _rel(soc_rules_path, base),
                            (
                                f"Alerta obrigatório MITRE ATLAS DLP/RAG `{req_alert}` "
                                f"(métrica `{req_metric}`, category=`{req_category}`, "
                                f"severity=`{req_severity}`, runbook `{expected_runbook}`) "
                                "ausente ou incompleto em soc-security-rules.yml."
                            ),
                        )
                    )
            for req_alert, req_expr in REQUIRED_AI_ATLAS_BLINDSPOT_ALERTS:
                if (
                    req_alert not in found_alerts_by_name
                    or req_expr not in found_alerts_by_name[req_alert]
                ):
                    findings.append(
                        Finding(
                            "PROM_SOC_AI_ATLAS_BLINDSPOT_ALERT_MISSING",
                            _rel(soc_rules_path, base),
                            (
                                f"Alerta de ponto cego MITRE ATLAS `{req_alert}` "
                                f"(`{req_expr}`) ausente em soc-security-rules.yml."
                            ),
                        )
                    )
            ind_alert, ind_falco_rule = REQUIRED_INDICATOR_REMOVAL_ALERT
            ind_rule_obj = found_alert_rules_by_name.get(ind_alert)
            ind_labels = (
                (ind_rule_obj.get("labels") or {}) if isinstance(ind_rule_obj, dict) else {}
            )
            ind_annotations = (
                (ind_rule_obj.get("annotations") or {}) if isinstance(ind_rule_obj, dict) else {}
            )
            ind_runbook_expected = f"{IR_PLAYBOOK_REL_PATH}#{ind_alert}"
            if (
                ind_alert not in found_alerts_by_name
                or ind_falco_rule not in found_alerts_by_name[ind_alert]
                or ind_labels.get("category") != "defense_evasion"
                or ind_labels.get("mitre_atlas_technique") != "indicator_removal"
                or ind_labels.get("severity") != "critical"
                or str(ind_labels.get("soc", "")).lower() != "true"
                or ind_labels.get("pager") != "oncall-soc"
                or str(ind_annotations.get("runbook_url", "")).strip() != ind_runbook_expected
            ):
                findings.append(
                    Finding(
                        "PROM_SOC_INDICATOR_REMOVAL_ALERT_MISSING",
                        _rel(soc_rules_path, base),
                        (
                            f"Alerta obrigatório MITRE ATLAS Indicator Removal `{ind_alert}` "
                            f"(regra Falco `{ind_falco_rule}`, labels defense_evasion/indicator_removal "
                            f"e runbook `{ind_runbook_expected}`) ausente ou incompleto em "
                            "soc-security-rules.yml."
                        ),
                    )
                )
            disc_alert, disc_falco_rule = REQUIRED_DISCOVERY_ALERT
            disc_rule_obj = found_alert_rules_by_name.get(disc_alert)
            disc_labels = (
                (disc_rule_obj.get("labels") or {}) if isinstance(disc_rule_obj, dict) else {}
            )
            disc_annotations = (
                (disc_rule_obj.get("annotations") or {}) if isinstance(disc_rule_obj, dict) else {}
            )
            disc_runbook_expected = f"{IR_PLAYBOOK_REL_PATH}#{disc_alert}"
            if (
                disc_alert not in found_alerts_by_name
                or disc_falco_rule not in found_alerts_by_name[disc_alert]
                or disc_labels.get("category") != "discovery"
                or disc_labels.get("severity") != "warning"
                or str(disc_labels.get("soc", "")).lower() != "true"
                or disc_labels.get("pager") != "oncall-soc"
                or str(disc_annotations.get("runbook_url", "")).strip() != disc_runbook_expected
            ):
                findings.append(
                    Finding(
                        "PROM_SOC_DISCOVERY_ALERT_MISSING",
                        _rel(soc_rules_path, base),
                        (
                            f"Alerta obrigatório MITRE ATLAS Discovery `{disc_alert}` "
                            f"(regra Falco `{disc_falco_rule}`, category=discovery, "
                            f"severity=warning e runbook `{disc_runbook_expected}`) ausente ou "
                            "incompleto em soc-security-rules.yml."
                        ),
                    )
                )

            declared_tactics: set[str] = set()
            for rule_obj in found_alert_rules_by_name.values():
                rule_labels = (
                    rule_obj.get("labels")
                    if isinstance(rule_obj, dict) and isinstance(rule_obj.get("labels"), dict)
                    else {}
                )
                tactic_val = str(rule_labels.get("mitre_atlas_tactic", "")).strip()
                if tactic_val:
                    declared_tactics.add(tactic_val)

            for req_tactic in REQUIRED_MITRE_ATLAS_TACTICS:
                if req_tactic not in declared_tactics:
                    findings.append(
                        Finding(
                            SOC_MITRE_ATLAS_TACTIC_MISSING,
                            _rel(soc_rules_path, base),
                            (
                                f"Tática MITRE ATLAS obrigatória `{req_tactic}` "
                                "(labels.mitre_atlas_tactic) não está coberta em "
                                "soc-security-rules.yml."
                            ),
                        )
                    )
                for req_alert in REQUIRED_MITRE_ATLAS_TACTIC_ALERTS.get(req_tactic, ()):
                    rule_obj = found_alert_rules_by_name.get(req_alert)
                    if not isinstance(rule_obj, dict):
                        continue
                    rule_labels = (
                        rule_obj.get("labels") if isinstance(rule_obj.get("labels"), dict) else {}
                    )
                    actual_tactic = str(rule_labels.get("mitre_atlas_tactic", "")).strip()
                    if actual_tactic != req_tactic:
                        findings.append(
                            Finding(
                                SOC_MITRE_ATLAS_TACTIC_MISSING,
                                _rel(soc_rules_path, base),
                                (
                                    f"Alerta SOC `{req_alert}` deve declarar "
                                    f"`labels.mitre_atlas_tactic: {req_tactic}` "
                                    f"(obtido: `{actual_tactic or '<ausente>'}`)."
                                ),
                            )
                        )

            findings.extend(
                _audit_soc_interpolated_label_test_parity(
                    found_alert_rules_by_name,
                    prometheus_dir / "soc-security-rules.test.yml",
                    base,
                )
            )

    # 3. Wiring no prometheus.yml
    if not prom_path.is_file():
        findings.append(
            Finding(
                "PROM_CONFIG_MISSING",
                _rel(prom_path, base),
                "ops/prometheus/prometheus.yml ausente.",
            )
        )
    else:
        try:
            prom_cfg = strict_yaml_safe_load(prom_path, source=_rel(prom_path, base))
        except (OSError, StrictParseError) as exc:
            findings.append(
                Finding(
                    "PROM_CONFIG_INVALID_YAML",
                    _rel(prom_path, base),
                    f"YAML inválido em prometheus.yml: {exc}",
                )
            )
            prom_cfg = None

        if isinstance(prom_cfg, dict):
            rule_files = prom_cfg.get("rule_files") or []
            if "soc-security-rules.yml" not in rule_files:
                findings.append(
                    Finding(
                        "PROM_SOC_RULE_FILE_NOT_WIRED",
                        _rel(prom_path, base),
                        "ops/prometheus/prometheus.yml deve incluir `soc-security-rules.yml` em `rule_files`.",
                    )
                )
            scrape_configs = prom_cfg.get("scrape_configs") or []
            falco_jobs = [
                job
                for job in scrape_configs
                if isinstance(job, dict) and job.get("job_name") == "falco-exporter"
            ]
            if not falco_jobs:
                findings.append(
                    Finding(
                        "PROM_FALCO_SCRAPE_MISSING",
                        _rel(prom_path, base),
                        "ops/prometheus/prometheus.yml deve declarar job de scrape `falco-exporter`.",
                    )
                )
            else:
                static_cfgs = falco_jobs[0].get("static_configs") or []
                targets = [
                    t
                    for cfg in static_cfgs
                    if isinstance(cfg, dict)
                    for t in (cfg.get("targets") or [])
                ]
                if not targets:
                    findings.append(
                        Finding(
                            "PROM_FALCO_SCRAPE_NO_TARGETS",
                            _rel(prom_path, base),
                            "Job `falco-exporter` em prometheus.yml deve declarar targets válidos.",
                        )
                    )

            for pb_job_name in REQUIRED_PB_IR_05_LOOPBACK_JOBS:
                matching_jobs = [
                    job
                    for job in scrape_configs
                    if isinstance(job, dict) and job.get("job_name") == pb_job_name
                ]
                if not matching_jobs:
                    findings.append(
                        Finding(
                            "PROM_PB_IR_05_SCRAPE_MISSING",
                            _rel(prom_path, base),
                            (
                                f"ops/prometheus/prometheus.yml deve declarar job de scrape "
                                f"loopback `{pb_job_name}` (PB-IR-05 / CG-7)."
                            ),
                        )
                    )
                    continue
                for job in matching_jobs:
                    dynamic_sd_keys = [
                        key for key in job if isinstance(key, str) and key.endswith("_sd_configs")
                    ]
                    if dynamic_sd_keys:
                        findings.append(
                            Finding(
                                "PROM_PB_IR_05_NON_LOOPBACK_TARGET",
                                _rel(prom_path, base),
                                (
                                    f"Job `{pb_job_name}` não pode usar service discovery dinâmico "
                                    f"({', '.join(sorted(dynamic_sd_keys))}) sob confinamento CG-7 "
                                    "(LoopbackMetricsBind)."
                                ),
                            )
                        )
                    static_cfgs = job.get("static_configs") or []
                    pb_targets = [
                        t
                        for cfg in static_cfgs
                        if isinstance(cfg, dict)
                        for t in (cfg.get("targets") or [])
                    ]
                    if not pb_targets:
                        findings.append(
                            Finding(
                                "PROM_PB_IR_05_SCRAPE_NO_TARGETS",
                                _rel(prom_path, base),
                                (
                                    f"Job `{pb_job_name}` em prometheus.yml deve declarar targets "
                                    "loopback (127.0.0.1 / [::1]) válidos."
                                ),
                            )
                        )
                        continue
                    for target in pb_targets:
                        if not _is_loopback_target(target):
                            findings.append(
                                Finding(
                                    "PROM_PB_IR_05_NON_LOOPBACK_TARGET",
                                    _rel(prom_path, base),
                                    (
                                        f"Job `{pb_job_name}` declara target não-loopback "
                                        f"`{target}` violando o confinamento CG-7 "
                                        "(LoopbackMetricsBind exige 127.0.0.1 ou [::1])."
                                    ),
                                )
                            )

            for ai_job_name in REQUIRED_AI_ATLAS_SCRAPE_JOBS:
                matching_ai_jobs = [
                    job
                    for job in scrape_configs
                    if isinstance(job, dict) and job.get("job_name") == ai_job_name
                ]
                if not matching_ai_jobs:
                    findings.append(
                        Finding(
                            "PROM_AI_ATLAS_SCRAPE_MISSING",
                            _rel(prom_path, base),
                            (
                                f"ops/prometheus/prometheus.yml deve declarar job de scrape "
                                f"`{ai_job_name}` (`/metrics`) para cobertura MITRE ATLAS."
                            ),
                        )
                    )
                    continue
                for job in matching_ai_jobs:
                    metrics_path = str(job.get("metrics_path", "/metrics")).strip()
                    if metrics_path != "/metrics":
                        findings.append(
                            Finding(
                                "PROM_AI_ATLAS_SCRAPE_METRICS_PATH_INVALID",
                                _rel(prom_path, base),
                                (
                                    f"Job `{ai_job_name}` em prometheus.yml deve coletar "
                                    f"`/metrics` (obtido: `{metrics_path}`)."
                                ),
                            )
                        )
                    static_cfgs = job.get("static_configs") or []
                    ai_targets = [
                        t
                        for cfg in static_cfgs
                        if isinstance(cfg, dict)
                        for t in (cfg.get("targets") or [])
                    ]
                    if not ai_targets:
                        findings.append(
                            Finding(
                                "PROM_AI_ATLAS_SCRAPE_NO_TARGETS",
                                _rel(prom_path, base),
                                (
                                    f"Job `{ai_job_name}` em prometheus.yml deve declarar "
                                    "targets válidos."
                                ),
                            )
                        )

    # 4. Rota dedicada SOC e receivers no alertmanager.yml
    if not am_path.is_file():
        findings.append(
            Finding(
                "AM_CONFIG_MISSING",
                _rel(am_path, base),
                "ops/prometheus/alertmanager.yml ausente.",
            )
        )
    else:
        try:
            am_cfg = strict_yaml_safe_load(am_path, source=_rel(am_path, base))
        except (OSError, StrictParseError) as exc:
            findings.append(
                Finding(
                    "AM_CONFIG_INVALID_YAML",
                    _rel(am_path, base),
                    f"YAML inválido em alertmanager.yml: {exc}",
                )
            )
            am_cfg = None

        if isinstance(am_cfg, dict):
            top_route = am_cfg.get("route")
            soc_routes = _find_soc_routes(top_route) if isinstance(top_route, dict) else []
            if not soc_routes:
                findings.append(
                    Finding(
                        "AM_SOC_ROUTE_MISSING",
                        _rel(am_path, base),
                        (
                            "ops/prometheus/alertmanager.yml deve definir rota dedicada com matchers "
                            '`soc="true"` e `pager="oncall-soc"`.'
                        ),
                    )
                )
            else:
                has_tenant_group_by = any(
                    isinstance(r.get("group_by"), list) and "tenant_id" in r["group_by"]
                    for r in soc_routes
                )
                if not has_tenant_group_by:
                    findings.append(
                        Finding(
                            "AM_SOC_TENANT_GROUP_BY_MISSING",
                            _rel(am_path, base),
                            (
                                'Rota SOC (`soc="true"`, `pager="oncall-soc"`) em '
                                "ops/prometheus/alertmanager.yml deve incluir `tenant_id` em `group_by`."
                            ),
                        )
                    )

            receivers_list = am_cfg.get("receivers") or []
            receivers_by_name: dict[str, dict[str, Any]] = {
                str(r.get("name", "")).strip(): r
                for r in receivers_list
                if isinstance(r, dict) and str(r.get("name", "")).strip()
            }

            routed_soc_receivers = sorted(
                {
                    rec
                    for r in soc_routes
                    for rec in _collect_route_receivers(r)
                    if rec.startswith("soc-webhook-")
                }
            )
            defined_soc_receivers = sorted(
                name for name in receivers_by_name if name.startswith("soc-webhook-")
            )
            if not routed_soc_receivers or not defined_soc_receivers:
                findings.append(
                    Finding(
                        "AM_SOC_RECEIVER_MISSING",
                        _rel(am_path, base),
                        (
                            "ops/prometheus/alertmanager.yml deve rotear alertas SOC para receivers "
                            "dedicados `soc-webhook-*` definidos em `receivers`."
                        ),
                    )
                )
            else:
                for rec_name in routed_soc_receivers:
                    rec_cfg = receivers_by_name.get(rec_name)
                    if not rec_cfg:
                        findings.append(
                            Finding(
                                "AM_SOC_RECEIVER_MISSING",
                                _rel(am_path, base),
                                f"Receiver SOC roteado `{rec_name}` não está definido em `receivers`.",
                            )
                        )
                        continue
                    webhooks = rec_cfg.get("webhook_configs") or []
                    has_http_url = any(
                        isinstance(wh, dict)
                        and isinstance(wh.get("url"), str)
                        and wh["url"].startswith(("http://", "https://"))
                        for wh in webhooks
                    )
                    if not has_http_url:
                        findings.append(
                            Finding(
                                "AM_SOC_RECEIVER_INVALID",
                                _rel(am_path, base),
                                f"Receiver SOC `{rec_name}` deve configurar `webhook_configs` com URL HTTP(S).",
                            )
                        )

            findings.extend(
                _audit_alertmanager_inhibit_rules(am_cfg, soc_alerts, _rel(am_path, base))
            )

    return findings


def _overlay_enforces_strict_mtls(values_path: Path) -> bool:
    """Retorna True se o overlay Helm declarar `serviceMesh.enabled: true` e `mtlsMode: STRICT`."""
    if not values_path.is_file():
        return False
    raw = values_path.read_text(encoding="utf-8")
    if yaml is not None:
        try:
            doc = strict_yaml_safe_load(raw, source=str(values_path))
        except StrictParseError:
            return False
        if not isinstance(doc, dict):
            return False
        sm = doc.get("serviceMesh")
        if not isinstance(sm, dict):
            return False
        return sm.get("enabled") is True and str(sm.get("mtlsMode", "")).strip().upper() == "STRICT"

    # Fallback sem PyYAML para auditorias somente Markdown/texto
    sm_block = re.search(r"(?ms)^serviceMesh:\s*\n((?:[ \t]+[^\n]*\n?)*)", raw)
    if not sm_block:
        return False
    body = sm_block.group(1)
    has_enabled = re.search(r"^\s+enabled:\s*true\s*$", body, flags=re.MULTILINE | re.IGNORECASE)
    has_strict = re.search(
        r"^\s+mtlsMode:\s*[\"']?STRICT[\"']?\s*$", body, flags=re.MULTILINE | re.IGNORECASE
    )
    return bool(has_enabled and has_strict)


def _cloud_overlays_enforce_strict_mtls(root: Path) -> bool:
    """Retorna True quando ambos os overlays AWS e Azure habilitam mTLS STRICT."""
    return all(_overlay_enforces_strict_mtls(root / rel) for rel in CHART_CLOUD_VALUES_REL_PATHS)


def audit_zero_trust_matrix(root: Path, *, base: Path | None = None) -> list[Finding]:
    """Audita a matriz canônica Zero-Trust/PKI/KMS/PQC e o vínculo em docs/SECURITY-MODEL.md."""
    base_dir = root if base is None else base
    findings: list[Finding] = []
    matrix_path = root / ZERO_TRUST_MATRIX_REL_PATH
    security_model_path = root / SECURITY_MODEL_REL_PATH

    if not matrix_path.is_file():
        findings.append(
            Finding(
                "ZERO_TRUST_MATRIX_MISSING",
                _rel(matrix_path, base_dir),
                "Matriz canônica Zero-Trust/PKI/KMS/PQC ausente em docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md.",
            )
        )
    else:
        content = matrix_path.read_text(encoding="utf-8")
        content_lower = content.lower()
        table_header_lines = [
            line
            for line in content.splitlines()
            if line.strip().startswith("|") and line.strip().endswith("|")
        ]
        joined_headers = "\n".join(table_header_lines).lower()

        for col in REQUIRED_ZERO_TRUST_COLUMNS:
            if col.lower() not in joined_headers:
                findings.append(
                    Finding(
                        "ZERO_TRUST_MATRIX_COLUMN_MISSING",
                        _rel(matrix_path, base_dir),
                        f"Coluna obrigatória ausente na tabela da matriz Zero-Trust/PKI/PQC: `{col}`.",
                    )
                )

        for boundary in REQUIRED_ZERO_TRUST_BOUNDARIES:
            if boundary.lower() not in content_lower:
                findings.append(
                    Finding(
                        "ZERO_TRUST_MATRIX_BOUNDARY_MISSING",
                        _rel(matrix_path, base_dir),
                        f"Fronteira crítica obrigatória ausente na matriz Zero-Trust/PKI/PQC: `{boundary}`.",
                    )
                )

        for ref in REQUIRED_ZERO_TRUST_REFERENCES:
            if ref.lower() not in content_lower:
                findings.append(
                    Finding(
                        "ZERO_TRUST_MATRIX_REFERENCE_MISSING",
                        _rel(matrix_path, base_dir),
                        f"Referência obrigatória ausente na matriz Zero-Trust/PKI/PQC: `{ref}`.",
                    )
                )

        if IR_PLAYBOOK_REL_PATH not in content or LEGACY_SLO_RUNBOOK_REL_PATH in content:
            findings.append(
                Finding(
                    "ZERO_TRUST_MATRIX_IR_PLAYBOOK_LINK_INVALID",
                    _rel(matrix_path, base_dir),
                    (
                        "Matriz Zero-Trust/PKI/PQC deve referenciar `ops/runbooks/ir-playbooks.md` "
                        "(e não `ops/runbooks/slo-alerts.md`) para resposta a incidentes."
                    ),
                )
            )

        plain_content = _MARKDOWN_DECORATION_RE.sub("", content)
        if _cloud_overlays_enforce_strict_mtls(root) and ZERO_TRUST_MATRIX_STALE_MTLS_RE.search(
            plain_content
        ):
            findings.append(
                Finding(
                    ZERO_TRUST_MATRIX_MTLS_DRIFT,
                    _rel(matrix_path, base_dir),
                    (
                        "Deriva detectada: `values-aws.yaml` e `values-azure.yaml` declaram "
                        "`serviceMesh.enabled: true` e `mtlsMode: STRICT`, mas "
                        "`docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md` ainda afirma que mTLS "
                        "não foi implantado no chart `arkhe-service`."
                    ),
                )
            )

    if not security_model_path.is_file():
        findings.append(
            Finding(
                "SECURITY_MODEL_MISSING",
                _rel(security_model_path, base_dir),
                "docs/SECURITY-MODEL.md ausente.",
            )
        )
    else:
        sm_content = security_model_path.read_text(encoding="utf-8")
        if "ZERO-TRUST-PKI-PQC-MATRIX.md" not in sm_content:
            findings.append(
                Finding(
                    "SECURITY_MODEL_MATRIX_LINK_MISSING",
                    _rel(security_model_path, base_dir),
                    "docs/SECURITY-MODEL.md deve referenciar a matriz canônica `docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md`.",
                )
            )

    return findings


def audit_pr_security_template(root: Path, *, base: Path | None = None) -> list[Finding]:
    """Audita a presença do .github/PULL_REQUEST_TEMPLATE.md com checklist de revisão arquitetural."""
    base_dir = root if base is None else base
    findings: list[Finding] = []
    template_path = root / PR_TEMPLATE_REL_PATH

    if not template_path.is_file():
        return [
            Finding(
                "PR_TEMPLATE_MISSING",
                _rel(template_path, base_dir),
                "Template obrigatório de PR ausente em .github/PULL_REQUEST_TEMPLATE.md.",
            )
        ]

    content = template_path.read_text(encoding="utf-8")
    section_pattern = re.compile(
        rf"^#{{2,3}}\s+.*{re.escape(REQUIRED_PR_TEMPLATE_SECTION)}",
        flags=re.MULTILINE | re.IGNORECASE,
    )
    match = section_pattern.search(content)
    if not match:
        findings.append(
            Finding(
                "PR_TEMPLATE_SECURITY_SECTION_MISSING",
                _rel(template_path, base_dir),
                f"Seção obrigatória `{REQUIRED_PR_TEMPLATE_SECTION}` ausente em .github/PULL_REQUEST_TEMPLATE.md.",
            )
        )
        return findings

    section_tail = content[match.start() :]
    next_heading = re.search(r"^##\s+", section_tail[len(match.group(0)) :], flags=re.MULTILINE)
    section_body = (
        section_tail[: len(match.group(0)) + next_heading.start()] if next_heading else section_tail
    )
    section_lower = section_body.lower()

    if "- [ ]" not in section_body:
        findings.append(
            Finding(
                "PR_TEMPLATE_CHECKBOXES_MISSING",
                _rel(template_path, base_dir),
                f"Seção `{REQUIRED_PR_TEMPLATE_SECTION}` deve conter itens de checklist (`- [ ]`).",
            )
        )

    for marker, description in REQUIRED_PR_TEMPLATE_ITEMS:
        if marker.lower() not in section_lower:
            findings.append(
                Finding(
                    "PR_TEMPLATE_SECURITY_ITEM_MISSING",
                    _rel(template_path, base_dir),
                    f"Checklist de `{REQUIRED_PR_TEMPLATE_SECTION}` sem referência obrigatória a `{marker}` ({description}).",
                )
            )

    if IR_PLAYBOOK_REL_PATH not in section_body or LEGACY_SLO_RUNBOOK_REL_PATH in section_body:
        findings.append(
            Finding(
                "PR_TEMPLATE_IR_PLAYBOOK_LINK_INVALID",
                _rel(template_path, base_dir),
                (
                    f"Seção `{REQUIRED_PR_TEMPLATE_SECTION}` deve referenciar "
                    "`ops/runbooks/ir-playbooks.md` (e não `ops/runbooks/slo-alerts.md`) para IR."
                ),
            )
        )

    return findings


def audit_security_boundaries_manifest(root: Path, *, base: Path | None = None) -> list[Finding]:
    """Audita em modo fail-closed o manifesto declarativo delegando para `load_security_boundaries_manifest`."""
    base_dir = root if base is None else base
    _, _, manifest_findings = load_security_boundaries_manifest(root)
    findings: list[Finding] = [
        Finding(
            f.code,
            _rel(root / f.path, base_dir),
            f.message,
        )
        for f in manifest_findings
    ]

    matrix_path = root / ZERO_TRUST_MATRIX_REL_PATH
    if matrix_path.is_file():
        matrix_text = matrix_path.read_text(encoding="utf-8")
        if "security-boundaries.manifest.json" not in matrix_text:
            findings.append(
                Finding(
                    SECURITY_BOUNDARIES_MATRIX_LINK_MISSING,
                    _rel(matrix_path, base_dir),
                    "docs/security/ZERO-TRUST-PKI-PQC-MATRIX.md deve referenciar o manifesto "
                    "declarativo `docs/security/security-boundaries.manifest.json`.",
                )
            )

    return findings


def audit_host_isolation_contract(
    root: Path = ROOT,
    *,
    base: Path | None = None,
) -> list[Finding]:
    """Audita o contrato fail-closed de Endpoint Isolation e CiliumClusterwideNetworkPolicy de host."""
    base_dir = base or root
    findings: list[Finding] = []

    cilium_tpl = root / "ops/multicloud/charts/arkhe-service/templates/cilium-network-policy.yaml"
    if not cilium_tpl.is_file():
        findings.append(
            Finding(
                "HOST_ISOLATION_CCNP_TEMPLATE_MISSING",
                _rel(cilium_tpl, base_dir),
                "Template Cilium obrigatório (cilium-network-policy.yaml) ausente.",
            )
        )
    else:
        tpl_text = cilium_tpl.read_text(encoding="utf-8")
        for marker, desc in (
            (
                "kind: CiliumClusterwideNetworkPolicy",
                "kind: CiliumClusterwideNetworkPolicy ausente",
            ),
            ("host-quarantine-", "nome canônico host-quarantine-<node> ausente"),
            ("nodeSelector:", "nodeSelector de quarentena de host ausente"),
            ("kubernetes.io/hostname:", "seletor kubernetes.io/hostname ausente"),
            ("ingress: []", "bloqueio total de ingress no host (`ingress: []`) ausente"),
            (
                "kube-apiserver",
                "preservação explícita de plano de controle (`kube-apiserver`) ausente",
            ),
            ("arkhe.io/host-quarantine", "label `arkhe.io/host-quarantine` ausente"),
        ):
            if marker not in tpl_text:
                findings.append(
                    Finding(
                        "HOST_ISOLATION_CCNP_TEMPLATE_INCOMPLETE",
                        _rel(cilium_tpl, base_dir),
                        f"Contrato de quarentena de host incompleto em cilium-network-policy.yaml: {desc}.",
                    )
                )

    values_path = root / "ops/multicloud/charts/arkhe-service/values.yaml"
    if values_path.is_file():
        try:
            values_doc = strict_yaml_safe_load(values_path, source=_rel(values_path, base_dir))
        except (OSError, StrictParseError) as exc:
            findings.append(
                Finding(
                    "HOST_ISOLATION_VALUES_INVALID",
                    _rel(values_path, base_dir),
                    f"YAML inválido em values.yaml ao auditar hostQuarantine: {exc}",
                )
            )
        else:
            hq_cfg = (
                (values_doc.get("ciliumL7") or {}).get("hostQuarantine")
                if isinstance(values_doc, dict)
                else None
            )
            if not isinstance(hq_cfg, dict) or hq_cfg.get("enabled") is not False:
                findings.append(
                    Finding(
                        "HOST_ISOLATION_VALUES_MISSING",
                        _rel(values_path, base_dir),
                        "values.yaml deve declarar ciliumL7.hostQuarantine com enabled: false por padrão.",
                    )
                )

    ir_script = root / "ops/multicloud/scripts/ir_quarantine_forensics.py"
    must_check_ir_script = (
        root.resolve() == ROOT.resolve() or (root / "ops/multicloud/scripts").exists()
    )
    if must_check_ir_script and not ir_script.is_file():
        findings.append(
            Finding(
                "HOST_ISOLATION_IR_SCRIPT_MISSING",
                _rel(ir_script, base_dir),
                "Script ir_quarantine_forensics.py ausente.",
            )
        )
    elif ir_script.is_file():
        ir_text = ir_script.read_text(encoding="utf-8")
        for marker, desc in (
            ('QUARANTINE_PLAN_SCHEMA_VERSION = "1.2.0"', "schema 1.2.0 ausente"),
            (
                "build_host_quarantine_cilium_policy",
                "gerador build_host_quarantine_cilium_policy ausente",
            ),
            ("host_isolation", "campo host_isolation ausente"),
            ("host_network_policy", "campo host_network_policy ausente"),
            ("kube-apiserver", "preservação de kube-apiserver ausente"),
        ):
            if marker not in ir_text:
                findings.append(
                    Finding(
                        "HOST_ISOLATION_IR_CONTRACT_INCOMPLETE",
                        _rel(ir_script, base_dir),
                        f"Contrato de Endpoint Isolation incompleto em ir_quarantine_forensics.py: {desc}.",
                    )
                )

    playbook_path = root / "ops/runbooks/ir-playbooks.md"
    if playbook_path.is_file():
        pb_text = playbook_path.read_text(encoding="utf-8")
        for marker, desc in (
            (
                "CiliumClusterwideNetworkPolicy",
                "referência a CiliumClusterwideNetworkPolicy ausente",
            ),
            ("host-quarantine-", "referência a host-quarantine-<node> ausente"),
        ):
            if marker not in pb_text:
                findings.append(
                    Finding(
                        "HOST_ISOLATION_PLAYBOOK_INCOMPLETE",
                        _rel(playbook_path, base_dir),
                        f"Playbook IR deve documentar isolamento de host: {desc}.",
                    )
                )

    return findings


def _extract_host_isolation_alertnames(script_source: str) -> set[str] | None:
    """Extrai via AST o conjunto literal atribuído a ``HOST_ISOLATION_ALERTNAMES``."""
    try:
        tree = ast.parse(script_source)
    except SyntaxError:
        return None

    for node in tree.body:
        target_name: str | None = None
        value_node: ast.AST | None = None
        if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            target_name = node.target.id
            value_node = node.value
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "HOST_ISOLATION_ALERTNAMES":
                    target_name = tgt.id
                    value_node = node.value
                    break
        if target_name != "HOST_ISOLATION_ALERTNAMES" or value_node is None:
            continue

        if (
            isinstance(value_node, ast.Call)
            and isinstance(value_node.func, ast.Name)
            and value_node.func.id in {"frozenset", "set"}
            and len(value_node.args) == 1
            and isinstance(value_node.args[0], (ast.Set, ast.Tuple, ast.List))
        ):
            items: set[str] = set()
            for elt in value_node.args[0].elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    items.add(elt.value)
            return items
        if isinstance(value_node, (ast.Set, ast.Tuple, ast.List)):
            items = set()
            for elt in value_node.elts:
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                    items.add(elt.value)
            return items
    return None


def _extract_markdown_section_body(markdown_text: str, heading: str) -> str | None:
    """Extrai o corpo da seção ``## <heading>`` de um documento Markdown."""
    pattern = re.compile(
        rf"^##\s+{re.escape(heading)}\s*$(.*?)(?=^##\s+|\Z)",
        flags=re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(markdown_text)
    return match.group(1) if match else None


def audit_endpoint_isolation_coverage(
    root: Path, *, base: Path | None = None, require_sources: bool | None = None
) -> list[Finding]:
    """Audita em modo fail-closed o 15º controle SOC (Endpoint Isolation em host/nó comprometido)."""
    base_dir = root if base is None else base
    findings: list[Finding] = []

    must_check_sources = (
        require_sources
        if require_sources is not None
        else (root.resolve() == ROOT.resolve() or (root / "ops/multicloud/scripts").exists())
    )
    if not must_check_sources:
        return findings

    ir_script_path = root / IR_QUARANTINE_SCRIPT_REL_PATH
    if not ir_script_path.is_file():
        findings.append(
            Finding(
                SOC_ENDPOINT_ISOLATION_SCRIPT_MISSING,
                _rel(ir_script_path, base_dir),
                "Script executável de contenção IR (`ops/multicloud/scripts/ir_quarantine_forensics.py`) ausente.",
            )
        )
        return findings

    script_text = ir_script_path.read_text(encoding="utf-8")
    covered_alerts = _extract_host_isolation_alertnames(script_text)
    if covered_alerts is None:
        findings.append(
            Finding(
                SOC_ENDPOINT_ISOLATION_CONTRACT_DRIFT,
                _rel(ir_script_path, base_dir),
                "Constante `HOST_ISOLATION_ALERTNAMES` ausente ou malformada em `ir_quarantine_forensics.py`.",
            )
        )
    else:
        for alertname in REQUIRED_ENDPOINT_ISOLATION_ALERTS:
            if alertname not in covered_alerts:
                findings.append(
                    Finding(
                        SOC_ENDPOINT_ISOLATION_ALERT_UNCOVERED,
                        _rel(ir_script_path, base_dir),
                        (
                            f"Alerta SEV-1 `{alertname}` não está coberto em "
                            "`HOST_ISOLATION_ALERTNAMES` para Endpoint Isolation fail-closed."
                        ),
                    )
                )

    required_contract_markers: tuple[tuple[str, str], ...] = (
        ('HOST_ENDPOINT = "host_endpoint"', "escopo AlertTargetScope.HOST_ENDPOINT"),
        (
            'HOST_QUARANTINE_TAINT_KEY = "arkhe.io/endpoint-quarantine"',
            "chave de taint de quarentena",
        ),
        ('HOST_QUARANTINE_TAINT_VALUE = "true:NoSchedule"', "valor/efeito de taint NoSchedule"),
        ('"kubectl", "cordon"', "comando executável kubectl cordon"),
        ('"kubectl",', "comando executável kubectl taint"),
        ('"taint",', "subcomando executável kubectl taint"),
        ('"preserve_forensics_before_drain"', "garantia de preservação forense antes de drenagem"),
        ("HOST_ISOLATION_MISSING", "código fail-closed HOST_ISOLATION_MISSING"),
        ("HOST_ISOLATION_INVALID", "código fail-closed HOST_ISOLATION_INVALID"),
        ("HOST_NODE_NAME_INVALID", "código fail-closed HOST_NODE_NAME_INVALID"),
    )
    for marker, description in required_contract_markers:
        if marker not in script_text:
            findings.append(
                Finding(
                    SOC_ENDPOINT_ISOLATION_CONTRACT_DRIFT,
                    _rel(ir_script_path, base_dir),
                    (
                        f"Contrato executável de Endpoint Isolation incompleto em "
                        f"`ir_quarantine_forensics.py`: ausente {description} (`{marker}`)."
                    ),
                )
            )

    playbook_path = root / IR_PLAYBOOK_REL_PATH
    if not playbook_path.is_file():
        findings.append(
            Finding(
                SOC_ENDPOINT_ISOLATION_PLAYBOOK_MISSING,
                _rel(playbook_path, base_dir),
                "Playbook IR (`ops/runbooks/ir-playbooks.md`) ausente para validação de Endpoint Isolation.",
            )
        )
        return findings

    playbook_text = playbook_path.read_text(encoding="utf-8")
    for alertname in REQUIRED_ENDPOINT_ISOLATION_ALERTS:
        section_body = _extract_markdown_section_body(playbook_text, alertname)
        if section_body is None or "cordon" not in section_body.lower():
            findings.append(
                Finding(
                    SOC_ENDPOINT_ISOLATION_PLAYBOOK_MISSING,
                    _rel(playbook_path, base_dir),
                    (
                        f"Playbook SEV-1 `## {alertname}` em `ops/runbooks/ir-playbooks.md` deve "
                        "documentar isolamento de host/nó (`cordon`) vinculado a `host_isolation`."
                    ),
                )
            )

    return findings


def run_all_checks(root: Path = ROOT, *, run_helm: bool = True) -> list[Finding]:
    """Executa todas as auditorias Cloud Security, SOC e Arquitetura de Segurança contra o diretório raiz informado."""
    findings: list[Finding] = []
    findings.extend(
        audit_network_policy(
            root / "ops/multicloud/charts/arkhe-service",
            base=root,
            run_helm=run_helm,
        )
    )
    findings.extend(
        audit_network_policy(
            root / "ops/multicloud/charts/arkhe-ray-cluster",
            base=root,
            run_helm=run_helm,
        )
    )
    findings.extend(
        audit_terraform_iam_and_sg(
            root / "ops/multicloud/infra",
            base=root,
        )
    )
    findings.extend(
        audit_falco_and_prometheus_soc(
            root / "ops/prometheus",
            base=root,
        )
    )
    findings.extend(audit_soc_producer_label_parity(root, base=root))
    findings.extend(audit_host_isolation_contract(root, base=root))
    findings.extend(audit_endpoint_isolation_coverage(root, base=root))
    findings.extend(audit_zero_trust_matrix(root, base=root))
    findings.extend(audit_security_boundaries_manifest(root, base=root))
    findings.extend(audit_pr_security_template(root, base=root))
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root",
        type=Path,
        default=ROOT,
        help="Diretório raiz do repositório a auditar.",
    )
    parser.add_argument(
        "--no-helm",
        action="store_true",
        help="Desabilita renderização `helm template` mesmo se `helm` estiver instalado.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite resultado estruturado em JSON.",
    )
    args = parser.parse_args(argv)

    findings = run_all_checks(args.root, run_helm=not args.no_helm)
    if args.json:
        print(
            json.dumps(
                {
                    "ok": len(findings) == 0,
                    "count": len(findings),
                    "findings": [f.to_dict() for f in findings],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    elif findings:
        for f in findings:
            print(f"FAIL [{f.code}] {f.path}: {f.message}", file=sys.stderr)
    else:
        print(
            "OK: Cloud Security, SOC e Arquitetura de Segurança verificados "
            "(NetworkPolicy default-deny, IAM/SG least-privilege, Falco/SIEM, "
            "Prometheus SOC, Matriz Zero-Trust/PKI/PQC e template de PR)."
        )
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
