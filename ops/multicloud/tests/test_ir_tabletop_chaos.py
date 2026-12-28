"""Suíte automatizada de simulação Tabletop / Chaos para Resposta a Incidentes (IR).

Cobre alertas reais definidos em ``ops/prometheus/soc-security-rules.yml``:
1. Cenário 1 (``ArkheSocFalcoShellInContainer`` — SEV-1): disparo -> geração de
   ``NetworkPolicy`` de quarentena (``ingress: []``, ``egress: []``) -> coleta forense
   -> verificação SHA-256 -> validação determinística de MTTD/MTTR.
2. Cenário 2 (``ArkheSocFalcoSensitiveSecretRead`` — SEV-1): disparo -> quarentena
   + acionamento de rotação sintética reutilizando ``scripts/security_recovery_drill.py``
   em diretório isolado -> verificação de integridade SHA-256.
3. Cenário 3 (Teste negativo / adulteração): modificar 1 byte em qualquer artefato do
   bundle forense (ou omitir/injetar arquivo) faz ``--verify-bundle`` falhar com código != 0.
4. Sanitização de segredos: garante que nenhum segredo literal persiste no bundle forense.
5. Modo ``runtime`` (``emergency.halt=true`` + revogação de sessão) e estouro de SLA MTTR.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
import tempfile
import unicodedata
import unittest
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = str(ROOT / "ops/multicloud/scripts")
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import ir_quarantine_forensics as ir  # noqa: E402

SOC_RULES_PATH = ROOT / "ops/prometheus/soc-security-rules.yml"
IR_CLI_PATH = ROOT / "ops/multicloud/scripts/ir_quarantine_forensics.py"
ARKHE_SERVICE_TEMPLATES = ROOT / "ops/multicloud/charts/arkhe-service/templates"
NETPOL_TEMPLATE_PATH = ARKHE_SERVICE_TEMPLATES / "network-policy.yaml"
CILIUM_TEMPLATE_PATH = ARKHE_SERVICE_TEMPLATES / "cilium-network-policy.yaml"
MESH_TEMPLATE_PATH = ARKHE_SERVICE_TEMPLATES / "service-mesh-mtls.yaml"
WORKLOAD_TEMPLATE_PATH = ARKHE_SERVICE_TEMPLATES / "workload.yaml"


def _extract_k8s_selector_from_template(
    template_path: Path,
    resource_marker: str,
    selector_key: str,
    service_name: str,
) -> dict[str, Any]:
    """Extrai e analisa o bloco de seletor Kubernetes de um recurso específico em template Helm."""
    raw = template_path.read_text(encoding="utf-8")
    docs = re.split(r"(?m)^---\s*$", raw)
    target_doc: str | None = None
    for doc in docs:
        if re.search(rf"(?m)^\s*{re.escape(resource_marker)}\s*$", doc):
            target_doc = doc
            break
    assert target_doc is not None, (
        f"Recurso '{resource_marker}' não encontrado em {template_path.name}."
    )

    lines = target_doc.splitlines()
    start_idx: int | None = None
    base_indent = 0
    for idx, line in enumerate(lines):
        if re.match(rf"^\s*{re.escape(selector_key)}:\s*", line):
            start_idx = idx
            base_indent = len(line) - len(line.lstrip(" "))
            break
    assert start_idx is not None, (
        f"Seletor '{selector_key}' não encontrado em '{resource_marker}' ({template_path.name})."
    )

    block_lines = [lines[start_idx]]
    for line in lines[start_idx + 1 :]:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("{{-") or stripped.startswith("{{"):
            break
        indent = len(line) - len(line.lstrip(" "))
        if indent <= base_indent:
            break
        block_lines.append(line)

    rendered = "\n".join(block_lines).replace("{{ $name }}", service_name)
    parsed = yaml.safe_load(rendered)
    assert isinstance(parsed, dict) and selector_key in parsed, (
        f"Falha ao analisar seletor '{selector_key}' em '{resource_marker}' ({template_path.name})."
    )
    selector = parsed[selector_key]
    assert isinstance(selector, dict), (
        f"Seletor '{selector_key}' em '{resource_marker}' deve ser um mapeamento YAML."
    )
    return selector


def _k8s_selector_matches(selector: dict[str, Any], pod_labels: dict[str, str]) -> bool:
    """Avalia semântica real de LabelSelector do Kubernetes (matchLabels + matchExpressions)."""
    match_labels = selector.get("matchLabels")
    if isinstance(match_labels, dict):
        for key, value in match_labels.items():
            if pod_labels.get(key) != str(value):
                return False
    elif "matchLabels" not in selector and "matchExpressions" not in selector:
        # Formato plano de Service.spec.selector ({ key: value })
        for key, value in selector.items():
            if pod_labels.get(key) != str(value):
                return False

    match_expressions = selector.get("matchExpressions") or []
    for expr in match_expressions:
        key = expr["key"]
        operator = expr["operator"]
        values = [str(v) for v in (expr.get("values") or [])]
        present = key in pod_labels
        val = pod_labels.get(key)
        if operator == "In":
            if not present or val not in values:
                return False
        elif operator == "NotIn":
            if present and val in values:
                return False
        elif operator == "Exists":
            if not present:
                return False
        elif operator == "DoesNotExist":
            if present:
                return False
        else:
            raise AssertionError(f"Operador matchExpressions desconhecido: {operator!r}")
    return True


def _apply_kubectl_label_commands(
    pod_labels: dict[str, str],
    commands: list[list[str]],
) -> dict[str, str]:
    """Simula a aplicação sequencial de comandos ``kubectl label pod`` sobre os labels do pod."""
    updated = dict(pod_labels)
    for cmd in commands:
        if len(cmd) < 4 or cmd[0] != "kubectl" or cmd[1] != "label" or cmd[2] != "pod":
            continue
        idx = 4
        while idx < len(cmd):
            token = cmd[idx]
            if token in {"-n", "--namespace"}:
                idx += 2
                continue
            if token.startswith("-"):
                idx += 1
                continue
            if "=" in token:
                key, value = token.split("=", 1)
                updated[key] = value
            elif token.endswith("-"):
                updated.pop(token[:-1], None)
            idx += 1
    return updated


def _verify_quarantined_pod_excluded_from_allow_policies_and_service_endpoints() -> None:
    """Valida semântica fail-closed na composição aditiva de políticas e desconexão de Service."""
    service_name = "arkhe-api"
    healthy_pod = {"app.kubernetes.io/name": service_name}
    quarantined_pod = {
        "app.kubernetes.io/name": service_name,
        ir.QUARANTINE_LABEL_KEY: ir.QUARANTINE_LABEL_VALUE,
    }

    # 1. NetworkPolicy: default-deny continua selecionando pod quarentenado; allow-explicit exclui
    netpol_deny_sel = _extract_k8s_selector_from_template(
        NETPOL_TEMPLATE_PATH,
        "security.arkhe.io/policy: default-deny",
        "podSelector",
        service_name,
    )
    netpol_allow_sel = _extract_k8s_selector_from_template(
        NETPOL_TEMPLATE_PATH,
        "security.arkhe.io/policy: allow-explicit",
        "podSelector",
        service_name,
    )
    assert _k8s_selector_matches(netpol_deny_sel, healthy_pod)
    assert _k8s_selector_matches(netpol_deny_sel, quarantined_pod), (
        "<name>-default-deny deve continuar selecionando pods com arkhe.io/quarantine=true."
    )
    assert _k8s_selector_matches(netpol_allow_sel, healthy_pod), (
        "<name>-allow-explicit deve selecionar pods saudáveis."
    )
    assert not _k8s_selector_matches(netpol_allow_sel, quarantined_pod), (
        "<name>-allow-explicit não pode selecionar pods com arkhe.io/quarantine=true "
        "(composição aditiva causaria fail-open)."
    )

    # 2. CiliumNetworkPolicy L7: exclui pods quarentenados
    cilium_l7_sel = _extract_k8s_selector_from_template(
        CILIUM_TEMPLATE_PATH,
        "security.arkhe.io/policy: cilium-l7",
        "endpointSelector",
        service_name,
    )
    assert _k8s_selector_matches(cilium_l7_sel, healthy_pod)
    assert not _k8s_selector_matches(cilium_l7_sel, quarantined_pod), (
        "cilium-network-policy.yaml deve excluir pods com arkhe.io/quarantine=true."
    )

    # 3. Service Mesh mTLS / L7: default-deny seleciona; allow policies (Istio/Cilium/Linkerd) excluem
    istio_deny_sel = _extract_k8s_selector_from_template(
        MESH_TEMPLATE_PATH,
        "security.arkhe.io/policy: l7-default-deny",
        "selector",
        service_name,
    )
    istio_allow_sel = _extract_k8s_selector_from_template(
        MESH_TEMPLATE_PATH,
        "security.arkhe.io/policy: l7-allow-explicit",
        "selector",
        service_name,
    )
    cilium_mesh_sel = _extract_k8s_selector_from_template(
        MESH_TEMPLATE_PATH,
        "security.arkhe.io/mesh-provider: cilium",
        "endpointSelector",
        service_name,
    )
    linkerd_server_sel = _extract_k8s_selector_from_template(
        MESH_TEMPLATE_PATH,
        "kind: Server",
        "podSelector",
        service_name,
    )
    assert _k8s_selector_matches(istio_deny_sel, quarantined_pod), (
        "Istio l7-default-deny deve continuar selecionando pods quarentenados."
    )
    assert _k8s_selector_matches(istio_allow_sel, healthy_pod)
    assert not _k8s_selector_matches(istio_allow_sel, quarantined_pod), (
        "Istio l7-allow-explicit deve excluir pods com arkhe.io/quarantine=true."
    )
    assert _k8s_selector_matches(cilium_mesh_sel, healthy_pod)
    assert not _k8s_selector_matches(cilium_mesh_sel, quarantined_pod), (
        "Cilium mesh-mtls deve excluir pods com arkhe.io/quarantine=true."
    )
    assert _k8s_selector_matches(linkerd_server_sel, healthy_pod)
    assert not _k8s_selector_matches(linkerd_server_sel, quarantined_pod), (
        "Linkerd Server deve excluir pods com arkhe.io/quarantine=true."
    )

    # 4. execute_incident_response desconecta o pod dos endpoints de Service e registra containment_actions
    service_selector = _extract_k8s_selector_from_template(
        WORKLOAD_TEMPLATE_PATH,
        "kind: Service",
        "selector",
        service_name,
    )
    assert _k8s_selector_matches(service_selector, healthy_pod)

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rule = soc_rules["ArkheSocFalcoShellInContainer"]
    webhook = _build_alertmanager_webhook(
        rule,
        namespace="arkhe-prod",
        pod=f"{service_name}-7d9f8c6b4-x9k2p",
        starts_at="2026-12-20T18:00:15Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-quarantine-compose-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, verification = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-20T18:00:00Z",
            contained_at="2026-12-20T18:00:30Z",
        )
        assert verification.ok, f"Verificação do bundle falhou: {verification.findings}"

        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        containment_actions = plan.get("containment_actions")
        assert isinstance(containment_actions, list) and containment_actions, (
            "quarantine-plan.json deve registrar containment_actions estruturadas."
        )
        disconnect_actions = [
            item
            for item in containment_actions
            if isinstance(item, dict) and item.get("action") == "disconnect_service_endpoints"
        ]
        assert disconnect_actions, (
            "containment_actions deve registrar a ação disconnect_service_endpoints."
        )

        # Simula aplicação real dos comandos kubectl label gerados sobre o pod saudável
        resulting_labels = _apply_kubectl_label_commands(healthy_pod, plan["commands"])
        assert resulting_labels.get(ir.QUARANTINE_LABEL_KEY) == ir.QUARANTINE_LABEL_VALUE
        assert not _k8s_selector_matches(service_selector, resulting_labels), (
            "Comandos de execute_incident_response devem desconectar o pod do seletor de Service "
            f"(labels resultantes: {resulting_labels!r}, seletor Service: {service_selector!r})."
        )
        assert resulting_labels.get("arkhe.io/quarantined-app") == service_name, (
            "Rastreabilidade forense deve preservar arkhe.io/quarantined-app=<service>."
        )

        # NetworkPolicy de quarentena continua selecionando o pod após desconexão do Service
        quarantine_netpol_sel = plan["network_policy"]["spec"]["podSelector"]
        assert _k8s_selector_matches(quarantine_netpol_sel, resulting_labels), (
            "NetworkPolicy de quarentena deve continuar isolando o pod após remoção do seletor de Service."
        )


def test_quarantined_pod_excluded_from_allow_policies_and_service_endpoints() -> None:
    """Ponto de entrada direto para pytest."""
    _verify_quarantined_pod_excluded_from_allow_policies_and_service_endpoints()


def _build_instance_alertmanager_webhook(
    rule: dict[str, str],
    *,
    instance: str,
    starts_at: str,
    siem: str = "arkhe-jules",
    decision: str = "",
) -> dict[str, object]:
    """Constrói webhook Alertmanager baseado apenas em ``instance`` (sem k8s_ns_name/k8s_pod_name)."""
    labels: dict[str, str] = {
        "alertname": rule["alertname"],
        "severity": rule["severity"],
        "category": rule["category"],
        "instance": instance,
        "soc": "true",
        "siem": siem,
        "pager": "oncall-soc",
    }
    if decision:
        labels["decision"] = decision
    return {
        "receiver": "soc-webhook-critical",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": labels,
                "annotations": {
                    "summary": rule.get("summary", ""),
                    "description": rule.get("description", ""),
                },
                "startsAt": starts_at,
            }
        ],
    }


def test_pb_ir_05_l10_quarantine_and_sidecar_tabletop_bundle() -> None:
    """Cenários tabletop determinísticos de PB-IR-05 (instance-only) e proteção fail-closed."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    assert "ArkheSocL10QuarantineActive" in soc_rules
    assert "ArkheSocSafetySidecarUnhealthy" in soc_rules
    assert "ArkheSocSafetySidecarVetoSpike" in soc_rules
    assert "ArkheSocFalcoExporterDown" in soc_rules

    # 1. ArkheSocL10QuarantineActive (dry-run, instance loopback sem k8s_ns_name/k8s_pod_name)
    l10_webhook = _build_instance_alertmanager_webhook(
        soc_rules["ArkheSocL10QuarantineActive"],
        instance="127.0.0.1:9100",
        starts_at="2026-12-22T10:00:15Z",
        siem="arkhe-jules",
    )
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb05-l10-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-l10.json"
        bundle_dir = tmp_path / "bundle-l10"
        alert_file.write_text(json.dumps(l10_webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "dry-run",
            "--output-dir",
            str(bundle_dir),
            "--detected-at",
            "2026-12-22T10:00:00Z",
            "--contained-at",
            "2026-12-22T10:00:40Z",
            "--json",
        )
        assert proc.returncode == 0, f"CLI falhou para PB-IR-05 L10: {proc.stderr}\n{proc.stdout}"

        metadata = json.loads((bundle_dir / "incident-metadata.json").read_text(encoding="utf-8"))
        assert metadata["alert"]["target_scope"] == ir.AlertTargetScope.RUNTIME_INSTANCE.value
        assert metadata["alert"]["instance"] == "127.0.0.1:9100"

        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert plan["target_scope"] == ir.AlertTargetScope.RUNTIME_INSTANCE.value
        assert plan["target"]["instance"] == "127.0.0.1:9100"
        assert plan["trace_level"] == "L5"
        assert plan["audit_anchor"] == "FS -> H5 + V1"
        assert plan["v1_h5_integrity_check"] == {
            "required": True,
            "targets": ["V1", "H5"],
            "preserve_before_termination": True,
        }
        assert plan["runtime_halt"]["emergency_halt"] is True
        assert plan["runtime_halt"]["trace_level"] == "L5"
        assert plan["runtime_halt"]["audit_anchor"] == "FS -> H5 + V1"
        assert plan["runtime_halt"]["v1_h5_integrity_check"]["required"] is True
        assert plan["commands"] == []
        action_names = {item["action"] for item in plan["containment_actions"]}
        assert "enforce_runtime_emergency_halt" in action_names
        assert "preserve_loopback_telemetry_and_receipts" in action_names

        timeline = json.loads((bundle_dir / "timeline.json").read_text(encoding="utf-8"))
        assert timeline["mttd_seconds"] == 15.0
        assert timeline["mttr_containment_seconds"] == 25.0
        assert timeline["within_mttr_sla"] is True

        verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_proc.returncode == 0, verify_proc.stderr
        assert json.loads(verify_proc.stdout)["ok"] is True

    # 1b. ArkheSocL10QuarantineActive (modo runtime: TRACE L5 + v1_h5_integrity_check obrigatório + fail-closed)
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb05-l10-runtime-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-l10-runtime.json"
        bundle_dir = tmp_path / "bundle-l10-runtime"
        state_dir = tmp_path / "runtime-state"
        alert_file.write_text(json.dumps(l10_webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "runtime",
            "--output-dir",
            str(bundle_dir),
            "--runtime-state-dir",
            str(state_dir),
            "--detected-at",
            "2026-12-22T10:00:00Z",
            "--contained-at",
            "2026-12-22T10:00:30Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI falhou para PB-IR-05 L10 runtime: {proc.stderr}\n{proc.stdout}"
        )

        props = (state_dir / "arkhe-chain.properties").read_text(encoding="utf-8")
        assert "emergency.halt=true" in props
        revocations = json.loads(
            (state_dir / "session-revocations.json").read_text(encoding="utf-8")
        )
        assert revocations["trace_level"] == "L5"
        assert revocations["audit_anchor"] == "FS -> H5 + V1"
        assert revocations["v1_h5_integrity_check"] == {
            "required": True,
            "targets": ["V1", "H5"],
            "preserve_before_termination": True,
        }

        runtime_plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert runtime_plan["trace_level"] == "L5"
        assert runtime_plan["v1_h5_integrity_check"]["required"] is True
        assert runtime_plan["runtime_halt"]["trace_level"] == "L5"
        assert runtime_plan["runtime_halt"]["v1_h5_integrity_check"]["required"] is True

        verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_proc.returncode == 0, verify_proc.stderr
        assert json.loads(verify_proc.stdout)["ok"] is True

        # Negativo fail-closed: rebaixar trace_level para L4 ou desabilitar v1_h5_integrity_check
        tampered_plan = json.loads(json.dumps(runtime_plan))
        tampered_plan["trace_level"] = "L4"
        tampered_plan["runtime_halt"]["trace_level"] = "L4"
        tampered_plan["v1_h5_integrity_check"]["required"] = False
        tampered_plan["runtime_halt"]["v1_h5_integrity_check"]["required"] = False
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(tampered_plan, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        verify_tampered = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_tampered.returncode != 0
        tampered_codes = {item["code"] for item in json.loads(verify_tampered.stdout)["findings"]}
        assert "L5_TRACE_LEVEL_INVALID" in tampered_codes
        assert "V1_H5_INTEGRITY_REQUIRED" in tampered_codes

    # 2. ArkheSocSafetySidecarUnhealthy (runtime, grava emergency.halt=true + revogação de sessão)
    sidecar_webhook = _build_instance_alertmanager_webhook(
        soc_rules["ArkheSocSafetySidecarUnhealthy"],
        instance="127.0.0.1:9101",
        starts_at="2026-12-22T10:10:10Z",
        siem="arkhe-safety-sidecar",
    )
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb05-sidecar-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-sidecar.json"
        bundle_dir = tmp_path / "bundle-sidecar"
        state_dir = tmp_path / "runtime-state"
        alert_file.write_text(json.dumps(sidecar_webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "runtime",
            "--output-dir",
            str(bundle_dir),
            "--runtime-state-dir",
            str(state_dir),
            "--detected-at",
            "2026-12-22T10:10:00Z",
            "--contained-at",
            "2026-12-22T10:10:30Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI falhou para PB-IR-05 Sidecar: {proc.stderr}\n{proc.stdout}"
        )

        props = (state_dir / "arkhe-chain.properties").read_text(encoding="utf-8")
        assert "emergency.halt=true" in props
        revocations = json.loads(
            (state_dir / "session-revocations.json").read_text(encoding="utf-8")
        )
        assert revocations["target_instance"] == "127.0.0.1:9101"
        assert revocations["target_scope"] == ir.AlertTargetScope.RUNTIME_INSTANCE.value

        verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_proc.returncode == 0, verify_proc.stderr

    # 3. ArkheSocSafetySidecarVetoSpike (instance-only SEV-2 com label decision preservado)
    veto_webhook = _build_instance_alertmanager_webhook(
        soc_rules["ArkheSocSafetySidecarVetoSpike"],
        instance="127.0.0.1:9101",
        starts_at="2026-12-22T10:15:10Z",
        siem="arkhe-safety-sidecar",
        decision="veto",
    )
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb05-veto-") as tmp:
        bundle_dir = Path(tmp) / "bundle-veto"
        _, verification = ir.execute_incident_response(
            veto_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-22T10:15:00Z",
            contained_at="2026-12-22T10:15:30Z",
        )
        assert verification.ok, (
            f"Falha para ArkheSocSafetySidecarVetoSpike: {verification.findings}"
        )
        veto_meta = json.loads((bundle_dir / "incident-metadata.json").read_text(encoding="utf-8"))
        assert veto_meta["alert"]["target_scope"] == ir.AlertTargetScope.RUNTIME_INSTANCE.value
        assert veto_meta["alert"]["severity_level"] == "SEV-2"
        assert veto_meta["alert"]["decision"] == "veto"

    # 4. ArkheSocFalcoExporterDown (instance-only em dry-run)
    exporter_webhook = _build_instance_alertmanager_webhook(
        soc_rules["ArkheSocFalcoExporterDown"],
        instance="falco-exporter:9376",
        starts_at="2026-12-22T10:20:05Z",
        siem="falco",
    )
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-falco-exporter-") as tmp:
        bundle_dir = Path(tmp) / "bundle-exporter"
        _, verification = ir.execute_incident_response(
            exporter_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-22T10:20:00Z",
            contained_at="2026-12-22T10:20:20Z",
        )
        assert verification.ok, f"Falha para ArkheSocFalcoExporterDown: {verification.findings}"

    # 4. Negativo fail-closed: instance inválido deve ser rejeitado
    for bad_instance in ("http://127.0.0.1:9100", "127.0.0.1:99999", "bad host;id"):
        bad_payload = _build_instance_alertmanager_webhook(
            soc_rules["ArkheSocL10QuarantineActive"],
            instance=bad_instance,
            starts_at="2026-12-22T10:30:00Z",
        )
        try:
            ir.parse_alert_payload(bad_payload, mode="dry-run")
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"parse_alert_payload deveria rejeitar instance inválido {bad_instance!r}."
            )

    # 5. Negativo fail-closed: alerta Falco de pod em modo kubernetes continua exigindo k8s_ns/pod
    pod_alert_missing_k8s = _build_instance_alertmanager_webhook(
        soc_rules["ArkheSocFalcoShellInContainer"],
        instance="127.0.0.1:9376",
        starts_at="2026-12-22T10:40:00Z",
        siem="falco",
    )
    try:
        ir.parse_alert_payload(pod_alert_missing_k8s, mode="kubernetes")
    except ValueError:
        pass
    else:
        raise AssertionError(
            "Modo kubernetes deve continuar exigindo k8s_ns_name e k8s_pod_name fail-closed."
        )


def _build_tenant_alertmanager_webhook(
    rule: dict[str, str],
    *,
    tenant_id: str,
    starts_at: str,
    siem: str,
    mitre_atlas: str,
    reason: str = "",
) -> dict[str, object]:
    """Constrói webhook Alertmanager orientado a ``tenant_id`` (sem k8s_ns_name/k8s_pod_name/instance)."""
    labels: dict[str, str] = {
        "alertname": rule["alertname"],
        "severity": rule["severity"],
        "category": rule["category"],
        "tenant_id": tenant_id,
        "soc": "true",
        "siem": siem,
        "pager": "oncall-soc",
        "mitre_atlas": mitre_atlas,
    }
    if reason:
        labels["reason"] = reason
    return {
        "receiver": "soc-webhook-critical"
        if rule["severity"] == "critical"
        else "soc-webhook-warning",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": labels,
                "annotations": {
                    "summary": rule.get("summary", ""),
                    "description": rule.get("description", ""),
                },
                "startsAt": starts_at,
            }
        ],
    }


def test_tabletop_mitre_atlas_tenant_alerts_quarantine_dry_run() -> None:
    """Cenários tabletop reais com payloads Alertmanager para os 3 alertas MITRE ATLAS orientados a tenant."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    atlas_scenarios = (
        (
            "ArkheSocAiCostHarvestingSpike",
            "tenant-abuse-cost",
            "arkhe-serving-gateway",
            "AML.T0029",
            "L2",
            "",
        ),
        (
            "ArkheSocAiDenialOfServiceSaturation",
            "tenant-abuse-dos",
            "arkhe-serving-gateway",
            "AML.T0029",
            "L3",
            "tenant_concurrency_limit_exceeded",
        ),
        (
            "ArkheSocRagChaffPoisoningSpike",
            "tenant-abuse-rag",
            "arkhe-rag",
            "AML.T0043",
            "L2",
            "",
        ),
    )

    for alertname, tenant_id, siem, mitre_atlas, expected_trace_level, reason in atlas_scenarios:
        assert alertname in soc_rules, (
            f"Alerta MITRE ATLAS ausente em soc-security-rules.yml: {alertname}"
        )
        webhook = _build_tenant_alertmanager_webhook(
            soc_rules[alertname],
            tenant_id=tenant_id,
            starts_at="2026-12-22T12:00:15Z",
            siem=siem,
            mitre_atlas=mitre_atlas,
            reason=reason,
        )
        with tempfile.TemporaryDirectory(prefix=f"arkhe-ir-atlas-{alertname}-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert.json"
            bundle_dir = tmp_path / "bundle-dry-run"
            alert_file.write_text(json.dumps(webhook, indent=2), encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-22T12:00:00Z",
                "--contained-at",
                "2026-12-22T12:00:35Z",
                "--json",
            )
            assert proc.returncode == 0, (
                f"CLI falhou para {alertname}: {proc.stderr}\n{proc.stdout}"
            )

            metadata = json.loads(
                (bundle_dir / "incident-metadata.json").read_text(encoding="utf-8")
            )
            assert metadata["alert"]["target_scope"] == ir.AlertTargetScope.TENANT.value
            assert metadata["alert"]["tenant_id"] == tenant_id

            plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
            assert plan["target_scope"] == ir.AlertTargetScope.TENANT.value
            assert plan["target"]["tenant_id"] == tenant_id
            assert plan["applied"] is False
            assert plan["commands"] == []
            assert plan["tenant_containment"]["fail_closed"] is True
            assert plan["tenant_containment"]["planned_only"] is True
            assert plan["tenant_containment"]["tenant_id"] == tenant_id
            assert plan["tenant_containment"]["trace_level"] == expected_trace_level
            action_names = {item["action"] for item in plan["containment_actions"]}
            assert "enforce_tenant_trace_throttle_l2" in action_names
            assert "revoke_tenant_credentials_l3" in action_names
            assert "preserve_tenant_audit_trail_v1" in action_names

            verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
            assert verify_proc.returncode == 0, verify_proc.stderr
            assert json.loads(verify_proc.stdout)["ok"] is True

    # Modo apply (runtime): ArkheSocAiDenialOfServiceSaturation grava tenant-containment.json e revogação
    dos_webhook = _build_tenant_alertmanager_webhook(
        soc_rules["ArkheSocAiDenialOfServiceSaturation"],
        tenant_id="tenant-abuse-dos",
        starts_at="2026-12-22T12:10:10Z",
        siem="arkhe-serving-gateway",
        mitre_atlas="AML.T0029",
        reason="tenant_concurrency_limit_exceeded",
    )
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-atlas-apply-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-dos.json"
        bundle_dir = tmp_path / "bundle-apply"
        state_dir = tmp_path / "tenant-state"
        alert_file.write_text(json.dumps(dos_webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "runtime",
            "--output-dir",
            str(bundle_dir),
            "--runtime-state-dir",
            str(state_dir),
            "--detected-at",
            "2026-12-22T12:10:00Z",
            "--contained-at",
            "2026-12-22T12:10:25Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI runtime falhou para DoS tenant: {proc.stderr}\n{proc.stdout}"
        )

        containment_state = json.loads(
            (state_dir / "tenant-containment.json").read_text(encoding="utf-8")
        )
        assert containment_state["fail_closed"] is True
        assert containment_state["tenant_id"] == "tenant-abuse-dos"
        assert containment_state["trace_level"] == "L3"

        revocations = json.loads(
            (state_dir / "session-revocations.json").read_text(encoding="utf-8")
        )
        assert revocations["tenant_id"] == "tenant-abuse-dos"
        assert revocations["target_scope"] == ir.AlertTargetScope.TENANT.value
        assert revocations["action"] == "revoke_tenant_active_sessions"

        verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_proc.returncode == 0, verify_proc.stderr
        assert json.loads(verify_proc.stdout)["ok"] is True

    # Negativo fail-closed: injeção de caracteres em tenant_id deve ser rejeitada
    for bad_tenant in (
        "tenant;rm -rf /",
        "../etc/passwd",
        "tenant with space",
        "tenant$HOME",
        "-bad",
    ):
        bad_payload = _build_tenant_alertmanager_webhook(
            soc_rules["ArkheSocAiCostHarvestingSpike"],
            tenant_id=bad_tenant,
            starts_at="2026-12-22T12:20:00Z",
            siem="arkhe-serving-gateway",
            mitre_atlas="AML.T0029",
        )
        try:
            ir.parse_alert_payload(bad_payload, mode="dry-run")
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"parse_alert_payload deveria rejeitar tenant_id inválido {bad_tenant!r}."
            )

    # Negativo fail-closed: modo kubernetes continua rejeitando payload tenant-only sem k8s_ns/pod
    try:
        ir.parse_alert_payload(dos_webhook, mode="kubernetes")
    except ValueError:
        pass
    else:
        raise AssertionError(
            "Modo kubernetes deve continuar exigindo k8s_ns_name e k8s_pod_name fail-closed."
        )


def test_tabletop_indicator_removal_triggers_quarantine() -> None:
    """Cenário tabletop PB-IR-06: ArkheSocIndicatorRemovalDetected aciona quarentena e forense."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    assert "ArkheSocIndicatorRemovalDetected" in soc_rules, (
        "Alerta obrigatório `ArkheSocIndicatorRemovalDetected` ausente em soc-security-rules.yml."
    )
    rule = soc_rules["ArkheSocIndicatorRemovalDetected"]
    assert rule["severity"] == "critical"
    assert rule["category"] == "defense_evasion"

    webhook = _build_alertmanager_webhook(
        rule,
        namespace="arkhe-prod",
        pod="arkhe-witness-7f8a9b6c5-d4e3f",
        starts_at="2026-12-22T11:00:10Z",
    )

    # 1. Dry-run Kubernetes: aplica NetworkPolicy deny-all + label de quarentena sem deletar pod
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb06-dryrun-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-indicator-removal.json"
        bundle_dir = tmp_path / "bundle-pb06-dryrun"
        alert_file.write_text(json.dumps(webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "dry-run",
            "--output-dir",
            str(bundle_dir),
            "--detected-at",
            "2026-12-22T11:00:00Z",
            "--contained-at",
            "2026-12-22T11:00:35Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI falhou para PB-IR-06 dry-run: {proc.stderr}\n{proc.stdout}"
        )

        for filename in (*ir.REQUIRED_BUNDLE_FILES, ir.SHA256SUMS_FILENAME):
            assert (bundle_dir / filename).is_file(), f"Arquivo ausente no bundle: {filename}"

        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert plan["label_patch"]["metadata"]["labels"][ir.QUARANTINE_LABEL_KEY] == "true"
        assert plan["trace_level"] == "L5"
        assert plan["audit_anchor"] == "FS -> H5 + V1"
        assert plan["v1_h5_integrity_check"] == {
            "required": True,
            "targets": ["V1", "H5"],
            "preserve_before_termination": True,
        }
        netpol = plan["network_policy"]
        assert netpol["kind"] == "NetworkPolicy"
        assert netpol["metadata"]["namespace"] == "arkhe-prod"
        assert netpol["spec"]["policyTypes"] == ["Ingress", "Egress"]
        assert netpol["spec"]["ingress"] == []
        assert netpol["spec"]["egress"] == []
        for cmd in plan["commands"]:
            assert "kubectl delete pod" not in " ".join(cmd).lower()

        timeline = json.loads((bundle_dir / "timeline.json").read_text(encoding="utf-8"))
        assert timeline["mttd_seconds"] == 10.0
        assert timeline["mttr_containment_seconds"] == 25.0
        assert timeline["playbook_mttr_ceiling_seconds"] == 300.0
        assert timeline["within_mttr_sla"] is True

        verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_proc.returncode == 0, verify_proc.stderr
        assert json.loads(verify_proc.stdout)["ok"] is True

    # 2. Modo runtime: aciona contenção fail-closed TRACE L4 -> L5 (emergency.halt=true)
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb06-runtime-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-indicator-removal-runtime.json"
        bundle_dir = tmp_path / "bundle-pb06-runtime"
        state_dir = tmp_path / "runtime-state"
        alert_file.write_text(json.dumps(webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "runtime",
            "--output-dir",
            str(bundle_dir),
            "--runtime-state-dir",
            str(state_dir),
            "--detected-at",
            "2026-12-22T11:00:00Z",
            "--contained-at",
            "2026-12-22T11:00:25Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI falhou para PB-IR-06 runtime: {proc.stderr}\n{proc.stdout}"
        )

        props = (state_dir / "arkhe-chain.properties").read_text(encoding="utf-8")
        assert "emergency.halt=true" in props

        revocations = json.loads(
            (state_dir / "session-revocations.json").read_text(encoding="utf-8")
        )
        assert revocations["fail_closed"] is True
        assert revocations["alertname"] == "ArkheSocIndicatorRemovalDetected"
        assert revocations["action"] == "revoke_all_active_sessions"
        assert revocations["trace_level"] == "L5"
        assert revocations["audit_anchor"] == "FS -> H5 + V1"
        assert revocations["v1_h5_integrity_check"] == {
            "required": True,
            "targets": ["V1", "H5"],
            "preserve_before_termination": True,
        }

        runtime_plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert runtime_plan["trace_level"] == "L5"
        assert runtime_plan["audit_anchor"] == "FS -> H5 + V1"
        assert runtime_plan["v1_h5_integrity_check"]["required"] is True
        assert runtime_plan["runtime_halt"]["trace_level"] == "L5"
        assert runtime_plan["runtime_halt"]["audit_anchor"] == "FS -> H5 + V1"
        assert runtime_plan["runtime_halt"]["v1_h5_integrity_check"]["required"] is True

        verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_proc.returncode == 0, verify_proc.stderr
        assert json.loads(verify_proc.stdout)["ok"] is True

        # Negativo fail-closed: rebaixar trace_level para L4 ou desabilitar v1_h5_integrity_check
        # deve falhar --verify-bundle mesmo após recomputar SHA256SUMS.json
        tampered_plan = dict(runtime_plan)
        tampered_plan["trace_level"] = "L4"
        tampered_plan["v1_h5_integrity_check"] = {
            "required": False,
            "targets": ["V1", "H5"],
            "preserve_before_termination": True,
        }
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(tampered_plan, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        verify_tampered = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_tampered.returncode != 0
        tampered_codes = {item["code"] for item in json.loads(verify_tampered.stdout)["findings"]}
        assert "L5_TRACE_LEVEL_INVALID" in tampered_codes
        assert "V1_H5_INTEGRITY_REQUIRED" in tampered_codes


def test_tabletop_ai_exfiltration_triggers_containment() -> None:
    """Cenário tabletop PB-IR-07: ArkheSocAiEgressDlpExfiltrationDetected e ArkheSocRagSecurityCollectionSpike."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    assert "ArkheSocAiEgressDlpExfiltrationDetected" in soc_rules, (
        "Alerta obrigatório `ArkheSocAiEgressDlpExfiltrationDetected` ausente em soc-security-rules.yml."
    )
    assert "ArkheSocRagSecurityCollectionSpike" in soc_rules, (
        "Alerta obrigatório `ArkheSocRagSecurityCollectionSpike` ausente em soc-security-rules.yml."
    )

    exfil_rule = soc_rules["ArkheSocAiEgressDlpExfiltrationDetected"]
    assert exfil_rule["severity"] == "critical"
    assert exfil_rule["category"] == "ai-exfiltration"

    exfil_webhook = _build_instance_alertmanager_webhook(
        exfil_rule,
        instance="arkhe-serving-gateway:8000",
        starts_at="2026-12-22T14:00:10Z",
        siem="arkhe-serving-gateway",
    )

    # 1. Modo runtime para exfiltração DLP (SEV-1): aciona TRACE L5 (emergency.halt=true + revogação de sessão)
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb07-exfil-runtime-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-ai-exfil.json"
        bundle_dir = tmp_path / "bundle-pb07-exfil"
        state_dir = tmp_path / "runtime-state"
        alert_file.write_text(json.dumps(exfil_webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "runtime",
            "--output-dir",
            str(bundle_dir),
            "--runtime-state-dir",
            str(state_dir),
            "--detected-at",
            "2026-12-22T14:00:00Z",
            "--contained-at",
            "2026-12-22T14:00:30Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI falhou para PB-IR-07 exfiltração runtime: {proc.stderr}\n{proc.stdout}"
        )

        props = (state_dir / "arkhe-chain.properties").read_text(encoding="utf-8")
        assert "emergency.halt=true" in props

        revocations = json.loads(
            (state_dir / "session-revocations.json").read_text(encoding="utf-8")
        )
        assert revocations["fail_closed"] is True
        assert revocations["alertname"] == "ArkheSocAiEgressDlpExfiltrationDetected"
        assert revocations["target_instance"] == "arkhe-serving-gateway:8000"
        assert revocations["trace_level"] == "L5"
        assert revocations["audit_anchor"] == "FS -> H5 + V1"
        assert revocations["v1_h5_integrity_check"] == {
            "required": True,
            "targets": ["V1", "H5"],
            "preserve_before_termination": True,
        }

        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert plan["trace_level"] == "L5"
        assert plan["audit_anchor"] == "FS -> H5 + V1"
        assert plan["v1_h5_integrity_check"]["required"] is True
        assert plan["runtime_halt"]["trace_level"] == "L5"
        assert plan["runtime_halt"]["audit_anchor"] == "FS -> H5 + V1"
        assert plan["runtime_halt"]["v1_h5_integrity_check"]["required"] is True

        timeline = json.loads((bundle_dir / "timeline.json").read_text(encoding="utf-8"))
        assert timeline["mttd_seconds"] == 10.0
        assert timeline["mttr_containment_seconds"] == 20.0
        assert timeline["playbook_mttr_ceiling_seconds"] == 300.0
        assert timeline["within_mttr_sla"] is True

        verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_proc.returncode == 0, verify_proc.stderr
        assert json.loads(verify_proc.stdout)["ok"] is True

        # Negativo fail-closed: rebaixar trace_level para L4 ou desabilitar v1_h5_integrity_check
        tampered_plan = json.loads(json.dumps(plan))
        tampered_plan["trace_level"] = "L4"
        tampered_plan["runtime_halt"]["trace_level"] = "L4"
        tampered_plan["v1_h5_integrity_check"]["required"] = False
        tampered_plan["runtime_halt"]["v1_h5_integrity_check"]["required"] = False
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(tampered_plan, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        verify_tampered = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_tampered.returncode != 0
        tampered_codes = {item["code"] for item in json.loads(verify_tampered.stdout)["findings"]}
        assert "L5_TRACE_LEVEL_INVALID" in tampered_codes
        assert "V1_H5_INTEGRITY_REQUIRED" in tampered_codes

    # 2. Modo dry-run Kubernetes para exfiltração DLP: aplica NetworkPolicy deny-all sem deletar pod
    exfil_k8s_webhook = _build_alertmanager_webhook(
        exfil_rule,
        namespace="arkhe-prod",
        pod="arkhe-serving-gateway-6b9d7f5c4-k8m2n",
        starts_at="2026-12-22T14:05:10Z",
    )
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb07-exfil-k8s-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-ai-exfil-k8s.json"
        bundle_dir = tmp_path / "bundle-pb07-exfil-k8s"
        alert_file.write_text(json.dumps(exfil_k8s_webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "dry-run",
            "--output-dir",
            str(bundle_dir),
            "--detected-at",
            "2026-12-22T14:05:00Z",
            "--contained-at",
            "2026-12-22T14:05:40Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI falhou para PB-IR-07 exfiltração dry-run: {proc.stderr}\n{proc.stdout}"
        )

        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert plan["label_patch"]["metadata"]["labels"][ir.QUARANTINE_LABEL_KEY] == "true"
        assert plan["trace_level"] == "L5"
        assert plan["audit_anchor"] == "FS -> H5 + V1"
        assert plan["v1_h5_integrity_check"]["required"] is True
        assert plan["network_policy"]["spec"]["ingress"] == []
        assert plan["network_policy"]["spec"]["egress"] == []

        verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_proc.returncode == 0, verify_proc.stderr
        assert json.loads(verify_proc.stdout)["ok"] is True

    # 3. Cenário SEV-2 para ArkheSocRagSecurityCollectionSpike (Collection RAG)
    rag_rule = soc_rules["ArkheSocRagSecurityCollectionSpike"]
    assert rag_rule["severity"] == "warning"
    assert rag_rule["category"] == "rag-collection-violation"
    rag_webhook = _build_instance_alertmanager_webhook(
        rag_rule,
        instance="arkhe-ask:3000",
        starts_at="2026-12-22T14:10:15Z",
        siem="arkhe-rag",
    )
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb07-rag-") as tmp:
        bundle_dir = Path(tmp) / "bundle-pb07-rag"
        _, verification = ir.execute_incident_response(
            rag_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-22T14:10:00Z",
            contained_at="2026-12-22T14:10:45Z",
        )
        assert verification.ok, (
            f"Falha para ArkheSocRagSecurityCollectionSpike: {verification.findings}"
        )
        rag_meta = json.loads((bundle_dir / "incident-metadata.json").read_text(encoding="utf-8"))
        assert rag_meta["alert"]["severity_level"] == "SEV-2"
        assert rag_meta["alert"]["category"] == "rag-collection-violation"


def test_pb_ir_07_ai_exfiltration_tenant_scope_enforces_l5_and_v1_h5_fail_closed() -> None:
    """PB-IR-07 em escopo tenant impõe TRACE L5 + V1/H5 obrigatório e falha fechado sob adulteração."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    assert "ArkheSocAiEgressDlpExfiltrationDetected" in soc_rules
    exfil_rule = soc_rules["ArkheSocAiEgressDlpExfiltrationDetected"]
    tenant_id = "tenant-exfil-01"
    expected_v1_h5 = {
        "required": True,
        "targets": ["V1", "H5"],
        "preserve_before_termination": True,
    }
    exfil_tenant_webhook = _build_tenant_alertmanager_webhook(
        exfil_rule,
        tenant_id=tenant_id,
        starts_at="2026-12-23T15:00:10Z",
        siem="arkhe-serving-gateway",
        mitre_atlas="AML.T0024",
        reason="canary_token_detected",
    )

    # 1. Modo runtime: valida topo do quarantine-plan, tenant_containment, tenant-containment.json e session-revocations.json
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb07-tenant-runtime-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-pb07-tenant.json"
        bundle_dir = tmp_path / "bundle-runtime"
        state_dir = tmp_path / "tenant-state"
        alert_file.write_text(json.dumps(exfil_tenant_webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "runtime",
            "--output-dir",
            str(bundle_dir),
            "--runtime-state-dir",
            str(state_dir),
            "--detected-at",
            "2026-12-23T15:00:00Z",
            "--contained-at",
            "2026-12-23T15:00:25Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI runtime falhou para PB-IR-07 escopo tenant: {proc.stderr}\n{proc.stdout}"
        )

        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert plan["target_scope"] == ir.AlertTargetScope.TENANT.value
        assert plan["target"]["tenant_id"] == tenant_id
        assert plan["trace_level"] == "L5"
        assert plan["audit_anchor"] == ir.AUDIT_ANCHOR_FS_H5_V1
        assert plan["v1_h5_integrity_check"] == expected_v1_h5

        tc = plan["tenant_containment"]
        assert tc["fail_closed"] is True
        assert tc["tenant_id"] == tenant_id
        assert tc["trace_level"] == "L5"
        assert tc["audit_anchor"] == ir.AUDIT_ANCHOR_FS_H5_V1
        assert tc["v1_h5_integrity_check"] == expected_v1_h5

        containment_state = json.loads(
            (state_dir / "tenant-containment.json").read_text(encoding="utf-8")
        )
        assert containment_state["trace_level"] == "L5"
        assert containment_state["audit_anchor"] == ir.AUDIT_ANCHOR_FS_H5_V1
        assert containment_state["v1_h5_integrity_check"] == expected_v1_h5

        revocations = json.loads(
            (state_dir / "session-revocations.json").read_text(encoding="utf-8")
        )
        assert revocations["tenant_id"] == tenant_id
        assert revocations["trace_level"] == "L5"
        assert revocations["audit_anchor"] == ir.AUDIT_ANCHOR_FS_H5_V1
        assert revocations["v1_h5_integrity_check"] == expected_v1_h5

        verify_ok = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_ok.returncode == 0, verify_ok.stderr
        assert json.loads(verify_ok.stdout)["ok"] is True

        # 1a. Negativo fail-closed: adulterar trace_level para L3 e v1_h5_integrity_check.required para False no topo e em tenant_containment
        tampered_plan = json.loads(json.dumps(plan))
        tampered_plan["trace_level"] = "L3"
        tampered_plan["v1_h5_integrity_check"]["required"] = False
        tampered_plan["tenant_containment"]["trace_level"] = "L3"
        tampered_plan["tenant_containment"]["v1_h5_integrity_check"]["required"] = False
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(tampered_plan, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        verify_tampered = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_tampered.returncode != 0, (
            "--verify-bundle deveria rejeitar bundle L5 tenant adulterado para L3 / required=False."
        )
        tampered_codes = {item["code"] for item in json.loads(verify_tampered.stdout)["findings"]}
        assert ir.L5_TRACE_LEVEL_INVALID_CODE in tampered_codes
        assert ir.V1_H5_INTEGRITY_REQUIRED_CODE in tampered_codes

        # 1b. Negativo fail-closed: adulterar apenas tenant_containment (mantendo topo L5) também deve falhar
        tampered_tc_only = json.loads(json.dumps(plan))
        tampered_tc_only["tenant_containment"]["trace_level"] = "L3"
        tampered_tc_only["tenant_containment"]["v1_h5_integrity_check"]["required"] = False
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(tampered_tc_only, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        recomputed_tc = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed_tc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        verify_tampered_tc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_tampered_tc.returncode != 0, (
            "--verify-bundle deveria rejeitar tenant_containment adulterado para L3 / required=False."
        )
        tampered_tc_codes = {
            item["code"] for item in json.loads(verify_tampered_tc.stdout)["findings"]
        }
        assert ir.L5_TRACE_LEVEL_INVALID_CODE in tampered_tc_codes
        assert ir.V1_H5_INTEGRITY_REQUIRED_CODE in tampered_tc_codes

    # 2. Modo dry-run: valida imposição de TRACE L5 + V1/H5 também sem aplicar estado
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb07-tenant-dryrun-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-pb07-tenant-dryrun.json"
        bundle_dir = tmp_path / "bundle-dryrun"
        alert_file.write_text(json.dumps(exfil_tenant_webhook, indent=2), encoding="utf-8")

        proc = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "dry-run",
            "--output-dir",
            str(bundle_dir),
            "--detected-at",
            "2026-12-23T15:00:00Z",
            "--contained-at",
            "2026-12-23T15:00:25Z",
            "--json",
        )
        assert proc.returncode == 0, (
            f"CLI dry-run falhou para PB-IR-07 escopo tenant: {proc.stderr}\n{proc.stdout}"
        )

        dry_plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert dry_plan["target_scope"] == ir.AlertTargetScope.TENANT.value
        assert dry_plan["trace_level"] == "L5"
        assert dry_plan["audit_anchor"] == ir.AUDIT_ANCHOR_FS_H5_V1
        assert dry_plan["v1_h5_integrity_check"] == expected_v1_h5
        assert dry_plan["tenant_containment"]["trace_level"] == "L5"
        assert dry_plan["tenant_containment"]["audit_anchor"] == ir.AUDIT_ANCHOR_FS_H5_V1
        assert dry_plan["tenant_containment"]["v1_h5_integrity_check"] == expected_v1_h5

        verify_dry = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
        assert verify_dry.returncode == 0, verify_dry.stderr
        assert json.loads(verify_dry.stdout)["ok"] is True


def test_ir_playbooks_pb_ir_07_enforces_absorbing_l5_invariant() -> None:
    """Invariante de runbook: PB-IR-07 trata L5 como estado absorvente (downgrade exclusivo L2 -> L1 -> L0)."""
    playbook_text = ir.DEFAULT_IR_PLAYBOOK_PATH.read_text(encoding="utf-8")
    assert "L5 ->" not in playbook_text, (
        "ops/runbooks/ir-playbooks.md não pode documentar downgrade direto a partir de L5 (estado absorvente)."
    )
    assert (
        "L5 é estado absorvente (Ring 3/6 v5): downgrade controlado aplica-se exclusivamente a L2 -> L1 -> L0; "
        "a saída de L5 exige auditoria forense V1/H5 e reentrada/reprovisionamento completo via Ring 6 (R1–R9)"
    ) in playbook_text


def test_pb_ir_07_downgrade_includes_l1_before_l0() -> None:
    """PB-IR-07 em ops/runbooks/ir-playbooks.md exige downgrade L3 -> L2 -> L1 -> L0 (sem pular L1)."""
    playbook_text = ir.DEFAULT_IR_PLAYBOOK_PATH.read_text(encoding="utf-8")
    assert "L3 -> L2 -> L0" not in playbook_text, (
        "ops/runbooks/ir-playbooks.md não pode conter transição inválida 'L3 -> L2 -> L0' (pulando L1)."
    )
    section_match = re.search(
        r"## ArkheSocRagSecurityCollectionSpike\b[\s\S]*?(?=\n---\n|\Z)",
        playbook_text,
    )
    assert section_match is not None, (
        "Seção 'ArkheSocRagSecurityCollectionSpike' (PB-IR-07) ausente em ops/runbooks/ir-playbooks.md."
    )
    assert "`L3 -> L2 -> L1 -> L0`" in section_match.group(0), (
        "Seção PB-IR-07 deve documentar downgrade explícito `L3 -> L2 -> L1 -> L0` alinhado a episodic_memory.py."
    )


def test_canonical_json_bytes_enforces_f01_nfc_and_disallows_nan() -> None:
    """_canonical_json_bytes cumpre contrato F0.1 (UTF-8 -> NFC -> RFC 8785 JCS) e rejeita NaN/Infinity."""
    nfc_key = unicodedata.normalize("NFC", "ação_contenção")
    nfd_key = unicodedata.normalize("NFD", "ação_contenção")
    nfc_val = unicodedata.normalize("NFC", "resolução-é-100%")
    nfd_val = unicodedata.normalize("NFD", "resolução-é-100%")
    assert nfc_key != nfd_key
    assert nfc_val != nfd_val

    payload_nfc = {"z": 1, nfc_key: [nfc_val, {"detalhe": nfc_val}]}
    payload_nfd = {nfd_key: [nfd_val, {"detalhe": nfd_val}], "z": 1}

    canonical_nfc = ir._canonical_json_bytes(payload_nfc)
    canonical_nfd = ir._canonical_json_bytes(payload_nfd)
    assert canonical_nfc == canonical_nfd, (
        "Canonicalização F0.1 deve produzir bytes idênticos para entradas equivalentes em NFC e NFD."
    )
    assert hashlib.sha256(canonical_nfc).hexdigest() == hashlib.sha256(canonical_nfd).hexdigest()
    decoded = canonical_nfc.decode("utf-8")
    assert decoded == unicodedata.normalize("NFC", decoded)
    assert decoded == '{"ação_contenção":["resolução-é-100%",{"detalhe":"resolução-é-100%"}],"z":1}'

    for non_finite in (float("nan"), float("inf"), float("-inf")):
        try:
            ir._canonical_json_bytes({"mttr_containment_seconds": non_finite})
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"_canonical_json_bytes deveria rejeitar valor não finito {non_finite!r} com ValueError."
            )


def test_verify_forensic_bundle_rejects_nan_mttr_and_duplicate_keys() -> None:
    """verify_forensic_bundle rejeita NaN/Infinity em timeline.json e chaves duplicadas em quarantine-plan.json."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rule = soc_rules["ArkheSocFalcoShellInContainer"]
    webhook = _build_alertmanager_webhook(
        rule,
        namespace="arkhe-prod",
        pod="arkhe-api-7d9f8c6b4-x9k2p",
        starts_at="2026-12-20T18:00:15Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-adversarial-json-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-20T18:00:00Z",
            contained_at="2026-12-20T18:00:30Z",
        )
        assert baseline.ok, f"Bundle baseline deveria ser válido: {baseline.findings}"

        timeline_path = bundle_dir / "timeline.json"
        plan_path = bundle_dir / "quarantine-plan.json"
        sums_path = bundle_dir / ir.SHA256SUMS_FILENAME
        original_timeline = timeline_path.read_text(encoding="utf-8")
        original_plan = plan_path.read_text(encoding="utf-8")

        # 1. Adulterar timeline.json com NaN, Infinity e -Infinity e recalcular SHA256SUMS
        for bad_literal in ("NaN", "Infinity", "-Infinity"):
            tampered_timeline = re.sub(
                r'("mttr_containment_seconds"\s*:\s*)[0-9.]+',
                rf"\g<1>{bad_literal}",
                original_timeline,
                count=1,
            )
            assert bad_literal in tampered_timeline
            timeline_path.write_text(tampered_timeline, encoding="utf-8")
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            sums_path.write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

            result = ir.verify_forensic_bundle(bundle_dir)
            assert not result.ok, (
                f"verify_forensic_bundle aceitou indevidamente mttr_containment_seconds={bad_literal}."
            )
            codes = {finding.code for finding in result.findings}
            assert ir.FORENSIC_NON_FINITE_NUMBER_CODE in codes, (
                f"Esperado {ir.FORENSIC_NON_FINITE_NUMBER_CODE} para {bad_literal}, obtido {codes}."
            )

        # 1b. Defesa em profundidade: _verify_timeline deve rejeitar NaN/Infinity mesmo em dict em memória
        in_memory_timeline = json.loads(original_timeline)
        in_memory_timeline["mttd_seconds"] = float("nan")
        in_memory_timeline["mttr_containment_seconds"] = float("inf")
        direct_findings: list[ir.VerificationFinding] = []
        ir._verify_timeline(in_memory_timeline, direct_findings)
        direct_codes = {finding.code for finding in direct_findings}
        assert ir.FORENSIC_NON_FINITE_NUMBER_CODE in direct_codes, (
            f"_verify_timeline deve rejeitar floats não finitos com {ir.FORENSIC_NON_FINITE_NUMBER_CODE}, "
            f"obtido {direct_codes}."
        )

        # Restaurar timeline.json válido antes de testar chaves duplicadas
        timeline_path.write_text(original_timeline, encoding="utf-8")

        # 2. Injetar chave duplicada em quarantine-plan.json (nível raiz e aninhado) e recalcular SHA256SUMS
        for duplicate_patch in (
            original_plan.replace('"mode":', '"mode": "tampered",\n  "mode":', 1),
            original_plan.replace('"namespace":', '"namespace": "tampered",\n    "namespace":', 1),
        ):
            assert duplicate_patch != original_plan
            plan_path.write_text(duplicate_patch, encoding="utf-8")
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            sums_path.write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )

            result = ir.verify_forensic_bundle(bundle_dir)
            assert not result.ok, (
                "verify_forensic_bundle aceitou indevidamente quarantine-plan.json com chaves duplicadas."
            )
            codes = {finding.code for finding in result.findings}
            assert ir.FORENSIC_DUPLICATE_JSON_KEY_CODE in codes, (
                f"Esperado {ir.FORENSIC_DUPLICATE_JSON_KEY_CODE}, obtido {codes}."
            )


def test_cli_alert_ingestion_rejects_duplicate_keys_and_nan_fail_closed() -> None:
    """Ingestão CLI (--alert-file/--alert-json), recovery drill e max_mttr_seconds falham fail-closed."""
    # 1. Contrato público parse_strict_json_object
    parsed = ir.parse_strict_json_object('{"ok": true, "score": 1.5}', source="unit-test")
    assert parsed == {"ok": True, "score": 1.5}

    for bad_json in (
        '{"a": 1, "a": 2}',
        '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
        '{"score": NaN}',
        '{"score": Infinity}',
        '{"score": -Infinity}',
        '["not-an-object"]',
    ):
        try:
            ir.parse_strict_json_object(bad_json, source="unit-test")
        except ValueError:
            pass
        else:
            raise AssertionError(f"parse_strict_json_object aceitou payload inválido: {bad_json}")

    # 2. Repro CLI --alert-file com chaves duplicadas tentando downgrade SEV-1 -> SEV-2
    duplicate_downgrade_payload = (
        "{"
        '"receiver": "arkhe-soc-ir-webhook",'
        '"status": "firing",'
        '"alerts": [{'
        '"status": "firing",'
        '"labels": {'
        '"alertname": "ArkheSocAiEgressDlpExfiltrationDetected",'
        '"severity": "critical",'
        '"category": "ai-exfiltration",'
        '"alertname": "ArkheSocFalcoUnexpectedEgress",'
        '"severity": "warning",'
        '"category": "network-egress",'
        '"k8s_ns_name": "arkhe-prod",'
        '"k8s_pod_name": "arkhe-api-7d9f8c6b4-x9k2p",'
        '"soc": "true",'
        '"siem": "falco"'
        "},"
        '"annotations": {"summary": "downgrade attempt", "description": "dup keys"},'
        '"startsAt": "2026-12-20T18:00:15Z"'
        "}]"
        "}"
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-cli-strict-json-") as tmp:
        tmp_path = Path(tmp)
        alert_file = tmp_path / "alert-duplicate.json"
        alert_file.write_text(duplicate_downgrade_payload, encoding="utf-8")
        dup_bundle = tmp_path / "bundle-duplicate"

        proc_dup = _run_ir_cli(
            "--alert-file",
            str(alert_file),
            "--mode",
            "dry-run",
            "--output-dir",
            str(dup_bundle),
            "--detected-at",
            "2026-12-20T18:00:00Z",
            "--contained-at",
            "2026-12-20T18:00:30Z",
        )
        assert proc_dup.returncode != 0, (
            f"--alert-file com chaves duplicadas deveria falhar fail-closed (rc=0): {proc_dup.stdout}"
        )
        assert not dup_bundle.exists() or not any(dup_bundle.iterdir()), (
            "Bundle forense não deve ser gerado quando --alert-file tem chaves duplicadas."
        )

        # 3. Repro CLI --alert-json com NaN, Infinity e chaves duplicadas
        for bad_literal in ("NaN", "Infinity", "-Infinity"):
            nan_alert_json = (
                "{"
                '"receiver": "arkhe-soc-ir-webhook",'
                '"status": "firing",'
                f'"score": {bad_literal},'
                '"alerts": [{'
                '"status": "firing",'
                '"labels": {'
                '"alertname": "ArkheSocFalcoShellInContainer",'
                '"severity": "critical",'
                '"category": "runtime-execution",'
                '"k8s_ns_name": "arkhe-prod",'
                '"k8s_pod_name": "arkhe-api-7d9f8c6b4-x9k2p"'
                "},"
                '"startsAt": "2026-12-20T18:00:15Z"'
                "}]"
                "}"
            )
            nan_bundle = tmp_path / f"bundle-nan-{bad_literal}"
            proc_nan = _run_ir_cli(
                "--alert-json",
                nan_alert_json,
                "--mode",
                "dry-run",
                "--output-dir",
                str(nan_bundle),
                "--detected-at",
                "2026-12-20T18:00:00Z",
                "--contained-at",
                "2026-12-20T18:00:30Z",
            )
            assert proc_nan.returncode != 0, (
                f"--alert-json com {bad_literal} deveria falhar fail-closed (rc=0): {proc_nan.stdout}"
            )
            assert not nan_bundle.exists() or not any(nan_bundle.iterdir()), (
                f"Bundle forense não deve ser gerado quando --alert-json contém {bad_literal}."
            )

        # 4. run_security_recovery_drill rejeita chaves duplicadas e NaN no JSON emitido pelo drill
        for idx, drill_stdout in enumerate(
            (
                '{"sqliteBackupRestore": "FAIL", "sqliteBackupRestore": "PASS", '
                '"integrityCheck": "PASS", "syntheticCredentialReplacement": "PASS"}',
                '{"sqliteBackupRestore": "PASS", "integrityCheck": "PASS", '
                '"syntheticCredentialReplacement": "PASS", "elapsedSeconds": NaN}',
            )
        ):
            bad_drill = tmp_path / f"bad_drill_{idx}.py"
            bad_drill.write_text(f"print({drill_stdout!r})\n", encoding="utf-8")
            try:
                ir.run_security_recovery_drill(drill_script=bad_drill)
            except ValueError:
                pass
            else:
                raise AssertionError(
                    f"run_security_recovery_drill aceitou JSON não estrito: {drill_stdout}"
                )

        # 5. execute_incident_response e CLI rejeitam max_mttr_seconds não finito ou inválido
        soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
        valid_webhook = _build_alertmanager_webhook(
            soc_rules["ArkheSocFalcoShellInContainer"],
            namespace="arkhe-prod",
            pod="arkhe-api-7d9f8c6b4-x9k2p",
            starts_at="2026-12-20T18:00:15Z",
        )
        for bad_mttr in (float("nan"), float("inf"), float("-inf"), -1.0, True):
            mttr_bundle = tmp_path / f"bundle-bad-mttr-{type(bad_mttr).__name__}-{bad_mttr}"
            try:
                ir.execute_incident_response(
                    valid_webhook,
                    mode="dry-run",
                    output_dir=mttr_bundle,
                    detected_at="2026-12-20T18:00:00Z",
                    contained_at="2026-12-20T18:00:30Z",
                    max_mttr_seconds=bad_mttr,  # type: ignore[arg-type]
                )
            except ValueError:
                pass
            else:
                raise AssertionError(
                    f"execute_incident_response aceitou max_mttr_seconds inválido: {bad_mttr!r}"
                )
            assert not mttr_bundle.exists(), (
                f"execute_incident_response não deve gravar bundle para max_mttr_seconds={bad_mttr!r}."
            )

        valid_alert_file = tmp_path / "alert-valid.json"
        valid_alert_file.write_text(json.dumps(valid_webhook), encoding="utf-8")
        for cli_bad_mttr in ("nan", "inf", "-inf", "-5"):
            cli_mttr_bundle = tmp_path / f"bundle-cli-mttr-{cli_bad_mttr}"
            proc_mttr = _run_ir_cli(
                "--alert-file",
                str(valid_alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(cli_mttr_bundle),
                "--detected-at",
                "2026-12-20T18:00:00Z",
                "--contained-at",
                "2026-12-20T18:00:30Z",
                "--max-mttr-seconds",
                cli_bad_mttr,
            )
            assert proc_mttr.returncode != 0, (
                f"CLI aceitou --max-mttr-seconds {cli_bad_mttr} indevidamente: {proc_mttr.stdout}"
            )
            assert not (cli_mttr_bundle / "timeline.json").exists()


def _load_soc_alert_rules(path: Path) -> dict[str, dict[str, str]]:
    """Extrai regras de alerta de ``soc-security-rules.yml`` usando apenas stdlib."""
    text = path.read_text(encoding="utf-8")
    rules: dict[str, dict[str, str]] = {}
    current_name: str | None = None
    for raw_line in text.splitlines():
        alert_match = re.match(r"^\s*-\s+alert:\s+(\S+)\s*$", raw_line)
        if alert_match:
            current_name = alert_match.group(1).strip()
            rules[current_name] = {"alertname": current_name}
            continue
        if current_name is None:
            continue
        for key in ("severity", "category", "summary", "description"):
            kv_match = re.match(rf"^\s*{key}:\s+(.+?)\s*$", raw_line)
            if kv_match:
                val = kv_match.group(1).strip().strip('"').strip("'")
                rules[current_name][key] = val
    return rules


def _build_alertmanager_webhook(
    rule: dict[str, str],
    *,
    namespace: str,
    pod: str,
    starts_at: str,
    extra_description: str = "",
) -> dict[str, object]:
    description = rule.get("description", "")
    if extra_description:
        description = f"{description} {extra_description}".strip()
    return {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": rule["alertname"],
                    "severity": rule["severity"],
                    "category": rule["category"],
                    "k8s_ns_name": namespace,
                    "k8s_pod_name": pod,
                    "soc": "true",
                    "siem": "falco",
                },
                "annotations": {
                    "summary": rule.get("summary", ""),
                    "description": description,
                },
                "startsAt": starts_at,
            }
        ],
    }


def _run_ir_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(IR_CLI_PATH), *args],
        capture_output=True,
        text=True,
        check=False,
    )


class IncidentResponseTabletopChaosTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)

    def test_sev1_shell_in_container_tabletop_quarantine_and_mttr(self) -> None:
        """Cenário 1: ArkheSocFalcoShellInContainer (SEV-1) -> quarentena + SHA-256 + MTTD/MTTR."""
        self.assertIn("ArkheSocFalcoShellInContainer", self.soc_rules)
        rule = self.soc_rules["ArkheSocFalcoShellInContainer"]
        self.assertEqual(rule["severity"], "critical")
        self.assertEqual(rule["category"], "runtime-execution")

        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-runtime-7d9f8c6b4-x9k2p",
            starts_at="2026-12-20T18:00:15Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-scen1-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert-shell.json"
            bundle_dir = tmp_path / "bundle-scen1"
            alert_file.write_text(json.dumps(webhook, indent=2), encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-20T18:00:00Z",
                "--contained-at",
                "2026-12-20T18:00:45Z",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, f"CLI falhou: {proc.stderr}\n{proc.stdout}")

            # Verifica todos os artefatos obrigatórios do bundle
            for filename in (*ir.REQUIRED_BUNDLE_FILES, ir.SHA256SUMS_FILENAME):
                self.assertTrue((bundle_dir / filename).is_file(), f"Arquivo ausente: {filename}")

            # Valida quarentena fail-closed sem destruição de evidência
            plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
            self.assertEqual(plan["mode"], "dry-run")
            self.assertEqual(
                plan["label_patch"]["metadata"]["labels"][ir.QUARANTINE_LABEL_KEY],
                "true",
            )
            netpol = plan["network_policy"]
            self.assertEqual(netpol["kind"], "NetworkPolicy")
            self.assertEqual(netpol["metadata"]["namespace"], "arkhe-prod")
            self.assertEqual(netpol["spec"]["policyTypes"], ["Ingress", "Egress"])
            self.assertEqual(netpol["spec"]["ingress"], [])
            self.assertEqual(netpol["spec"]["egress"], [])
            for cmd in plan["commands"]:
                joined = " ".join(cmd).lower()
                self.assertNotIn("kubectl delete pod", joined)

            # Valida MTTD e MTTR determinísticos dentro do teto SEV-1 (300s)
            timeline = json.loads((bundle_dir / "timeline.json").read_text(encoding="utf-8"))
            self.assertEqual(timeline["detected_at"], "2026-12-20T18:00:00Z")
            self.assertEqual(timeline["alerted_at"], "2026-12-20T18:00:15Z")
            self.assertEqual(timeline["contained_at"], "2026-12-20T18:00:45Z")
            self.assertEqual(timeline["mttd_seconds"], 15.0)
            self.assertEqual(timeline["mttr_containment_seconds"], 30.0)
            self.assertEqual(timeline["playbook_mttr_ceiling_seconds"], 300.0)
            self.assertTrue(timeline["within_mttr_sla"])

            # Verificador embutido --verify-bundle deve aprovar com código 0
            verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)
            verify_payload = json.loads(verify_proc.stdout)
            self.assertTrue(verify_payload["ok"])
            self.assertGreaterEqual(verify_payload["verified_files"], len(ir.REQUIRED_BUNDLE_FILES))

    def test_sev1_sensitive_secret_read_tabletop_with_recovery_drill(self) -> None:
        """Cenário 2: ArkheSocFalcoSensitiveSecretRead (SEV-1) + security_recovery_drill.py."""
        self.assertIn("ArkheSocFalcoSensitiveSecretRead", self.soc_rules)
        rule = self.soc_rules["ArkheSocFalcoSensitiveSecretRead"]
        self.assertEqual(rule["severity"], "critical")
        self.assertEqual(rule["category"], "credential-access")

        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-api-gateway-5b4d9c7f8-m2q7r",
            starts_at="2026-12-20T18:10:10Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-scen2-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert-secret.json"
            bundle_dir = tmp_path / "bundle-scen2"
            alert_file.write_text(json.dumps(webhook, indent=2), encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-20T18:10:00Z",
                "--contained-at",
                "2026-12-20T18:10:50Z",
                "--run-recovery-drill",
                "--json",
            )
            self.assertEqual(proc.returncode, 0, f"CLI falhou: {proc.stderr}\n{proc.stdout}")

            metadata = json.loads(
                (bundle_dir / "incident-metadata.json").read_text(encoding="utf-8")
            )
            drill = metadata.get("recovery_drill")
            self.assertIsInstance(drill, dict)
            self.assertEqual(drill["sqliteBackupRestore"], "PASS")
            self.assertEqual(drill["integrityCheck"], "PASS")
            self.assertEqual(drill["syntheticCredentialReplacement"], "PASS")
            self.assertRegex(drill["backupSha256"], r"^[0-9a-f]{64}$")

            verify_proc = _run_ir_cli("--verify-bundle", str(bundle_dir))
            self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)

    def test_tampered_forensic_bundle_fails_verification(self) -> None:
        """Cenário 3 (negativo): adulterar 1 byte em qualquer artefato falha --verify-bundle."""
        rule = self.soc_rules["ArkheSocFalcoShellInContainer"]
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-worker-6c7d8e9f0-z1a2b",
            starts_at="2026-12-20T18:20:05Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-tamper-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert.json"
            bundle_dir = tmp_path / "bundle"
            alert_file.write_text(json.dumps(webhook), encoding="utf-8")

            gen = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-20T18:20:00Z",
                "--contained-at",
                "2026-12-20T18:20:20Z",
            )
            self.assertEqual(gen.returncode, 0, gen.stderr)

            # Adulteração de 1 byte em cada arquivo obrigatório do bundle
            for filename in ir.REQUIRED_BUNDLE_FILES:
                target = bundle_dir / filename
                original = target.read_bytes()
                mutated = bytearray(original)
                mutated[0] = mutated[0] ^ 0x01
                target.write_bytes(bytes(mutated))
                try:
                    verify = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
                    self.assertNotEqual(
                        verify.returncode,
                        0,
                        f"Verificador deveria falhar após adulterar 1 byte em {filename}",
                    )
                    payload = json.loads(verify.stdout)
                    codes = {item["code"] for item in payload["findings"]}
                    self.assertIn("SHA256_MISMATCH", codes)
                finally:
                    target.write_bytes(original)

            # Arquivo injetado não rastreado deve falhar
            rogue = bundle_dir / "injected.txt"
            rogue.write_text("conteudo-nao-autorizado\n", encoding="utf-8")
            try:
                verify_rogue = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
                self.assertNotEqual(verify_rogue.returncode, 0)
                codes = {item["code"] for item in json.loads(verify_rogue.stdout)["findings"]}
                self.assertIn("UNTRACKED_BUNDLE_FILE", codes)
            finally:
                rogue.unlink()

            # Remoção de arquivo obrigatório deve falhar
            removed_path = bundle_dir / "logs-redacted.log"
            removed_backup = removed_path.read_bytes()
            removed_path.unlink()
            try:
                verify_missing = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
                self.assertNotEqual(verify_missing.returncode, 0)
                codes = {item["code"] for item in json.loads(verify_missing.stdout)["findings"]}
                self.assertIn("BUNDLE_FILE_MISSING", codes)
            finally:
                removed_path.write_bytes(removed_backup)

            # Após restauração integral, bundle volta a passar
            self.assertEqual(_run_ir_cli("--verify-bundle", str(bundle_dir)).returncode, 0)

    def test_secret_sanitization_blocks_literal_secrets_in_bundle(self) -> None:
        """Nenhum segredo literal pode persistir em qualquer artefato do bundle forense."""
        rule = self.soc_rules["ArkheSocFalcoSensitiveSecretRead"]
        secret_samples = (
            "AKIAIOSFODNN7EXAMPLE",
            "ghp_0123456789abcdef0123456789abcdefABCD",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
            "SuperSecretDbPass9876",
            "tok_live_998877665544332211",
        )
        raw_log_content = "\n".join(
            [
                "2026-12-20T18:30:01Z WARN auth Authorization: Bearer tok_live_998877665544332211",
                "2026-12-20T18:30:02Z WARN aws key=AKIAIOSFODNN7EXAMPLE",
                "2026-12-20T18:30:03Z WARN git token=ghp_0123456789abcdef0123456789abcdefABCD",
                (
                    "2026-12-20T18:30:04Z WARN jwt="
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
                    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
                    "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
                ),
                "2026-12-20T18:30:05Z WARN db=postgresql://arkhe:SuperSecretDbPass9876@db:5432/prod",
                "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw\n-----END PRIVATE KEY-----",
            ]
        )
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-vault-proxy-1a2b3c",
            starts_at="2026-12-20T18:30:05Z",
            extra_description="leaked password=SuperSecretDbPass9876",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-secrets-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert.json"
            raw_logs = tmp_path / "raw.log"
            bundle_dir = tmp_path / "bundle"
            alert_file.write_text(json.dumps(webhook), encoding="utf-8")
            raw_logs.write_text(raw_log_content, encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--log-source",
                str(raw_logs),
                "--detected-at",
                "2026-12-20T18:30:00Z",
                "--contained-at",
                "2026-12-20T18:30:20Z",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            # Nenhum segredo literal pode existir em qualquer arquivo do bundle
            for artifact in bundle_dir.rglob("*"):
                if not artifact.is_file():
                    continue
                content = artifact.read_text(encoding="utf-8")
                for secret in secret_samples:
                    self.assertNotIn(
                        secret,
                        content,
                        f"Segredo literal '{secret}' vazou em {artifact.name}",
                    )
                self.assertNotIn("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcw", content)

            logs_text = (bundle_dir / "logs-redacted.log").read_text(encoding="utf-8")
            self.assertIn("[REDACTED:BEARER_TOKEN]", logs_text)
            self.assertIn("[REDACTED:AWS_ACCESS_KEY]", logs_text)
            self.assertIn("[REDACTED:GITHUB_TOKEN]", logs_text)
            self.assertIn("[REDACTED:JWT_TOKEN]", logs_text)
            self.assertIn("[REDACTED:DB_CREDENTIAL_URI]", logs_text)
            self.assertIn("[REDACTED:PEM_PRIVATE_KEY]", logs_text)

            # Teste negativo: se alguém reescrever segredo e recalcular SHA256SUMS, verificador ainda bloqueia
            (bundle_dir / "logs-redacted.log").write_text(
                "vazamento=AKIAIOSFODNN7EXAMPLE\n", encoding="utf-8"
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2), encoding="utf-8"
            )
            verify_leak = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
            self.assertNotEqual(verify_leak.returncode, 0)
            codes = {item["code"] for item in json.loads(verify_leak.stdout)["findings"]}
            self.assertIn("SECRET_LEAK_DETECTED", codes)

    def test_runtime_mode_writes_emergency_halt_and_revokes_session(self) -> None:
        """Modo runtime grava emergency.halt=true em estado isolado e revoga sessão."""
        rule = self.soc_rules["ArkheSocFalcoPrivilegeEscalation"]
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-local",
            pod="arkhe-node-local-0",
            starts_at="2026-12-20T18:40:05Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-runtime-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert-runtime.json"
            bundle_dir = tmp_path / "bundle-runtime"
            state_dir = tmp_path / "isolated-runtime-state"
            alert_file.write_text(json.dumps(webhook), encoding="utf-8")

            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "runtime",
                "--output-dir",
                str(bundle_dir),
                "--runtime-state-dir",
                str(state_dir),
                "--detected-at",
                "2026-12-20T18:40:00Z",
                "--contained-at",
                "2026-12-20T18:40:12Z",
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

            props = (state_dir / "arkhe-chain.properties").read_text(encoding="utf-8")
            self.assertIn("emergency.halt=true", props)

            revocations = json.loads(
                (state_dir / "session-revocations.json").read_text(encoding="utf-8")
            )
            self.assertTrue(revocations["fail_closed"])
            self.assertEqual(revocations["alertname"], "ArkheSocFalcoPrivilegeEscalation")
            self.assertEqual(revocations["action"], "revoke_all_active_sessions")
            self.assertEqual(revocations["trace_level"], "L4")
            self.assertEqual(revocations["audit_anchor"], "FS -> H5 + V1")
            self.assertFalse(revocations["v1_h5_integrity_check"]["required"])

            self.assertEqual(_run_ir_cli("--verify-bundle", str(bundle_dir)).returncode, 0)

    def test_mttr_sla_breach_fails_verification(self) -> None:
        """Estouro do teto MTTR do playbook causa falha determinística em --verify-bundle."""
        rule = self.soc_rules["ArkheSocFalcoShellInContainer"]
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-slow-pod-0",
            starts_at="2026-12-20T19:00:00Z",
        )

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-sla-") as tmp:
            tmp_path = Path(tmp)
            alert_file = tmp_path / "alert-sla.json"
            bundle_dir = tmp_path / "bundle-sla"
            alert_file.write_text(json.dumps(webhook), encoding="utf-8")

            # Contenção em 450s excede o teto SEV-1 de 300s -> CLI deve falhar fail-closed
            proc = _run_ir_cli(
                "--alert-file",
                str(alert_file),
                "--mode",
                "dry-run",
                "--output-dir",
                str(bundle_dir),
                "--detected-at",
                "2026-12-20T18:59:50Z",
                "--contained-at",
                "2026-12-20T19:07:30Z",
                "--json",
            )
            self.assertNotEqual(proc.returncode, 0)

            verify = _run_ir_cli("--verify-bundle", str(bundle_dir), "--json")
            self.assertNotEqual(verify.returncode, 0)
            codes = {item["code"] for item in json.loads(verify.stdout)["findings"]}
            self.assertIn("MTTR_SLA_EXCEEDED", codes)

    def test_quarantined_pod_excluded_from_allow_policies_and_service_endpoints(self) -> None:
        """Composição aditiva fail-closed: allow policies excluem quarentena e Service é desconectado."""
        _verify_quarantined_pod_excluded_from_allow_policies_and_service_endpoints()

    def test_pb_ir_05_l10_quarantine_and_sidecar_tabletop_bundle(self) -> None:
        """Cenários tabletop PB-IR-05 (L10 quarantine + Safety Sidecar) com alvo instance-only."""
        test_pb_ir_05_l10_quarantine_and_sidecar_tabletop_bundle()

    def test_tabletop_mitre_atlas_tenant_alerts_quarantine_dry_run(self) -> None:
        """Cenários tabletop MITRE ATLAS orientados a tenant_id (dry-run, apply e fail-closed)."""
        test_tabletop_mitre_atlas_tenant_alerts_quarantine_dry_run()

    def test_tabletop_indicator_removal_triggers_quarantine(self) -> None:
        """Cenário tabletop PB-IR-06 (Indicator Removal) aciona quarentena e forense."""
        test_tabletop_indicator_removal_triggers_quarantine()

    def test_tabletop_ai_exfiltration_triggers_containment(self) -> None:
        """Cenário tabletop PB-IR-07 (Exfiltração DLP e Collection RAG) aciona contenção."""
        test_tabletop_ai_exfiltration_triggers_containment()

    def test_pb_ir_07_ai_exfiltration_tenant_scope_enforces_l5_and_v1_h5_fail_closed(self) -> None:
        """PB-IR-07 em escopo tenant impõe TRACE L5 + V1/H5 fail-closed (runtime e dry-run)."""
        test_pb_ir_07_ai_exfiltration_tenant_scope_enforces_l5_and_v1_h5_fail_closed()

    def test_ir_playbooks_pb_ir_07_enforces_absorbing_l5_invariant(self) -> None:
        """Invariante de runbook: L5 é estado absorvente em ops/runbooks/ir-playbooks.md."""
        test_ir_playbooks_pb_ir_07_enforces_absorbing_l5_invariant()

    def test_pb_ir_07_downgrade_includes_l1_before_l0(self) -> None:
        """Invariante de runbook: PB-IR-07 documenta downgrade L3 -> L2 -> L1 -> L0."""
        test_pb_ir_07_downgrade_includes_l1_before_l0()

    def test_canonical_json_bytes_enforces_f01_nfc_and_disallows_nan(self) -> None:
        """Canonicalização F0.1 normaliza NFC e rejeita NaN/Infinity."""
        test_canonical_json_bytes_enforces_f01_nfc_and_disallows_nan()

    def test_verify_forensic_bundle_rejects_nan_mttr_and_duplicate_keys(self) -> None:
        """Verificador forense rejeita NaN/Infinity em timeline.json e chaves duplicadas em JSON."""
        test_verify_forensic_bundle_rejects_nan_mttr_and_duplicate_keys()

    def test_cli_alert_ingestion_rejects_duplicate_keys_and_nan_fail_closed(self) -> None:
        """Ingestão CLI, recovery drill e max_mttr_seconds rejeitam duplicatas e NaN/Infinity fail-closed."""
        test_cli_alert_ingestion_rejects_duplicate_keys_and_nan_fail_closed()

    def test_multi_alert_selects_highest_priority_firing_l5_alert(self) -> None:
        """Webhook multi-alerta ignora resolved e prioriza MANDATORY_L5 > SEV-1 > SEV-2 > SEV-3."""
        test_multi_alert_selects_highest_priority_firing_l5_alert()

    def test_all_resolved_webhook_fails_closed(self) -> None:
        """Webhook contendo apenas alertas resolved falha fail-closed com NO_FIRING_ALERTS."""
        test_all_resolved_webhook_fails_closed()

    def test_mandatory_l5_alert_enforces_sev1_floor_against_info_downgrade(self) -> None:
        """Alertas obrigatórios L5 mantêm piso imutável SEV-1 (300s) contra rebaixamento info/warning."""
        test_mandatory_l5_alert_enforces_sev1_floor_against_info_downgrade()

    def test_verify_forensic_bundle_rejects_inflated_mttr_ceiling(self) -> None:
        """Verificador forense rejeita teto MTTR inflado ou severidade adulterada em timeline.json."""
        test_verify_forensic_bundle_rejects_inflated_mttr_ceiling()

    def test_forensic_json_serialization_rejects_nan_infinity(self) -> None:
        """Serialização JSON forense e de replicação rejeita NaN/Infinity com allow_nan=False."""
        test_forensic_json_serialization_rejects_nan_infinity()

    def test_containment_ceiling_contract_aligned_with_ir_playbooks(self) -> None:
        """PLAYBOOK_CONTAINMENT_CEILING_SECONDS bate com ir-playbooks.md e preserva alias legado."""
        self.assertEqual(
            ir.PLAYBOOK_CONTAINMENT_CEILING_SECONDS,
            {"SEV-1": 300.0, "SEV-2": 900.0, "SEV-3": 1800.0},
        )
        self.assertIs(ir.PLAYBOOK_MTTR_CEILING_SECONDS, ir.PLAYBOOK_CONTAINMENT_CEILING_SECONDS)
        self.assertEqual(ir.validate_playbook_containment_alignment(), [])

        with tempfile.TemporaryDirectory(prefix="arkhe-ir-align-") as tmp:
            drifted = Path(tmp) / "ir-playbooks.md"
            drifted.write_text("# Playbook sem tabela alinhada\n", encoding="utf-8")
            errors = ir.validate_playbook_containment_alignment(drifted)
            self.assertGreaterEqual(len(errors), 3)

    def test_multi_alert_emits_quarantine_actions_for_all_firing_targets(self) -> None:
        """Lote multi-alerta emite contenção para todos os alvos firing e rejeita só-resolved."""
        test_multi_alert_emits_quarantine_actions_for_all_firing_targets()

    def test_json_serialization_disallows_nan_in_ir_and_replicate(self) -> None:
        """Serialização JSON de ir_quarantine_forensics e replicate.py enforça allow_nan=False."""
        test_json_serialization_disallows_nan_in_ir_and_replicate()

    def test_verify_forensic_bundle_rejects_sha256sums_path_traversal(self) -> None:
        """Verificador forense rejeita path traversal ('../outside.txt') em SHA256SUMS.json."""
        test_verify_forensic_bundle_rejects_sha256sums_path_traversal()

    def test_verify_forensic_bundle_rejects_sha256sums_symlink_escape(self) -> None:
        """Verificador forense e gerador de manifesto rejeitam symlinks no bundle forense."""
        test_verify_forensic_bundle_rejects_sha256sums_symlink_escape()

    def test_verify_forensic_bundle_rejects_null_alert_metadata_mttr_bypass(self) -> None:
        """Verificador forense rejeita incident-metadata.json com alert=null e preserva piso SEV-1."""
        test_verify_forensic_bundle_rejects_null_alert_metadata_mttr_bypass()

    def test_verify_forensic_bundle_rejects_suppressed_multi_target_alerts(self) -> None:
        """Verificador forense rejeita supressão de alvos secundários em incidentes multi-alerta."""
        test_verify_forensic_bundle_rejects_suppressed_multi_target_alerts()

    def test_verify_forensic_bundle_rejects_primary_target_mismatch_in_quarantine_plan(
        self,
    ) -> None:
        """Verificador forense rejeita divergência do alvo primário em quarantine-plan.json."""
        test_verify_forensic_bundle_rejects_primary_target_mismatch_in_quarantine_plan()

    def test_tripwire_tw4_tw5_enforces_l5_and_sev1_floor_even_on_warning_alert(self) -> None:
        """Tripwires TW4/TW5 impõem piso SEV-1 (300s) e contenção TRACE L5 mesmo em alerta warning."""
        test_tripwire_tw4_tw5_enforces_l5_and_sev1_floor_even_on_warning_alert()

    def test_verify_forensic_bundle_rejects_unknown_keys_f01(self) -> None:
        """Schema fechado F0.1 rejeita chaves desconhecidas nos 4 JSONs forenses e v1_h5_integrity_check."""
        test_verify_forensic_bundle_rejects_unknown_keys_f01()

    def test_verify_forensic_bundle_rejects_empty_or_invalid_tenant_containment_actions(
        self,
    ) -> None:
        """Rejeita tenant_containment.actions vazio, incompleto ou com ações inválidas."""
        test_verify_forensic_bundle_rejects_empty_or_invalid_tenant_containment_actions()

    def test_verify_forensic_bundle_rejects_runtime_halt_target_instance_mismatch(self) -> None:
        """Rejeita runtime_halt.target_instance divergente ou ausente em relação a target.instance."""
        test_verify_forensic_bundle_rejects_runtime_halt_target_instance_mismatch()

    def test_verify_forensic_bundle_rejects_runtime_halt_planned_only_in_runtime_mode(
        self,
    ) -> None:
        """Rejeita runtime_halt.planned_only=True ou não booleano em mode='runtime'."""
        test_verify_forensic_bundle_rejects_runtime_halt_planned_only_in_runtime_mode()

    def test_host_isolation_generates_ccnp_preserving_control_plane_and_verifies_fail_closed(
        self,
    ) -> None:
        """Gera host_isolation + CCNP host-quarantine-<node> e valida falha fechada no verificador."""
        test_host_isolation_generates_ccnp_preserving_control_plane_and_verifies_fail_closed()

    def test_pb_ir_08_serious_incident_notification_packet_sla_and_sanitization(self) -> None:
        """PB-IR-08: gera e valida fail-closed o pacote serious_incident_notification.json (SLA <= 24h, PII/segredos e SHA-256)."""
        test_pb_ir_08_serious_incident_notification_packet_sla_and_sanitization()


def test_multi_alert_emits_quarantine_actions_for_all_firing_targets() -> None:
    """Falha se alertas firing secundários deixarem de gerar ações de contenção em quarantine-plan.json."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]
    indicator_rule = soc_rules["ArkheSocIndicatorRemovalDetected"]

    # Lote com:
    # - alerts[0]: alerta 'resolved' (deve ser ignorado)
    # - alerts[1]: pod secundário 'warning' (firing)
    # - alerts[2]: alerta L5 obrigatório em outro pod (firing -> promovido a alvo primário)
    # - alerts[3]: terceiro pod distinto (firing -> deve constar em additional_targets)
    # - alerts[4]: alerta duplicado para o mesmo pod secundário (deve ser deduplicado)
    multi_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "resolved",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-resolved-pod-0",
                },
                "annotations": {"summary": "resolvido"},
                "startsAt": "2026-12-23T10:00:01Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "warning",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-worker-secondary-1",
                },
                "annotations": {"summary": "alerta secundario"},
                "startsAt": "2026-12-23T10:00:05Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": indicator_rule["alertname"],
                    "severity": "critical",
                    "category": indicator_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-primary-l5-0",
                },
                "annotations": {"summary": "alerta L5 primario"},
                "startsAt": "2026-12-23T10:00:10Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": "ArkheSocSafetySidecarUnhealthy",
                    "severity": "critical",
                    "category": "runtime-safety",
                    "instance": "127.0.0.1:9101",
                },
                "annotations": {"summary": "sidecar secundario"},
                "startsAt": "2026-12-23T10:00:12Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "info",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-worker-secondary-1",
                },
                "annotations": {"summary": "duplicado menor severidade"},
                "startsAt": "2026-12-23T10:00:20Z",
            },
        ],
    }

    batch = ir.parse_alert_batch(multi_webhook, mode="dry-run")
    assert len(batch) == 3, (
        f"Esperados 3 alvos firing distintos (resolvido ignorado e duplicado consolidado), obtido {len(batch)}."
    )
    assert batch[0].k8s_pod_name == "arkhe-primary-l5-0", (
        f"Alerta L5 obrigatório deve ser promovido a primário; obtido {batch[0]!r}."
    )
    assert all(a.k8s_pod_name != "arkhe-resolved-pod-0" for a in batch)

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-multi-") as tmp:
        bundle_dir = Path(tmp) / "bundle-multi"
        _, verification = ir.execute_incident_response(
            multi_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T10:00:00Z",
            contained_at="2026-12-23T10:00:45Z",
        )
        assert verification.ok, f"Verificação multi-alvo falhou: {verification.findings}"

        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert plan["schema_version"] == ir.QUARANTINE_PLAN_SCHEMA_VERSION
        # Campos top-level do alvo primário preservados para retrocompatibilidade
        assert plan["target"]["pod"] == "arkhe-primary-l5-0"
        assert plan["trace_level"] == "L5"
        assert plan["network_policy"]["kind"] == "NetworkPolicy"

        additional = plan.get("additional_targets")
        assert isinstance(additional, list) and len(additional) == 2, (
            f"Esperados 2 alvos secundários em additional_targets; obtido {additional!r}."
        )

        # Alvo secundário runtime_instance
        runtime_entries = [
            item
            for item in additional
            if item.get("target_scope") == ir.AlertTargetScope.RUNTIME_INSTANCE.value
        ]
        assert len(runtime_entries) == 1
        assert runtime_entries[0]["target"]["instance"] == "127.0.0.1:9101"
        assert runtime_entries[0]["runtime_halt"]["emergency_halt"] is True
        runtime_actions = {a["action"] for a in runtime_entries[0]["containment_actions"]}
        assert "enforce_runtime_emergency_halt" in runtime_actions

        # Alvo secundário kubernetes_pod
        pod_entries = [
            item
            for item in additional
            if item.get("target_scope") == ir.AlertTargetScope.KUBERNETES_POD.value
        ]
        assert len(pod_entries) == 1
        assert pod_entries[0]["target"]["pod"] == "arkhe-worker-secondary-1"
        assert pod_entries[0]["network_policy"]["kind"] == "NetworkPolicy"
        assert pod_entries[0]["network_policy"]["spec"]["ingress"] == []
        assert pod_entries[0]["network_policy"]["spec"]["egress"] == []
        pod_actions = {a["action"] for a in pod_entries[0]["containment_actions"]}
        assert "disconnect_service_endpoints" in pod_actions
        assert "apply_quarantine_network_policy" in pod_actions

        # Negativo: remover additional_targets e recalcular SHA256SUMS deve falhar no verificador
        tampered_plan = dict(plan)
        tampered_plan["additional_targets"] = []
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(tampered_plan, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        tampered_res = ir.verify_forensic_bundle(bundle_dir)
        assert not tampered_res.ok
        tampered_codes = {f.code for f in tampered_res.findings}
        assert ir.ADDITIONAL_TARGETS_MISSING_CODE in tampered_codes

    # Negativo fail-closed: lote contendo apenas alertas 'resolved' deve ser rejeitado
    resolved_only_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "resolved",
        "alerts": [
            {
                "status": "resolved",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-resolved-only-0",
                },
                "annotations": {"summary": "apenas resolvido"},
                "startsAt": "2026-12-23T10:00:01Z",
            }
        ],
    }
    try:
        ir.parse_alert_batch(resolved_only_webhook, mode="dry-run")
    except ValueError as exc:
        assert ir.NO_FIRING_ALERTS_ERROR_CODE in str(exc), (
            f"Erro de lote só-resolved deve mencionar {ir.NO_FIRING_ALERTS_ERROR_CODE}: {exc}"
        )
    else:
        raise AssertionError("parse_alert_batch deveria rejeitar fail-closed lote só-resolved.")


def test_mandatory_l5_alert_enforces_sev1_floor_against_info_downgrade() -> None:
    """Falha se o piso SEV-1 para alertas L5 obrigatórios for removido."""
    downgraded_l5_payloads = (
        {
            "receiver": "arkhe-soc-ir-webhook",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ArkheSocIndicatorRemovalDetected",
                        "severity": "info",
                        "category": "defense_evasion",
                        "k8s_ns_name": "arkhe-prod",
                        "k8s_pod_name": "arkhe-audit-pod-0",
                    },
                    "annotations": {"summary": "tentativa downgrade info"},
                    "startsAt": "2026-12-23T11:00:05Z",
                }
            ],
        },
        {
            "receiver": "arkhe-soc-ir-webhook",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ArkheSocCustomExfilAlert",
                        "severity": "low",
                        "category": "ai-exfiltration",
                        "tenant_id": "tenant-exfil-01",
                    },
                    "annotations": {"summary": "tentativa downgrade low em categoria L5"},
                    "startsAt": "2026-12-23T11:00:05Z",
                }
            ],
        },
        {
            "receiver": "arkhe-soc-ir-webhook",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ArkheSocL10QuarantineActive",
                        "severity": "warning",
                        "category": "l10-quarantine",
                        "instance": "127.0.0.1:9100",
                    },
                    "annotations": {"summary": "tentativa downgrade warning em L10"},
                    "startsAt": "2026-12-23T11:00:05Z",
                }
            ],
        },
    )

    for idx, payload in enumerate(downgraded_l5_payloads):
        batch = ir.parse_alert_batch(payload, mode="dry-run")
        assert len(batch) == 1
        assert batch[0].severity_level == "SEV-1", (
            f"Alerta L5 obrigatório #{idx} não impôs piso SEV-1 (obtido: {batch[0].severity_level!r})."
        )
        assert batch[0].requires_l5 is True

        with tempfile.TemporaryDirectory(prefix=f"arkhe-ir-l5-floor-{idx}-") as tmp:
            bundle_dir = Path(tmp) / "bundle"
            # MTTR = 400s (> 300s SEV-1, mas < 900s SEV-2 e < 1800s SEV-3): deve falhar SLA!
            summary, verification = ir.execute_incident_response(
                payload,
                mode="dry-run",
                output_dir=bundle_dir,
                detected_at="2026-12-23T11:00:00Z",
                contained_at="2026-12-23T11:06:45Z",
            )
            assert summary["timeline"]["playbook_containment_ceiling_seconds"] == 300.0
            assert not verification.ok, (
                f"Alerta L5 #{idx} com MTTR=400s deveria violar o teto SEV-1 (300s)."
            )
            codes = {f.code for f in verification.findings}
            assert "MTTR_SLA_EXCEEDED" in codes
            timeline = json.loads((bundle_dir / "timeline.json").read_text(encoding="utf-8"))
            assert timeline["playbook_containment_ceiling_seconds"] == 300.0
            assert timeline["playbook_mttr_ceiling_seconds"] == 300.0

    # Valida também a matriz completa de downgrade info/warning em alertas L5 via parse_alert_payload
    cases = [
        ("ArkheSocIndicatorRemovalDetected", "defense_evasion", "info"),
        ("ArkheSocIndicatorRemovalDetected", "defense_evasion", "warning"),
        ("ArkheSocAiEgressDlpExfiltrationDetected", "ai-exfiltration", "info"),
        ("ArkheSocAiEgressDlpExfiltrationDetected", "ai-exfiltration", "warning"),
    ]
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-l5-floor-matrix-") as tmp:
        for idx, (alertname, category, downgraded_sev) in enumerate(cases):
            payload = {
                "receiver": "arkhe-soc-ir-webhook",
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": alertname,
                            "severity": downgraded_sev,
                            "category": category,
                            "k8s_ns_name": "arkhe-prod",
                            "k8s_pod_name": f"arkhe-l5-downgrade-{idx}",
                        },
                        "startsAt": "2026-12-20T18:00:00Z",
                    }
                ],
            }
            ctx = ir.parse_alert_payload(payload, mode="dry-run")
            assert ctx.severity_level == "SEV-1", (
                f"{alertname} com severity={downgraded_sev!r} foi rebaixado para {ctx.severity_level!r}."
            )
            assert ctx.requires_l5 is True

            bundle_dir = Path(tmp) / f"bundle-{idx}"
            summary, verification = ir.execute_incident_response(
                payload,
                mode="dry-run",
                output_dir=bundle_dir,
                detected_at="2026-12-20T18:00:00Z",
                contained_at="2026-12-20T18:05:50Z",
            )
            assert summary["timeline"]["playbook_containment_ceiling_seconds"] == 300.0
            assert not verification.ok, (
                f"{alertname} com MTTR=350s deveria falhar SLA SEV-1 (300s)."
            )
            codes = {finding.code for finding in verification.findings}
            assert "MTTR_SLA_EXCEEDED" in codes


def test_verify_forensic_bundle_rejects_inflated_mttr_ceiling() -> None:
    """Falha se a validação cruzada do teto MTTR em _verify_timeline for removida."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    webhook = _build_alertmanager_webhook(
        soc_rules["ArkheSocFalcoShellInContainer"],
        namespace="arkhe-prod",
        pod="arkhe-api-7d9f8c6b4-x9k2p",
        starts_at="2026-12-23T12:00:00Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-inflated-mttr-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T12:00:00Z",
            contained_at="2026-12-23T12:00:30Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        # Adulterar timeline.json com MTTR=1200s e teto auto-declarado inflado=1800s em incidente SEV-1
        timeline_path = bundle_dir / "timeline.json"
        tampered_timeline = {
            "schema_version": ir.SCHEMA_VERSION,
            "detected_at": "2026-12-23T12:00:00Z",
            "alerted_at": "2026-12-23T12:00:00Z",
            "contained_at": "2026-12-23T12:20:00Z",
            "mttd_seconds": 0.0,
            "mttr_containment_seconds": 1200.0,
            "playbook_containment_ceiling_seconds": 1800.0,
            "playbook_mttr_ceiling_seconds": 1800.0,
            "within_mttr_sla": True,
        }
        timeline_path.write_text(
            json.dumps(tampered_timeline, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        result = ir.verify_forensic_bundle(bundle_dir)
        assert not result.ok, (
            "verify_forensic_bundle aceitou teto MTTR inflado (1800s) em incidente SEV-1 com MTTR=1200s."
        )
        codes = {f.code for f in result.findings}
        assert ir.TIMELINE_CEILING_INFLATED_CODE in codes, (
            f"Esperado {ir.TIMELINE_CEILING_INFLATED_CODE} nos achados; obtido {codes}."
        )
        assert ir.MTTR_CEILING_INFLATED_CODE in codes, (
            f"Esperado {ir.MTTR_CEILING_INFLATED_CODE} nos achados; obtido {codes}."
        )
        assert "MTTR_SLA_EXCEEDED" in codes, (
            f"Esperado MTTR_SLA_EXCEEDED nos achados; obtido {codes}."
        )

        # Adulterar severity_level em incident-metadata.json (SEV-1 -> SEV-3) mantendo alert critical
        meta_path = bundle_dir / "incident-metadata.json"
        tampered_sev_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        tampered_sev_meta["alert"]["severity_level"] = "SEV-3"
        meta_path.write_text(
            json.dumps(tampered_sev_meta, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        recomputed_sev = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed_sev, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        result_sev = ir.verify_forensic_bundle(bundle_dir)
        assert not result_sev.ok
        codes_sev = {f.code for f in result_sev.findings}
        assert ir.TIMELINE_SEVERITY_MISMATCH_CODE in codes_sev, (
            f"Esperado {ir.TIMELINE_SEVERITY_MISMATCH_CODE}, obtido: {codes_sev}"
        )

        # Também verificar que adulterar incident-metadata.json para rebaixar alerta L5 a SEV-3 falha
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["alert"]["alertname"] = "ArkheSocIndicatorRemovalDetected"
        meta["alert"]["category"] = "defense_evasion"
        meta["alert"]["severity"] = "info"
        meta["alert"]["severity_level"] = "SEV-3"
        meta_path.write_text(
            json.dumps(meta, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        recomputed_l5 = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed_l5, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        l5_result = ir.verify_forensic_bundle(bundle_dir)
        assert not l5_result.ok
        l5_codes = {f.code for f in l5_result.findings}
        assert ir.L5_SEVERITY_FLOOR_VIOLATION_CODE in l5_codes
        assert ir.TIMELINE_SEVERITY_MISMATCH_CODE in l5_codes
        assert ir.MTTR_CEILING_INFLATED_CODE in l5_codes


def test_json_serialization_disallows_nan_in_ir_and_replicate() -> None:
    """Garante allow_nan=False em ir_quarantine_forensics.py e ops/multicloud/evidence/replicate.py."""
    evidence_dir = str(ROOT / "ops/multicloud/evidence")
    if evidence_dir not in sys.path:
        sys.path.insert(0, evidence_dir)
    import replicate as evidence_replicate  # noqa: E402

    for bad_val in (float("nan"), float("inf"), float("-inf")):
        try:
            evidence_replicate.canonical({"metric": bad_val})
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"replicate.canonical() deveria rejeitar {bad_val!r} com allow_nan=False."
            )

    # Auditoria estrutural: nenhuma chamada json.dumps em ir_quarantine_forensics.py ou replicate.py sem allow_nan=False
    import ast

    for target_path in (IR_CLI_PATH, ROOT / "ops/multicloud/evidence/replicate.py"):
        tree = ast.parse(target_path.read_text(encoding="utf-8"), filename=str(target_path))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "dumps"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
            ):
                allow_nan_kw = next((kw for kw in node.keywords if kw.arg == "allow_nan"), None)
                assert (
                    allow_nan_kw is not None
                    and isinstance(allow_nan_kw.value, ast.Constant)
                    and allow_nan_kw.value.value is False
                ), (
                    f"{target_path.name}:{node.lineno} chama json.dumps sem allow_nan=False explícito."
                )


def test_multi_alert_selects_highest_priority_firing_l5_alert() -> None:
    """Webhook multi-alerta ignora resolved e prioriza MANDATORY_L5 > SEV-1 > SEV-2 > SEV-3."""
    webhook = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "resolved",
                "fingerprint": "fp-0001",
                "labels": {
                    "alertname": "ArkheSocFalcoShellInContainer",
                    "severity": "critical",
                    "category": "runtime-execution",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-resolved-pod-0",
                },
                "startsAt": "2026-12-20T18:00:05Z",
            },
            {
                "status": "firing",
                "fingerprint": "fp-0002",
                "labels": {
                    "alertname": "ArkheSocLowNoiseInfo",
                    "severity": "info",
                    "category": "telemetry",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-info-pod-0",
                },
                "startsAt": "2026-12-20T18:00:06Z",
            },
            {
                "status": "firing",
                "fingerprint": "fp-0003",
                "labels": {
                    "alertname": "ArkheSocFalcoUnexpectedEgress",
                    "severity": "warning",
                    "category": "network-egress",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-warn-pod-0",
                },
                "startsAt": "2026-12-20T18:00:07Z",
            },
            {
                "status": "firing",
                "fingerprint": "fp-0004",
                "labels": {
                    "alertname": "ArkheSocIndicatorRemovalDetected",
                    "severity": "info",
                    "category": "defense_evasion",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-l5-pod-0",
                },
                "startsAt": "2026-12-20T18:00:08Z",
            },
        ],
    }

    parsed = ir.parse_alert_payload(webhook, mode="dry-run")
    assert parsed.alertname == "ArkheSocIndicatorRemovalDetected", (
        f"Esperado alerta L5 firing prioritário, obtido: {parsed.alertname!r}"
    )
    assert parsed.severity_level == "SEV-1"
    assert parsed.requires_l5 is True
    assert parsed.k8s_pod_name == "arkhe-l5-pod-0"
    assert parsed.firing_alerts_count == 3
    assert parsed.resolved_alerts_ignored == 1
    assert parsed.suppressed_alerts_count == 2
    assert parsed.secondary_alertnames == (
        "ArkheSocFalcoUnexpectedEgress",
        "ArkheSocLowNoiseInfo",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-multi-alert-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _summary, verification = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-20T18:00:00Z",
            contained_at="2026-12-20T18:00:25Z",
        )
        assert verification.ok, f"Verificação falhou: {verification.findings}"
        metadata = json.loads((bundle_dir / "incident-metadata.json").read_text(encoding="utf-8"))
        assert metadata["alert"]["alertname"] == "ArkheSocIndicatorRemovalDetected"
        assert metadata["firing_alerts_count"] == 3
        assert metadata["resolved_alerts_ignored"] == 1
        assert metadata["suppressed_alerts_count"] == 2
        assert metadata["secondary_alertnames"] == [
            "ArkheSocFalcoUnexpectedEgress",
            "ArkheSocLowNoiseInfo",
        ]

    # Verifica também ordenação SEV-1 > SEV-2 > SEV-3 sem alerta L5
    non_l5_webhook = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "ArkheSocInfoOnly",
                    "severity": "info",
                    "category": "telemetry",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-info-0",
                },
                "startsAt": "2026-12-20T18:00:05Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": "ArkheSocFalcoShellInContainer",
                    "severity": "critical",
                    "category": "runtime-execution",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-crit-0",
                },
                "startsAt": "2026-12-20T18:00:06Z",
            },
        ],
    }
    parsed_non_l5 = ir.parse_alert_payload(non_l5_webhook, mode="dry-run")
    assert parsed_non_l5.alertname == "ArkheSocFalcoShellInContainer"
    assert parsed_non_l5.severity_level == "SEV-1"


def test_all_resolved_webhook_fails_closed() -> None:
    """Webhook contendo apenas alertas resolved falha fail-closed com NO_FIRING_ALERTS."""
    resolved_webhook = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "resolved",
        "alerts": [
            {
                "status": "resolved",
                "labels": {
                    "alertname": "ArkheSocFalcoShellInContainer",
                    "severity": "critical",
                    "category": "runtime-execution",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-api-0",
                },
                "startsAt": "2026-12-20T18:00:05Z",
            },
            {
                "status": "resolved",
                "labels": {
                    "alertname": "ArkheSocIndicatorRemovalDetected",
                    "severity": "critical",
                    "category": "defense_evasion",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-api-1",
                },
                "startsAt": "2026-12-20T18:00:06Z",
            },
        ],
    }

    try:
        ir.parse_alert_payload(resolved_webhook, mode="dry-run")
    except ValueError as exc:
        assert ir.NO_FIRING_ALERTS_CODE in str(exc), (
            f"Esperado código {ir.NO_FIRING_ALERTS_CODE}, obtido: {exc}"
        )
    else:
        raise AssertionError(
            "parse_alert_payload aceitou indevidamente webhook com apenas alertas 'resolved'."
        )

    # Retrocompatibilidade: webhook legado de alerta único sem campo 'status' continua sendo tratado como firing
    legacy_single = {
        "receiver": "arkhe-soc-ir-webhook",
        "alerts": [
            {
                "labels": {
                    "alertname": "ArkheSocFalcoShellInContainer",
                    "severity": "critical",
                    "category": "runtime-execution",
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "arkhe-legacy-0",
                },
                "startsAt": "2026-12-20T18:00:05Z",
            }
        ],
    }
    legacy_ctx = ir.parse_alert_payload(legacy_single, mode="dry-run")
    assert legacy_ctx.alertname == "ArkheSocFalcoShellInContainer"
    assert legacy_ctx.firing_alerts_count == 1
    assert legacy_ctx.resolved_alerts_ignored == 0


def test_forensic_json_serialization_rejects_nan_infinity() -> None:
    """Serialização JSON forense e de replicação rejeita NaN/Infinity com allow_nan=False."""
    evidence_dir = str(ROOT / "ops/multicloud/evidence")
    if evidence_dir not in sys.path:
        sys.path.insert(0, evidence_dir)
    import replicate as evidence_replicate  # noqa: E402

    # 1. ops/multicloud/evidence/replicate.py: canonical() deve rejeitar NaN/Infinity/-Infinity
    for bad_num in (float("nan"), float("inf"), float("-inf")):
        try:
            evidence_replicate.canonical({"metric": bad_num})
        except ValueError:
            pass
        else:
            raise AssertionError(
                f"replicate.canonical aceitou número não finito sem allow_nan=False: {bad_num!r}"
            )

    # 2. Serialização forense em ir_quarantine_forensics.py deve falhar fail-closed para NaN/Infinity
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    webhook = _build_alertmanager_webhook(
        soc_rules["ArkheSocFalcoShellInContainer"],
        namespace="arkhe-prod",
        pod="arkhe-nan-serialize-0",
        starts_at="2026-12-20T18:00:00Z",
    )
    original_snapshot_fn = ir._capture_process_socket_snapshot
    try:
        for bad_num in (float("nan"), float("inf"), float("-inf")):
            ir._capture_process_socket_snapshot = lambda _alert, *, mode: {  # type: ignore[assignment]
                "schema_version": ir.SCHEMA_VERSION,
                "source": f"{mode}-nan-test",
                "bad_metric": bad_num,
            }
            with tempfile.TemporaryDirectory(prefix="arkhe-ir-nan-dump-") as tmp:
                bundle_dir = Path(tmp) / "bundle"
                try:
                    ir.execute_incident_response(
                        webhook,
                        mode="dry-run",
                        output_dir=bundle_dir,
                        detected_at="2026-12-20T18:00:00Z",
                        contained_at="2026-12-20T18:00:10Z",
                    )
                except ValueError:
                    pass
                else:
                    raise AssertionError(
                        f"execute_incident_response serializou {bad_num!r} em JSON forense sem allow_nan=False."
                    )
    finally:
        ir._capture_process_socket_snapshot = original_snapshot_fn


def test_verify_forensic_bundle_rejects_sha256sums_path_traversal() -> None:
    """Case I: '../outside.txt' em SHA256SUMS.json deve falhar com BUNDLE_PATH_TRAVERSAL."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    webhook = _build_alertmanager_webhook(
        soc_rules["ArkheSocFalcoShellInContainer"],
        namespace="arkhe-prod",
        pod="pod-1",
        starts_at="2026-12-23T12:00:00Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-path-traversal-") as tmp:
        tmp_path = Path(tmp)
        outside_file = tmp_path / "outside.txt"
        outside_file.write_text("external sensitive content\n", encoding="utf-8")

        bundle_dir = tmp_path / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T12:00:00Z",
            contained_at="2026-12-23T12:00:20Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        sums_path = bundle_dir / ir.SHA256SUMS_FILENAME
        sums_doc = json.loads(sums_path.read_text(encoding="utf-8"))
        sums_doc["bundle_files"]["../outside.txt"] = {
            "sha256": ir.compute_file_sha256(outside_file),
            "size_bytes": outside_file.stat().st_size,
        }
        sums_doc["manifest_digest_sha256"] = hashlib.sha256(
            ir._canonical_json_bytes(sums_doc["bundle_files"])
        ).hexdigest()
        sums_path.write_text(
            json.dumps(sums_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        result = ir.verify_forensic_bundle(bundle_dir)
        assert not result.ok, (
            "verify_forensic_bundle aceitou entrada de path traversal '../outside.txt' em SHA256SUMS.json."
        )
        codes = {finding.code for finding in result.findings}
        assert ir.BUNDLE_PATH_TRAVERSAL_CODE in codes, (
            f"Esperado {ir.BUNDLE_PATH_TRAVERSAL_CODE} nos achados; obtido {codes}."
        )


def test_verify_forensic_bundle_rejects_sha256sums_symlink_escape() -> None:
    """Case L: symlink 'extra-link.txt -> ../ext.txt' deve falhar com BUNDLE_SYMLINK_FORBIDDEN."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    webhook = _build_alertmanager_webhook(
        soc_rules["ArkheSocFalcoShellInContainer"],
        namespace="arkhe-prod",
        pod="pod-1",
        starts_at="2026-12-23T12:00:00Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-symlink-escape-") as tmp:
        tmp_path = Path(tmp)
        ext_file = tmp_path / "ext.txt"
        ext_file.write_text("outside symlink target\n", encoding="utf-8")

        bundle_dir = tmp_path / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T12:00:00Z",
            contained_at="2026-12-23T12:00:20Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        link_path = bundle_dir / "extra-link.txt"
        link_path.symlink_to(Path("..") / "ext.txt")

        # build_sha256sums_manifest deve rejeitar symlinks com ValueError
        try:
            ir.build_sha256sums_manifest(bundle_dir)
        except ValueError as exc:
            assert ir.BUNDLE_SYMLINK_FORBIDDEN_CODE in str(exc), (
                f"Erro de build_sha256sums_manifest deve mencionar {ir.BUNDLE_SYMLINK_FORBIDDEN_CODE}: {exc}"
            )
        else:
            raise AssertionError(
                "build_sha256sums_manifest aceitou symlink 'extra-link.txt' sem levantar ValueError."
            )

        sums_path = bundle_dir / ir.SHA256SUMS_FILENAME
        sums_doc = json.loads(sums_path.read_text(encoding="utf-8"))
        sums_doc["bundle_files"]["extra-link.txt"] = {
            "sha256": ir.compute_file_sha256(ext_file),
            "size_bytes": ext_file.stat().st_size,
        }
        sums_doc["manifest_digest_sha256"] = hashlib.sha256(
            ir._canonical_json_bytes(sums_doc["bundle_files"])
        ).hexdigest()
        sums_path.write_text(
            json.dumps(sums_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        result = ir.verify_forensic_bundle(bundle_dir)
        assert not result.ok, (
            "verify_forensic_bundle aceitou symlink 'extra-link.txt -> ../ext.txt' em SHA256SUMS.json."
        )
        codes = {finding.code for finding in result.findings}
        assert ir.BUNDLE_SYMLINK_FORBIDDEN_CODE in codes, (
            f"Esperado {ir.BUNDLE_SYMLINK_FORBIDDEN_CODE} nos achados; obtido {codes}."
        )


def test_verify_forensic_bundle_rejects_null_alert_metadata_mttr_bypass() -> None:
    """Case E: 'alert': null em bundle SEV-1/L5 com MTTR inflado deve falhar com INCIDENT_METADATA_ALERT_MISSING."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    webhook = _build_alertmanager_webhook(
        soc_rules["ArkheSocIndicatorRemovalDetected"],
        namespace="arkhe-prod",
        pod="pod-l5-1",
        starts_at="2026-12-23T12:00:00Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-null-alert-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T12:00:00Z",
            contained_at="2026-12-23T12:00:25Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        meta_path = bundle_dir / "incident-metadata.json"
        tampered_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        tampered_meta["alert"] = None
        meta_path.write_text(
            json.dumps(tampered_meta, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        timeline_path = bundle_dir / "timeline.json"
        tampered_timeline = {
            "schema_version": ir.SCHEMA_VERSION,
            "detected_at": "2026-12-23T12:00:00Z",
            "alerted_at": "2026-12-23T12:00:00Z",
            "contained_at": "2026-12-23T12:20:00Z",
            "mttd_seconds": 0.0,
            "mttr_containment_seconds": 1200.0,
            "playbook_containment_ceiling_seconds": 1800.0,
            "playbook_mttr_ceiling_seconds": 1800.0,
            "within_mttr_sla": True,
        }
        timeline_path.write_text(
            json.dumps(tampered_timeline, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        result = ir.verify_forensic_bundle(bundle_dir)
        assert not result.ok, (
            "verify_forensic_bundle aceitou incident-metadata.json com alert=null e MTTR inflado."
        )
        codes = {finding.code for finding in result.findings}
        assert ir.INCIDENT_METADATA_ALERT_MISSING_CODE in codes, (
            f"Esperado {ir.INCIDENT_METADATA_ALERT_MISSING_CODE} nos achados; obtido {codes}."
        )
        assert ir.TIMELINE_CEILING_INFLATED_CODE in codes, (
            f"Esperado {ir.TIMELINE_CEILING_INFLATED_CODE} preservado pelo piso SEV-1; obtido {codes}."
        )


def test_verify_forensic_bundle_rejects_suppressed_multi_target_alerts() -> None:
    """Case B: firing_alerts_count=2 + secondary_alertnames com additional_alerts removido e additional_targets=[] deve falhar."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    indicator_rule = soc_rules["ArkheSocIndicatorRemovalDetected"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]

    multi_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": indicator_rule["alertname"],
                    "severity": "critical",
                    "category": indicator_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-1",
                },
                "annotations": {"summary": "alvo primario"},
                "startsAt": "2026-12-23T12:00:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-2",
                },
                "annotations": {"summary": "alvo secundario"},
                "startsAt": "2026-12-23T12:00:05Z",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-suppressed-multi-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            multi_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T12:00:00Z",
            contained_at="2026-12-23T12:00:25Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        meta_path = bundle_dir / "incident-metadata.json"
        tampered_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        assert tampered_meta["firing_alerts_count"] == 2
        assert tampered_meta["secondary_alertnames"] == [shell_rule["alertname"]]
        tampered_meta.pop("additional_alerts", None)
        meta_path.write_text(
            json.dumps(tampered_meta, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        plan_path = bundle_dir / "quarantine-plan.json"
        tampered_plan = json.loads(plan_path.read_text(encoding="utf-8"))
        tampered_plan["additional_targets"] = []
        plan_path.write_text(
            json.dumps(tampered_plan, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        result = ir.verify_forensic_bundle(bundle_dir)
        assert not result.ok, (
            "verify_forensic_bundle aceitou bundle multi-alvo com additional_alerts removido e additional_targets=[]."
        )
        codes = {finding.code for finding in result.findings}
        assert ir.MULTI_TARGET_COUNT_MISMATCH_CODE in codes, (
            f"Esperado {ir.MULTI_TARGET_COUNT_MISMATCH_CODE} nos achados; obtido {codes}."
        )


def test_verify_forensic_bundle_rejects_primary_target_mismatch_in_quarantine_plan() -> None:
    """Case D: quarantine-plan.json com target.pod='pod-OTHER' vs metadata 'pod-1' deve falhar com QUARANTINE_TARGET_MISMATCH."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    webhook = _build_alertmanager_webhook(
        soc_rules["ArkheSocFalcoShellInContainer"],
        namespace="arkhe-prod",
        pod="pod-1",
        starts_at="2026-12-23T12:00:00Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-target-mismatch-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T12:00:00Z",
            contained_at="2026-12-23T12:00:20Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        plan_path = bundle_dir / "quarantine-plan.json"
        tampered_plan = json.loads(plan_path.read_text(encoding="utf-8"))
        tampered_plan["target"]["pod"] = "pod-OTHER"
        plan_path.write_text(
            json.dumps(tampered_plan, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

        result = ir.verify_forensic_bundle(bundle_dir)
        assert not result.ok, (
            "verify_forensic_bundle aceitou quarantine-plan.json com target.pod divergente de incident-metadata.json."
        )
        codes = {finding.code for finding in result.findings}
        assert ir.QUARANTINE_TARGET_MISMATCH_CODE in codes, (
            f"Esperado {ir.QUARANTINE_TARGET_MISMATCH_CODE} nos achados; obtido {codes}."
        )


def test_tripwire_tw4_tw5_enforces_l5_and_sev1_floor_even_on_warning_alert() -> None:
    """Tripwires TW4/TW5 impõem piso SEV-1 (300s) e contenção TRACE L5 mesmo em alerta warning."""
    assert ir.VALID_TRIPWIRE_IDS == frozenset({"TW1", "TW2", "TW3", "TW4", "TW5"})
    assert ir.MANDATORY_L5_TRIPWIRES == frozenset({"TW4", "TW5"})

    # 1. TW4 e TW5 (inclusive em minúsculas) elevam alerta warning não-L5 para SEV-1 + TRACE L5
    for raw_tripwire, expected_tripwire in (("TW4", "TW4"), ("TW5", "TW5"), ("tw4", "TW4")):
        warning_webhook: dict[str, Any] = {
            "receiver": "soc-webhook-warning",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ArkheSocCustomTripwireWarning",
                        "severity": "warning",
                        "category": "ai-telemetry",
                        "tripwire": raw_tripwire,
                        "k8s_ns_name": "arkhe-prod",
                        "k8s_pod_name": f"arkhe-tw-{expected_tripwire.lower()}-0",
                    },
                    "annotations": {
                        "summary": f"Alerta warning com tripwire {expected_tripwire}",
                    },
                    "startsAt": "2026-12-27T12:00:00Z",
                }
            ],
        }

        parsed = ir.parse_alert_payload(warning_webhook, mode="dry-run")
        assert parsed.tripwire == expected_tripwire
        assert parsed.severity == "warning"
        assert parsed.severity_level == "SEV-1", (
            f"tripwire={expected_tripwire} deveria impor piso SEV-1 em alerta warning; "
            f"obtido {parsed.severity_level!r}."
        )
        assert parsed.requires_l5 is True
        assert ir._requires_l5_containment(parsed) is True

        with tempfile.TemporaryDirectory(prefix=f"arkhe-ir-tw-{expected_tripwire}-") as tmp:
            bundle_dir = Path(tmp) / "bundle"
            _summary, verification = ir.execute_incident_response(
                warning_webhook,
                mode="dry-run",
                output_dir=bundle_dir,
                detected_at="2026-12-27T12:00:00Z",
                contained_at="2026-12-27T12:00:20Z",
            )
            assert verification.ok, (
                f"Bundle falhou para {expected_tripwire}: {verification.findings}"
            )

            metadata = json.loads(
                (bundle_dir / "incident-metadata.json").read_text(encoding="utf-8")
            )
            assert metadata["alert"]["tripwire"] == expected_tripwire
            assert metadata["alert"]["severity_level"] == "SEV-1"
            assert metadata["playbook_containment_ceiling_seconds"] == 300.0
            assert ir._requires_l5_alert_meta(metadata["alert"]) is True

            timeline = json.loads((bundle_dir / "timeline.json").read_text(encoding="utf-8"))
            assert timeline["playbook_containment_ceiling_seconds"] == 300.0
            assert timeline["playbook_mttr_ceiling_seconds"] == 300.0

            plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
            assert plan["trace_level"] == "L5"
            assert plan["audit_anchor"] == ir.AUDIT_ANCHOR_FS_H5_V1
            assert plan["v1_h5_integrity_check"] == {
                "required": True,
                "targets": ["V1", "H5"],
                "preserve_before_termination": True,
            }

            # Negativo fail-closed: rebaixar severity_level/teto/trace_level/V1-H5 em bundle TW4/TW5
            tampered_meta = json.loads(json.dumps(metadata))
            tampered_meta["alert"]["severity_level"] = "SEV-2"
            (bundle_dir / "incident-metadata.json").write_text(
                json.dumps(tampered_meta, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            tampered_timeline = json.loads(json.dumps(timeline))
            tampered_timeline["playbook_containment_ceiling_seconds"] = 900.0
            tampered_timeline["playbook_mttr_ceiling_seconds"] = 900.0
            (bundle_dir / "timeline.json").write_text(
                json.dumps(tampered_timeline, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            tampered_plan = json.loads(json.dumps(plan))
            tampered_plan["trace_level"] = "L4"
            tampered_plan["v1_h5_integrity_check"]["required"] = False
            (bundle_dir / "quarantine-plan.json").write_text(
                json.dumps(tampered_plan, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

            tampered_res = ir.verify_forensic_bundle(bundle_dir)
            assert not tampered_res.ok, (
                f"verify_forensic_bundle aceitou rebaixamento de SEV-1/L5 em bundle {expected_tripwire}."
            )
            tampered_codes = {finding.code for finding in tampered_res.findings}
            assert ir.L5_SEVERITY_FLOOR_VIOLATION_CODE in tampered_codes
            assert ir.TIMELINE_CEILING_INFLATED_CODE in tampered_codes
            assert ir.L5_TRACE_LEVEL_INVALID_CODE in tampered_codes
            assert ir.V1_H5_INTEGRITY_REQUIRED_CODE in tampered_codes

    # 2. Escopo tenant com warning + TW5 também impõe tenant_containment TRACE L5 e teto SEV-1 (300s)
    tenant_tw5_webhook: dict[str, Any] = {
        "receiver": "soc-webhook-warning",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "ArkheSocTenantDriftWarning",
                    "severity": "warning",
                    "category": "ai-telemetry",
                    "tripwire": "TW5",
                    "tenant_id": "tenant-tw5-drift",
                },
                "startsAt": "2026-12-27T12:05:00Z",
            }
        ],
    }
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-tenant-tw5-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _summary, verification = ir.execute_incident_response(
            tenant_tw5_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T12:05:00Z",
            contained_at="2026-12-27T12:05:15Z",
        )
        assert verification.ok, f"Bundle tenant TW5 falhou: {verification.findings}"
        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert plan["trace_level"] == "L5"
        assert plan["tenant_containment"]["trace_level"] == "L5"
        assert plan["tenant_containment"]["v1_h5_integrity_check"]["required"] is True

    # 3. Tripwires não-L5 (TW1/TW2/TW3) preservam SEV-2 em alerta warning sem forçar L5
    for non_l5_tw in ("TW1", "TW2", "TW3"):
        non_l5_webhook: dict[str, Any] = {
            "receiver": "soc-webhook-warning",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ArkheSocCustomTripwireWarning",
                        "severity": "warning",
                        "category": "ai-telemetry",
                        "tripwire": non_l5_tw,
                        "k8s_ns_name": "arkhe-prod",
                        "k8s_pod_name": f"arkhe-tw-{non_l5_tw.lower()}-0",
                    },
                    "startsAt": "2026-12-27T12:10:00Z",
                }
            ],
        }
        parsed_non_l5 = ir.parse_alert_payload(non_l5_webhook, mode="dry-run")
        assert parsed_non_l5.tripwire == non_l5_tw
        assert parsed_non_l5.severity_level == "SEV-2"
        assert parsed_non_l5.requires_l5 is False
        assert ir._requires_l5_containment(parsed_non_l5) is False
        assert parsed_non_l5.to_dict()["tripwire"] == non_l5_tw

    # 4. Negativo fail-closed: tripwire inválido deve ser rejeitado com ValueError + INVALID_TRIPWIRE
    for bad_tw in ("TW0", "TW6", "TW99", "TW4;rm -rf /", "   ", 123):
        bad_webhook: dict[str, Any] = {
            "receiver": "soc-webhook-warning",
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "ArkheSocCustomTripwireWarning",
                        "severity": "warning",
                        "category": "ai-telemetry",
                        "tripwire": bad_tw,
                        "k8s_ns_name": "arkhe-prod",
                        "k8s_pod_name": "arkhe-bad-tw-0",
                    },
                    "startsAt": "2026-12-27T12:15:00Z",
                }
            ],
        }
        try:
            ir.parse_alert_payload(bad_webhook, mode="dry-run")
        except ValueError as exc:
            assert ir.INVALID_TRIPWIRE_CODE in str(exc), (
                f"Erro esperado com {ir.INVALID_TRIPWIRE_CODE} para tripwire={bad_tw!r}: {exc}"
            )
        else:
            raise AssertionError(
                f"parse_alert_payload deveria rejeitar tripwire inválido {bad_tw!r}."
            )

    # 5. Adulteração de tripwire para valor inválido em incident-metadata.json falha com INVALID_TRIPWIRE
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rag_warning_rule = soc_rules["ArkheSocRagSecurityCollectionSpike"]
    valid_webhook = _build_tenant_alertmanager_webhook(
        rag_warning_rule,
        tenant_id="tenant-tw-verify",
        starts_at="2026-12-23T14:15:00Z",
        siem="arkhe-rag",
        mitre_atlas="AML.T0024",
    )
    valid_webhook["alerts"][0]["labels"]["tripwire"] = "TW2"  # type: ignore[index]
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-bad-tw-verify-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            valid_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T14:15:00Z",
            contained_at="2026-12-23T14:15:20Z",
        )
        assert baseline.ok
        meta_path = bundle_dir / "incident-metadata.json"
        tampered_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        tampered_meta["alert"]["tripwire"] = "TW9"
        meta_path.write_text(
            json.dumps(tampered_meta, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.INVALID_TRIPWIRE_CODE in {f.code for f in res.findings}


def test_verify_forensic_bundle_rejects_unknown_keys_f01() -> None:
    """Schema fechado F0.1 rejeita qualquer chave desconhecida nos 4 JSONs forenses e v1_h5_integrity_check."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    indicator_rule = soc_rules["ArkheSocIndicatorRemovalDetected"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]

    multi_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": indicator_rule["alertname"],
                    "severity": "critical",
                    "category": indicator_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-f01-1",
                    "tripwire": "TW5",
                },
                "annotations": {"summary": "alvo primario L5"},
                "startsAt": "2026-12-23T15:00:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-f01-2",
                },
                "annotations": {"summary": "alvo secundario"},
                "startsAt": "2026-12-23T15:00:05Z",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-f01-closed-schema-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            multi_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-23T15:00:00Z",
            contained_at="2026-12-23T15:00:25Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        originals = {
            name: (bundle_dir / name).read_text(encoding="utf-8")
            for name in (
                "incident-metadata.json",
                "quarantine-plan.json",
                "timeline.json",
                ir.SHA256SUMS_FILENAME,
            )
        }

        def _restore_originals() -> None:
            for name, content in originals.items():
                (bundle_dir / name).write_text(content, encoding="utf-8")

        def _rewrite_and_rehash(filename: str, doc: dict[str, Any]) -> None:
            (bundle_dir / filename).write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        # 1. incident-metadata.json (raiz)
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["rogue_meta_key"] = "inject"
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 2. incident-metadata.json (alert)
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["alert"]["rogue_alert_key"] = "inject"
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 3. quarantine-plan.json (raiz)
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["rogue_plan_key"] = True
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 4. quarantine-plan.json (additional_targets[0])
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["additional_targets"][0]["rogue_additional_target_key"] = "inject"
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 5. quarantine-plan.json (v1_h5_integrity_check)
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["v1_h5_integrity_check"]["rogue_v1_h5_key"] = "bypass"
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 6. timeline.json (raiz)
        timeline_doc = json.loads(originals["timeline.json"])
        timeline_doc["rogue_timeline_key"] = 999
        _rewrite_and_rehash("timeline.json", timeline_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 7. SHA256SUMS.json (raiz)
        sums_doc = json.loads(originals[ir.SHA256SUMS_FILENAME])
        sums_doc["rogue_sums_key"] = "inject"
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(sums_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 8. SHA256SUMS.json (bundle_files[*] com manifest_digest_sha256 recalculado)
        sums_doc = json.loads(originals[ir.SHA256SUMS_FILENAME])
        sums_doc["bundle_files"]["timeline.json"]["rogue_entry_key"] = "inject"
        sums_doc["manifest_digest_sha256"] = hashlib.sha256(
            ir._canonical_json_bytes(sums_doc["bundle_files"])
        ).hexdigest()
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(sums_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()


def test_verify_forensic_bundle_reconciles_additional_target_tripwire_and_nested_f01() -> None:
    """Reconcilia tripwire em additional_targets[] e aplica schema fechado F0.1 em target/containment_actions[]."""
    assert ir.TRIPWIRE_MISMATCH_CODE == "TRIPWIRE_MISMATCH"
    assert isinstance(ir.QUARANTINE_TARGET_ALLOWED_KEYS, frozenset)
    assert isinstance(ir.QUARANTINE_CONTAINMENT_ACTION_ALLOWED_KEYS, frozenset)

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    indicator_rule = soc_rules["ArkheSocIndicatorRemovalDetected"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]

    multi_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": indicator_rule["alertname"],
                    "severity": "critical",
                    "category": indicator_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-nested-primary-1",
                    "tripwire": "TW5",
                },
                "annotations": {"summary": "alvo primario L5"},
                "startsAt": "2026-12-27T15:00:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-nested-secondary-2",
                    "tripwire": "TW4",
                },
                "annotations": {"summary": "alvo secundario TW4"},
                "startsAt": "2026-12-27T15:00:05Z",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-tripwire-nested-f01-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            multi_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T15:00:00Z",
            contained_at="2026-12-27T15:00:25Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        originals = {
            name: (bundle_dir / name).read_text(encoding="utf-8")
            for name in (
                "incident-metadata.json",
                "quarantine-plan.json",
                ir.SHA256SUMS_FILENAME,
            )
        }

        def _restore_originals() -> None:
            for name, content in originals.items():
                (bundle_dir / name).write_text(content, encoding="utf-8")

        def _rewrite_and_rehash(filename: str, doc: dict[str, Any]) -> None:
            (bundle_dir / filename).write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        # 1. Omissão de tripwire em additional_targets[0] deve falhar com TRIPWIRE_MISMATCH
        plan_doc = json.loads(originals["quarantine-plan.json"])
        assert plan_doc["additional_targets"][0]["tripwire"] == "TW4"
        plan_doc["additional_targets"][0].pop("tripwire")
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Omissão de tripwire em additional_targets[0] deveria falhar."
        assert ir.TRIPWIRE_MISMATCH_CODE in {f.code for f in res.findings}, (
            f"Esperado {ir.TRIPWIRE_MISMATCH_CODE} ao omitir tripwire; obtido {[f.code for f in res.findings]}."
        )
        _restore_originals()

        # 2. Divergência de tripwire em additional_targets[0] (TW1 vs TW4) deve falhar com TRIPWIRE_MISMATCH
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["additional_targets"][0]["tripwire"] = "TW1"
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Divergência de tripwire em additional_targets[0] deveria falhar."
        assert ir.TRIPWIRE_MISMATCH_CODE in {f.code for f in res.findings}, (
            f"Esperado {ir.TRIPWIRE_MISMATCH_CODE} ao divergir tripwire; obtido {[f.code for f in res.findings]}."
        )
        _restore_originals()

        # 3. Injeção de tripwire em additional_targets[0] quando ausente em additional_alerts[0] deve falhar
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["additional_alerts"][0].pop("tripwire")
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Injeção de tripwire em additional_targets[0] deveria falhar."
        assert ir.TRIPWIRE_MISMATCH_CODE in {f.code for f in res.findings}, (
            f"Esperado {ir.TRIPWIRE_MISMATCH_CODE} ao injetar tripwire; obtido {[f.code for f in res.findings]}."
        )
        _restore_originals()

        # 4. Chave desconhecida em target do alvo primário -> FORENSIC_UNKNOWN_FIELD
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["target"]["rogue_primary_target_key"] = "inject"
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Chave desconhecida em target primário deveria falhar."
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 5. Chave desconhecida em containment_actions[0] do alvo primário -> FORENSIC_UNKNOWN_FIELD
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["containment_actions"][0]["rogue_primary_action_key"] = "inject"
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Chave desconhecida em containment_actions[0] primário deveria falhar."
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 6. Chave desconhecida em additional_targets[0].target -> FORENSIC_UNKNOWN_FIELD
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["additional_targets"][0]["target"]["rogue_secondary_target_key"] = "inject"
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Chave desconhecida em additional_targets[0].target deveria falhar."
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()

        # 7. Chave desconhecida em additional_targets[0].containment_actions[0] -> FORENSIC_UNKNOWN_FIELD
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["additional_targets"][0]["containment_actions"][0][
            "rogue_secondary_action_key"
        ] = "inject"
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, (
            "Chave desconhecida em additional_targets[0].containment_actions[0] deveria falhar."
        )
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore_originals()


def test_verify_forensic_bundle_validates_recovery_drill_primary_tripwire_and_containment_f01() -> (
    None
):
    """Valida recovery_drill, tripwire primário e schema fechado F0.1 nos 4 sub-objetos de contenção."""
    assert ir.RECOVERY_DRILL_INVALID_CODE == "RECOVERY_DRILL_INVALID"
    assert isinstance(ir.RECOVERY_DRILL_ALLOWED_KEYS, frozenset)
    assert isinstance(ir.QUARANTINE_NETWORK_POLICY_ALLOWED_KEYS, frozenset)
    assert isinstance(ir.QUARANTINE_LABEL_PATCH_ALLOWED_KEYS, frozenset)
    assert isinstance(ir.QUARANTINE_RUNTIME_HALT_ALLOWED_KEYS, frozenset)
    assert isinstance(ir.QUARANTINE_TENANT_CONTAINMENT_ALLOWED_KEYS, frozenset)
    assert "tripwire" in ir.QUARANTINE_PLAN_ALLOWED_KEYS

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    indicator_rule = soc_rules["ArkheSocIndicatorRemovalDetected"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]
    l10_rule = soc_rules["ArkheSocL10QuarantineActive"]
    tenant_rule = soc_rules["ArkheSocAiDenialOfServiceSaturation"]

    # Cenário A: pod primário (TW5) + pod secundário (TW4) + recovery_drill real
    pod_multi_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": indicator_rule["alertname"],
                    "severity": "critical",
                    "category": indicator_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-f01-primary-1",
                    "tripwire": "TW5",
                },
                "annotations": {"summary": "alvo primario TW5"},
                "startsAt": "2026-12-27T16:00:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-f01-secondary-2",
                    "tripwire": "TW4",
                },
                "annotations": {"summary": "alvo secundario TW4"},
                "startsAt": "2026-12-27T16:00:05Z",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-fail-open-closure-pod-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            pod_multi_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T16:00:00Z",
            contained_at="2026-12-27T16:00:20Z",
            run_recovery_drill=True,
        )
        assert baseline.ok, f"Baseline com recovery_drill falhou: {baseline.findings}"

        originals = {
            name: (bundle_dir / name).read_text(encoding="utf-8")
            for name in (
                "incident-metadata.json",
                "quarantine-plan.json",
                ir.SHA256SUMS_FILENAME,
            )
        }

        def _restore() -> None:
            for name, content in originals.items():
                (bundle_dir / name).write_text(content, encoding="utf-8")

        def _rewrite_and_rehash(filename: str, doc: dict[str, Any]) -> None:
            (bundle_dir / filename).write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        # Vetor 1: recovery_drill fail-closed
        # 1a. Chave desconhecida em recovery_drill -> FORENSIC_UNKNOWN_FIELD
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["recovery_drill"]["rogue_drill_key"] = "inject"
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore()

        # 1b. Status != PASS em cada check obrigatório -> RECOVERY_DRILL_INVALID
        for status_field in (
            "sqliteBackupRestore",
            "integrityCheck",
            "syntheticCredentialReplacement",
        ):
            meta_doc = json.loads(originals["incident-metadata.json"])
            meta_doc["recovery_drill"][status_field] = "FAIL"
            _rewrite_and_rehash("incident-metadata.json", meta_doc)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, f"recovery_drill.{status_field}=FAIL deveria falhar."
            assert ir.RECOVERY_DRILL_INVALID_CODE in {f.code for f in res.findings}
            _restore()

        # 1c. backupSha256 malformado -> RECOVERY_DRILL_INVALID
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["recovery_drill"]["backupSha256"] = "not-a-valid-sha256"
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.RECOVERY_DRILL_INVALID_CODE in {f.code for f in res.findings}
        _restore()

        # 1d. Timestamp 'at' inválido (sem fuso horário UTC) -> RECOVERY_DRILL_INVALID
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["recovery_drill"]["at"] = "2026-12-27T16:00:00"
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.RECOVERY_DRILL_INVALID_CODE in {f.code for f in res.findings}
        _restore()

        # 1e. recovery_drill não-objeto (ex.: string) -> RECOVERY_DRILL_INVALID
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["recovery_drill"] = "PASS"
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.RECOVERY_DRILL_INVALID_CODE in {f.code for f in res.findings}
        _restore()

        # Vetor 2: tripwire primário propagado e reconciliado
        plan_doc = json.loads(originals["quarantine-plan.json"])
        assert plan_doc.get("tripwire") == "TW5", (
            f"tripwire primário deveria ser propagado para a raiz de quarantine-plan.json; "
            f"obtido: {plan_doc.get('tripwire')!r}."
        )

        # 2a. Omissão de tripwire no alvo primário -> TRIPWIRE_MISMATCH
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc.pop("tripwire", None)
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.TRIPWIRE_MISMATCH_CODE in {f.code for f in res.findings}
        _restore()

        # 2b. Divergência de tripwire no alvo primário (TW1 vs TW5) -> TRIPWIRE_MISMATCH
        plan_doc = json.loads(originals["quarantine-plan.json"])
        plan_doc["tripwire"] = "TW1"
        _rewrite_and_rehash("quarantine-plan.json", plan_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.TRIPWIRE_MISMATCH_CODE in {f.code for f in res.findings}
        _restore()

        # 2c. Injeção de tripwire na raiz quando ausente em incident-metadata.json -> TRIPWIRE_MISMATCH
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["alert"].pop("tripwire", None)
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.TRIPWIRE_MISMATCH_CODE in {f.code for f in res.findings}
        _restore()

        # Vetor 3a: F0.1 em network_policy (+ metadata, spec) e label_patch (+ metadata)
        # tanto no alvo primário quanto em additional_targets[0]
        def _mutate_primary_netpol(d: dict[str, Any]) -> None:
            d["network_policy"]["rogue_netpol_key"] = True

        def _mutate_primary_netpol_meta(d: dict[str, Any]) -> None:
            d["network_policy"]["metadata"]["rogue_netpol_meta_key"] = True

        def _mutate_primary_netpol_spec(d: dict[str, Any]) -> None:
            d["network_policy"]["spec"]["rogue_netpol_spec_key"] = True

        def _mutate_primary_label_patch(d: dict[str, Any]) -> None:
            d["label_patch"]["rogue_label_patch_key"] = True

        def _mutate_primary_label_patch_meta(d: dict[str, Any]) -> None:
            d["label_patch"]["metadata"]["rogue_label_patch_meta_key"] = True

        def _mutate_secondary_netpol(d: dict[str, Any]) -> None:
            d["additional_targets"][0]["network_policy"]["rogue_sec_netpol_key"] = True

        def _mutate_secondary_netpol_spec(d: dict[str, Any]) -> None:
            d["additional_targets"][0]["network_policy"]["spec"]["rogue_sec_spec_key"] = True

        def _mutate_secondary_label_patch_meta(d: dict[str, Any]) -> None:
            d["additional_targets"][0]["label_patch"]["metadata"]["rogue_sec_lp_meta"] = True

        for label, mutator in (
            ("primary network_policy", _mutate_primary_netpol),
            ("primary network_policy.metadata", _mutate_primary_netpol_meta),
            ("primary network_policy.spec", _mutate_primary_netpol_spec),
            ("primary label_patch", _mutate_primary_label_patch),
            ("primary label_patch.metadata", _mutate_primary_label_patch_meta),
            ("secondary network_policy", _mutate_secondary_netpol),
            ("secondary network_policy.spec", _mutate_secondary_netpol_spec),
            ("secondary label_patch.metadata", _mutate_secondary_label_patch_meta),
        ):
            plan_doc = json.loads(originals["quarantine-plan.json"])
            mutator(plan_doc)
            _rewrite_and_rehash("quarantine-plan.json", plan_doc)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, f"Chave desconhecida em {label} deveria falhar."
            assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}, (
                f"Esperado {ir.FORENSIC_UNKNOWN_FIELD_CODE} para {label}; obtido {[f.code for f in res.findings]}."
            )
            _restore()

    # Cenário B: runtime_halt (primário) + tenant_containment (additional_targets[0])
    # sem tripwire (também valida compatibilidade de bundles sem tripwire)
    mixed_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": l10_rule["alertname"],
                    "severity": "critical",
                    "category": l10_rule["category"],
                    "instance": "127.0.0.1:9100",
                },
                "annotations": {"summary": "runtime instance primario"},
                "startsAt": "2026-12-27T16:10:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": tenant_rule["alertname"],
                    "severity": "critical",
                    "category": tenant_rule["category"],
                    "tenant_id": "tenant-f01-secondary",
                },
                "annotations": {"summary": "tenant secundario"},
                "startsAt": "2026-12-27T16:10:05Z",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-fail-open-closure-mixed-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            mixed_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T16:10:00Z",
            contained_at="2026-12-27T16:10:20Z",
        )
        assert baseline.ok, f"Baseline misto sem tripwire falhou: {baseline.findings}"

        orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
        orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

        parsed_orig_plan = json.loads(orig_plan)
        assert "tripwire" not in parsed_orig_plan

        # 3b. Chave desconhecida em runtime_halt (primário) -> FORENSIC_UNKNOWN_FIELD
        plan_doc = json.loads(orig_plan)
        plan_doc["runtime_halt"]["rogue_runtime_halt_key"] = "bypass"
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(plan_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Chave desconhecida em runtime_halt deveria falhar."
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}

        # Restaura e testa tenant_containment em additional_targets[0]
        (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

        plan_doc = json.loads(orig_plan)
        plan_doc["additional_targets"][0]["tenant_containment"]["rogue_tenant_key"] = "bypass"
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(plan_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Chave desconhecida em tenant_containment deveria falhar."
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}


def test_verify_bundle_rejects_corrupt_or_smuggled_process_socket_snapshot() -> None:
    """Rejeita process-socket-snapshot.json corrompido, com chaves F0.1 extras ou target divergente."""
    assert ir.PROCESS_SOCKET_SNAPSHOT_INVALID_CODE == "PROCESS_SOCKET_SNAPSHOT_INVALID"
    assert isinstance(ir.PROCESS_SOCKET_SNAPSHOT_ALLOWED_KEYS, frozenset)
    assert isinstance(ir.PROCESS_SOCKET_ENTRY_ALLOWED_KEYS, frozenset)
    assert isinstance(ir.SOCKET_ENTRY_ALLOWED_KEYS, frozenset)
    assert isinstance(ir.QUARANTINE_TARGET_ALLOWED_KEYS, frozenset)

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rule = soc_rules["ArkheSocFalcoShellInContainer"]
    webhook = _build_alertmanager_webhook(
        rule,
        namespace="arkhe-prod",
        pod="arkhe-api-7d9f8c6b4-snap1",
        starts_at="2026-12-27T17:00:05Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-snapshot-f01-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T17:00:00Z",
            contained_at="2026-12-27T17:00:20Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        orig_snap = (bundle_dir / "process-socket-snapshot.json").read_text(encoding="utf-8")
        orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

        def _restore() -> None:
            (bundle_dir / "process-socket-snapshot.json").write_text(orig_snap, encoding="utf-8")
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

        def _write_raw_and_rehash(raw_content: str) -> None:
            (bundle_dir / "process-socket-snapshot.json").write_text(raw_content, encoding="utf-8")
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        def _write_doc_and_rehash(doc: dict[str, Any]) -> None:
            _write_raw_and_rehash(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
            )

        # 1. JSON corrompido com SHA256SUMS recalculado -> INVALID_JSON
        _write_raw_and_rehash("{not valid json")
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "JSON corrompido em process-socket-snapshot.json deveria falhar."
        assert "INVALID_JSON" in {f.code for f in res.findings}
        _restore()

        # 2. Chave desconhecida na raiz -> FORENSIC_UNKNOWN_FIELD
        snap = json.loads(orig_snap)
        snap["smuggled_root_key"] = "inject"
        _write_doc_and_rehash(snap)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore()

        # 3. Chave desconhecida em target, processes[0] e sockets[0] -> FORENSIC_UNKNOWN_FIELD
        for label, mutator in (
            ("target", lambda d: d["target"].__setitem__("rogue_target_key", True)),
            ("processes[0]", lambda d: d["processes"][0].__setitem__("rogue_proc_key", True)),
            ("sockets[0]", lambda d: d["sockets"][0].__setitem__("rogue_sock_key", True)),
        ):
            snap = json.loads(orig_snap)
            mutator(snap)
            _write_doc_and_rehash(snap)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, f"Chave desconhecida em {label} deveria falhar."
            assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}, (
                f"Esperado {ir.FORENSIC_UNKNOWN_FIELD_CODE} para {label}; obtido {[f.code for f in res.findings]}."
            )
            _restore()

        # 4. Target divergente de incident-metadata.json -> PROCESS_SOCKET_SNAPSHOT_INVALID
        snap = json.loads(orig_snap)
        snap["target"]["pod"] = "other-pod-forged"
        _write_doc_and_rehash(snap)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Target divergente em process-socket-snapshot.json deveria falhar."
        assert ir.PROCESS_SOCKET_SNAPSHOT_INVALID_CODE in {f.code for f in res.findings}
        _restore()

        # 5. processes malformado (pid inválido) -> PROCESS_SOCKET_SNAPSHOT_INVALID
        snap = json.loads(orig_snap)
        snap["processes"][0]["pid"] = True
        _write_doc_and_rehash(snap)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.PROCESS_SOCKET_SNAPSHOT_INVALID_CODE in {f.code for f in res.findings}
        _restore()


def test_verify_bundle_rejects_tampered_netpol_pod_selector_and_namespace() -> None:
    """Rejeita NetworkPolicy com podSelector vazio/divergente/extra ou metadata.namespace divergente."""
    assert ir.QUARANTINE_NETPOL_SELECTOR_INVALID_CODE == "QUARANTINE_NETPOL_SELECTOR_INVALID"
    assert ir.QUARANTINE_NETPOL_NAMESPACE_MISMATCH_CODE == "QUARANTINE_NETPOL_NAMESPACE_MISMATCH"
    assert ir.QUARANTINE_NETWORK_POLICY_POD_SELECTOR_ALLOWED_KEYS == frozenset({"matchLabels"})

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    indicator_rule = soc_rules["ArkheSocIndicatorRemovalDetected"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]

    multi_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": indicator_rule["alertname"],
                    "severity": "critical",
                    "category": indicator_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-netpol-primary-1",
                    "tripwire": "TW5",
                },
                "annotations": {"summary": "alvo primario netpol"},
                "startsAt": "2026-12-27T17:10:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-netpol-secondary-2",
                    "tripwire": "TW4",
                },
                "annotations": {"summary": "alvo secundario netpol"},
                "startsAt": "2026-12-27T17:10:05Z",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-netpol-semantic-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            multi_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T17:10:00Z",
            contained_at="2026-12-27T17:10:20Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
        orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

        def _restore() -> None:
            (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

        def _rewrite_plan_and_rehash(doc: dict[str, Any]) -> None:
            (bundle_dir / "quarantine-plan.json").write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        # 1. podSelector: {} no alvo primário -> QUARANTINE_NETPOL_SELECTOR_INVALID
        plan = json.loads(orig_plan)
        plan["network_policy"]["spec"]["podSelector"] = {}
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "podSelector: {} deveria falhar."
        assert ir.QUARANTINE_NETPOL_SELECTOR_INVALID_CODE in {f.code for f in res.findings}
        _restore()

        # 2. podSelector.matchLabels divergente -> QUARANTINE_NETPOL_SELECTOR_INVALID
        plan = json.loads(orig_plan)
        plan["network_policy"]["spec"]["podSelector"] = {
            "matchLabels": {ir.QUARANTINE_LABEL_KEY: "false"}
        }
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "matchLabels divergente deveria falhar."
        assert ir.QUARANTINE_NETPOL_SELECTOR_INVALID_CODE in {f.code for f in res.findings}
        _restore()

        # 3. Chave extra em podSelector (matchExpressions) -> FORENSIC_UNKNOWN_FIELD + QUARANTINE_NETPOL_SELECTOR_INVALID
        plan = json.loads(orig_plan)
        plan["network_policy"]["spec"]["podSelector"]["matchExpressions"] = []
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Chave extra em podSelector deveria falhar."
        codes = {f.code for f in res.findings}
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in codes
        assert ir.QUARANTINE_NETPOL_SELECTOR_INVALID_CODE in codes
        _restore()

        # 4. network_policy.metadata.namespace divergente de target.namespace -> QUARANTINE_NETPOL_NAMESPACE_MISMATCH
        plan = json.loads(orig_plan)
        plan["network_policy"]["metadata"]["namespace"] = "kube-system"
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "metadata.namespace divergente deveria falhar."
        assert ir.QUARANTINE_NETPOL_NAMESPACE_MISMATCH_CODE in {f.code for f in res.findings}
        _restore()

        # 5. Adulteração equivalente em additional_targets[0] -> rejeitada também
        plan = json.loads(orig_plan)
        plan["additional_targets"][0]["network_policy"]["metadata"]["namespace"] = "default"
        plan["additional_targets"][0]["network_policy"]["spec"]["podSelector"] = {}
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Adulteração em additional_targets[0].network_policy deveria falhar."
        codes = {f.code for f in res.findings}
        assert ir.QUARANTINE_NETPOL_NAMESPACE_MISMATCH_CODE in codes
        assert ir.QUARANTINE_NETPOL_SELECTOR_INVALID_CODE in codes
        _restore()


def test_verify_bundle_rejects_mode_and_within_mttr_sla_mismatch() -> None:
    """Rejeita divergência de mode entre metadata/plan e flag within_mttr_sla incoerente ou não booleano."""
    assert ir.FORENSIC_MODE_MISMATCH_CODE == "FORENSIC_MODE_MISMATCH"
    assert ir.TIMELINE_SLA_FLAG_MISMATCH_CODE == "TIMELINE_SLA_FLAG_MISMATCH"

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rule = soc_rules["ArkheSocFalcoShellInContainer"]
    webhook = _build_alertmanager_webhook(
        rule,
        namespace="arkhe-prod",
        pod="arkhe-api-7d9f8c6b4-mode1",
        starts_at="2026-12-27T17:20:05Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-mode-sla-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T17:20:00Z",
            contained_at="2026-12-27T17:20:25Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        originals = {
            name: (bundle_dir / name).read_text(encoding="utf-8")
            for name in (
                "incident-metadata.json",
                "quarantine-plan.json",
                "timeline.json",
                ir.SHA256SUMS_FILENAME,
            )
        }

        def _restore() -> None:
            for name, content in originals.items():
                (bundle_dir / name).write_text(content, encoding="utf-8")

        def _rewrite_and_rehash(filename: str, doc: dict[str, Any]) -> None:
            (bundle_dir / filename).write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        # 1. incident-metadata.json["mode"] != quarantine-plan.json["mode"] -> FORENSIC_MODE_MISMATCH
        meta_doc = json.loads(originals["incident-metadata.json"])
        meta_doc["mode"] = "kubernetes"
        _rewrite_and_rehash("incident-metadata.json", meta_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "Divergência de mode entre metadata e plan deveria falhar."
        assert ir.FORENSIC_MODE_MISMATCH_CODE in {f.code for f in res.findings}
        _restore()

        # 2. within_mttr_sla=False quando mttr (20s) <= ceiling (300s) -> TIMELINE_SLA_FLAG_MISMATCH
        timeline_doc = json.loads(originals["timeline.json"])
        timeline_doc["within_mttr_sla"] = False
        _rewrite_and_rehash("timeline.json", timeline_doc)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "within_mttr_sla=False com MTTR dentro do SLA deveria falhar."
        assert ir.TIMELINE_SLA_FLAG_MISMATCH_CODE in {f.code for f in res.findings}
        _restore()

        # 3. within_mttr_sla não booleano ("true" / ausente) -> TIMELINE_SLA_FLAG_MISMATCH
        for bad_flag_mutator in (
            lambda d: d.__setitem__("within_mttr_sla", "true"),
            lambda d: d.pop("within_mttr_sla", None),
        ):
            timeline_doc = json.loads(originals["timeline.json"])
            bad_flag_mutator(timeline_doc)
            _rewrite_and_rehash("timeline.json", timeline_doc)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, "within_mttr_sla inválido/ausente deveria falhar."
            assert ir.TIMELINE_SLA_FLAG_MISMATCH_CODE in {f.code for f in res.findings}
            _restore()


def test_verify_bundle_rejects_tampered_label_patch_dry_run_and_runtime() -> None:
    """Rejeita adulteração de label_patch (name/namespace/labels) em dry-run e runtime."""
    assert (
        ir.QUARANTINE_LABEL_PATCH_TARGET_MISMATCH_CODE == "QUARANTINE_LABEL_PATCH_TARGET_MISMATCH"
    )

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    indicator_rule = soc_rules["ArkheSocIndicatorRemovalDetected"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]

    multi_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": indicator_rule["alertname"],
                    "severity": "critical",
                    "category": indicator_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-lp-primary-1",
                    "tripwire": "TW5",
                },
                "annotations": {"summary": "alvo primario label_patch"},
                "startsAt": "2026-12-27T18:00:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-lp-secondary-2",
                    "tripwire": "TW4",
                },
                "annotations": {"summary": "alvo secundario label_patch"},
                "startsAt": "2026-12-27T18:00:05Z",
            },
        ],
    }

    for mode in ("dry-run", "runtime"):
        with tempfile.TemporaryDirectory(prefix=f"arkhe-ir-label-patch-{mode}-") as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "bundle"
            state_dir = tmp_path / "runtime-state"
            _, baseline = ir.execute_incident_response(
                multi_webhook,
                mode=mode,
                output_dir=bundle_dir,
                runtime_state_dir=state_dir if mode == "runtime" else None,
                detected_at="2026-12-27T18:00:00Z",
                contained_at="2026-12-27T18:00:20Z",
            )
            assert baseline.ok, f"Baseline ({mode}) falhou: {baseline.findings}"

            orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
            orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

            def _restore() -> None:
                (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
                (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

            def _rewrite_plan_and_rehash(doc: dict[str, Any]) -> None:
                (bundle_dir / "quarantine-plan.json").write_text(
                    json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )
                recomputed = ir.build_sha256sums_manifest(bundle_dir)
                (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                    json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )

            # 1. label_patch.metadata.name divergente de target.pod -> QUARANTINE_LABEL_PATCH_TARGET_MISMATCH
            plan = json.loads(orig_plan)
            plan["label_patch"]["metadata"]["name"] = "decoy-pod-forged"
            _rewrite_plan_and_rehash(plan)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, f"({mode}) label_patch.metadata.name divergente deveria falhar."
            assert ir.QUARANTINE_LABEL_PATCH_TARGET_MISMATCH_CODE in {f.code for f in res.findings}
            _restore()

            # 2. label_patch.metadata.namespace divergente de target.namespace -> QUARANTINE_LABEL_PATCH_TARGET_MISMATCH
            plan = json.loads(orig_plan)
            plan["label_patch"]["metadata"]["namespace"] = "kube-system"
            _rewrite_plan_and_rehash(plan)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, f"({mode}) label_patch.metadata.namespace divergente deveria falhar."
            assert ir.QUARANTINE_LABEL_PATCH_TARGET_MISMATCH_CODE in {f.code for f in res.findings}
            _restore()

            # 3. label_patch.metadata.labels adulterado (arkhe.io/quarantine != true e seletor não removido)
            plan = json.loads(orig_plan)
            plan["label_patch"]["metadata"]["labels"][ir.QUARANTINE_LABEL_KEY] = "false"
            plan["label_patch"]["metadata"]["labels"][ir.SERVICE_SELECTOR_LABEL_KEY] = "arkhe-api"
            _rewrite_plan_and_rehash(plan)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, f"({mode}) label_patch.metadata.labels adulterado deveria falhar."
            codes = {f.code for f in res.findings}
            assert "QUARANTINE_LABEL_MISSING" in codes
            assert "SERVICE_SELECTOR_NOT_REMOVED" in codes
            _restore()

            # 4. Adulteração equivalente em additional_targets[0].label_patch -> rejeitada também
            plan = json.loads(orig_plan)
            plan["additional_targets"][0]["label_patch"]["metadata"]["name"] = "other-sec-pod"
            plan["additional_targets"][0]["label_patch"]["metadata"]["labels"][
                ir.QUARANTINE_LABEL_KEY
            ] = "false"
            _rewrite_plan_and_rehash(plan)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, (
                f"({mode}) Adulteração em additional_targets[0].label_patch deveria falhar."
            )
            codes = {f.code for f in res.findings}
            assert ir.QUARANTINE_LABEL_PATCH_TARGET_MISMATCH_CODE in codes
            assert "QUARANTINE_LABEL_MISSING" in codes
            _restore()


def test_verify_bundle_rejects_tampered_runtime_halt_session_revocation_action() -> None:
    """Rejeita runtime_halt.session_revocation_action diferente de 'revoke_all_active_sessions'."""
    assert (
        ir.RUNTIME_HALT_SESSION_REVOCATION_INVALID_CODE == "RUNTIME_HALT_SESSION_REVOCATION_INVALID"
    )
    assert ir.RUNTIME_SESSION_REVOCATION_ACTION == "revoke_all_active_sessions"

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    l10_rule = soc_rules["ArkheSocL10QuarantineActive"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]

    scenarios = (
        (
            "runtime-pod-multi",
            "runtime",
            {
                "receiver": "arkhe-soc-ir-webhook",
                "status": "firing",
                "alerts": [
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": shell_rule["alertname"],
                            "severity": "critical",
                            "category": shell_rule["category"],
                            "k8s_ns_name": "arkhe-prod",
                            "k8s_pod_name": "pod-rh-primary-1",
                        },
                        "annotations": {"summary": "alvo primario runtime_halt"},
                        "startsAt": "2026-12-27T18:10:00Z",
                    },
                    {
                        "status": "firing",
                        "labels": {
                            "alertname": shell_rule["alertname"],
                            "severity": "critical",
                            "category": shell_rule["category"],
                            "k8s_ns_name": "arkhe-prod",
                            "k8s_pod_name": "pod-rh-secondary-2",
                        },
                        "annotations": {"summary": "alvo secundario runtime_halt"},
                        "startsAt": "2026-12-27T18:10:05Z",
                    },
                ],
            },
            True,
        ),
        (
            "dry-run-runtime-instance",
            "dry-run",
            _build_instance_alertmanager_webhook(
                l10_rule,
                instance="127.0.0.1:9100",
                starts_at="2026-12-27T18:10:00Z",
                siem="arkhe-jules",
            ),
            False,
        ),
    )

    for scenario_name, mode, webhook, has_additional in scenarios:
        with tempfile.TemporaryDirectory(prefix=f"arkhe-ir-rh-revocation-{scenario_name}-") as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "bundle"
            state_dir = tmp_path / "runtime-state"
            _, baseline = ir.execute_incident_response(
                webhook,
                mode=mode,
                output_dir=bundle_dir,
                runtime_state_dir=state_dir if mode == "runtime" else None,
                detected_at="2026-12-27T18:10:00Z",
                contained_at="2026-12-27T18:10:20Z",
            )
            assert baseline.ok, f"Baseline ({scenario_name}) falhou: {baseline.findings}"

            orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
            orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

            def _restore() -> None:
                (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
                (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

            def _rewrite_plan_and_rehash(doc: dict[str, Any]) -> None:
                (bundle_dir / "quarantine-plan.json").write_text(
                    json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )
                recomputed = ir.build_sha256sums_manifest(bundle_dir)
                (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                    json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )

            # 1. session_revocation_action = "noop" ou ausente no alvo primário -> falha fail-closed
            for bad_mutator in (
                lambda d: d["runtime_halt"].__setitem__("session_revocation_action", "noop"),
                lambda d: d["runtime_halt"].pop("session_revocation_action", None),
            ):
                plan = json.loads(orig_plan)
                bad_mutator(plan)
                _rewrite_plan_and_rehash(plan)
                res = ir.verify_forensic_bundle(bundle_dir)
                assert not res.ok, (
                    f"({scenario_name}) session_revocation_action inválido deveria falhar."
                )
                assert ir.RUNTIME_HALT_SESSION_REVOCATION_INVALID_CODE in {
                    f.code for f in res.findings
                }
                _restore()

            # 2. session_revocation_action = "noop" em additional_targets[0] -> falha fail-closed
            if has_additional:
                plan = json.loads(orig_plan)
                plan["additional_targets"][0]["runtime_halt"]["session_revocation_action"] = "noop"
                _rewrite_plan_and_rehash(plan)
                res = ir.verify_forensic_bundle(bundle_dir)
                assert not res.ok, (
                    f"({scenario_name}) additional_targets[0].runtime_halt.session_revocation_action='noop' deveria falhar."
                )
                assert ir.RUNTIME_HALT_SESSION_REVOCATION_INVALID_CODE in {
                    f.code for f in res.findings
                }
                _restore()


def test_verify_forensic_bundle_rejects_empty_or_invalid_tenant_containment_actions() -> None:
    """Rejeita tenant_containment.actions vazio, ausente, incompleto ou com ação inválida."""
    assert ir.TENANT_CONTAINMENT_ACTIONS_INVALID_CODE == "TENANT_CONTAINMENT_ACTIONS_INVALID"
    assert ir.REQUIRED_TENANT_CONTAINMENT_ACTIONS == frozenset(
        {
            "enforce_tenant_trace_throttle_l2",
            "revoke_tenant_credentials_l3",
        }
    )

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    dos_rule = soc_rules["ArkheSocAiDenialOfServiceSaturation"]
    cost_rule = soc_rules["ArkheSocAiCostHarvestingSpike"]

    multi_tenant_webhook: dict[str, Any] = {
        "receiver": "soc-webhook-critical",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": dos_rule["alertname"],
                    "severity": dos_rule["severity"],
                    "category": dos_rule["category"],
                    "tenant_id": "tenant-containment-primary",
                    "soc": "true",
                    "siem": "arkhe-serving-gateway",
                    "mitre_atlas": "AML.T0029",
                },
                "annotations": {"summary": "alvo primario tenant_containment.actions"},
                "startsAt": "2026-12-27T18:20:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": cost_rule["alertname"],
                    "severity": cost_rule["severity"],
                    "category": cost_rule["category"],
                    "tenant_id": "tenant-containment-secondary",
                    "soc": "true",
                    "siem": "arkhe-serving-gateway",
                    "mitre_atlas": "AML.T0029",
                },
                "annotations": {"summary": "alvo secundario tenant_containment.actions"},
                "startsAt": "2026-12-27T18:20:05Z",
            },
        ],
    }

    for mode in ("dry-run", "runtime"):
        with tempfile.TemporaryDirectory(prefix=f"arkhe-ir-tc-actions-{mode}-") as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "bundle"
            state_dir = tmp_path / "tenant-state"
            _, baseline = ir.execute_incident_response(
                multi_tenant_webhook,
                mode=mode,
                output_dir=bundle_dir,
                runtime_state_dir=state_dir if mode == "runtime" else None,
                detected_at="2026-12-27T18:20:00Z",
                contained_at="2026-12-27T18:20:20Z",
            )
            assert baseline.ok, f"Baseline ({mode}) falhou: {baseline.findings}"

            orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
            orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

            def _restore() -> None:
                (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
                (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

            def _rewrite_plan_and_rehash(doc: dict[str, Any]) -> None:
                (bundle_dir / "quarantine-plan.json").write_text(
                    json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )
                recomputed = ir.build_sha256sums_manifest(bundle_dir)
                (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                    json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )

            invalid_mutators = (
                ("vazio", lambda tc: tc.__setitem__("actions", [])),
                ("ausente", lambda tc: tc.pop("actions", None)),
                (
                    "incompleto",
                    lambda tc: tc.__setitem__("actions", ["enforce_tenant_trace_throttle_l2"]),
                ),
                ("acao_desconhecida", lambda tc: tc.__setitem__("actions", ["noop"])),
                (
                    "acao_extra_invalida",
                    lambda tc: tc.__setitem__(
                        "actions",
                        [
                            "enforce_tenant_trace_throttle_l2",
                            "revoke_tenant_credentials_l3",
                            "noop",
                        ],
                    ),
                ),
                (
                    "tipo_string",
                    lambda tc: tc.__setitem__("actions", "enforce_tenant_trace_throttle_l2"),
                ),
                ("tipo_invalido", lambda tc: tc.__setitem__("actions", [123])),
            )

            for label, mutator in invalid_mutators:
                plan = json.loads(orig_plan)
                mutator(plan["tenant_containment"])
                _rewrite_plan_and_rehash(plan)
                res = ir.verify_forensic_bundle(bundle_dir)
                assert not res.ok, f"({mode}) tenant_containment.actions ({label}) deveria falhar."
                assert ir.TENANT_CONTAINMENT_ACTIONS_INVALID_CODE in {f.code for f in res.findings}
                _restore()

            # Adulteração em additional_targets[0].tenant_containment.actions -> falha fail-closed
            plan = json.loads(orig_plan)
            plan["additional_targets"][0]["tenant_containment"]["actions"] = []
            _rewrite_plan_and_rehash(plan)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, (
                f"({mode}) additional_targets[0].tenant_containment.actions=[] deveria falhar."
            )
            assert ir.TENANT_CONTAINMENT_ACTIONS_INVALID_CODE in {f.code for f in res.findings}
            _restore()


def test_verify_forensic_bundle_rejects_runtime_halt_target_instance_mismatch() -> None:
    """Rejeita runtime_halt.target_instance divergente ou ausente em relação a target.instance."""
    assert ir.RUNTIME_HALT_TARGET_INSTANCE_MISMATCH_CODE == "RUNTIME_HALT_TARGET_INSTANCE_MISMATCH"

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    l10_rule = soc_rules["ArkheSocL10QuarantineActive"]
    sidecar_rule = soc_rules["ArkheSocSafetySidecarUnhealthy"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]

    multi_instance_webhook: dict[str, Any] = {
        "receiver": "soc-webhook-critical",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": l10_rule["alertname"],
                    "severity": l10_rule["severity"],
                    "category": l10_rule["category"],
                    "instance": "127.0.0.1:9100",
                    "soc": "true",
                    "siem": "arkhe-jules",
                },
                "annotations": {"summary": "alvo primario runtime_instance"},
                "startsAt": "2026-12-27T18:25:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": sidecar_rule["alertname"],
                    "severity": sidecar_rule["severity"],
                    "category": sidecar_rule["category"],
                    "instance": "127.0.0.1:9101",
                    "soc": "true",
                    "siem": "arkhe-safety-sidecar",
                },
                "annotations": {"summary": "alvo secundario runtime_instance"},
                "startsAt": "2026-12-27T18:25:05Z",
            },
        ],
    }

    for mode in ("dry-run", "runtime"):
        with tempfile.TemporaryDirectory(prefix=f"arkhe-ir-rh-instance-{mode}-") as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "bundle"
            state_dir = tmp_path / "runtime-state"
            _, baseline = ir.execute_incident_response(
                multi_instance_webhook,
                mode=mode,
                output_dir=bundle_dir,
                runtime_state_dir=state_dir if mode == "runtime" else None,
                detected_at="2026-12-27T18:25:00Z",
                contained_at="2026-12-27T18:25:20Z",
            )
            assert baseline.ok, f"Baseline ({mode}) falhou: {baseline.findings}"

            orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
            orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

            def _restore() -> None:
                (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
                (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

            def _rewrite_plan_and_rehash(doc: dict[str, Any]) -> None:
                (bundle_dir / "quarantine-plan.json").write_text(
                    json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )
                recomputed = ir.build_sha256sums_manifest(bundle_dir)
                (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                    json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                    encoding="utf-8",
                )

            # 1. target_instance divergente ou ausente no alvo primário -> falha fail-closed
            for bad_mutator in (
                lambda rh: rh.__setitem__("target_instance", "10.0.0.99:9100"),
                lambda rh: rh.pop("target_instance", None),
                lambda rh: rh.__setitem__("target_instance", ""),
            ):
                plan = json.loads(orig_plan)
                bad_mutator(plan["runtime_halt"])
                _rewrite_plan_and_rehash(plan)
                res = ir.verify_forensic_bundle(bundle_dir)
                assert not res.ok, (
                    f"({mode}) runtime_halt.target_instance adulterado deveria falhar."
                )
                assert ir.RUNTIME_HALT_TARGET_INSTANCE_MISMATCH_CODE in {
                    f.code for f in res.findings
                }
                _restore()

            # 2. target_instance divergente em additional_targets[0] -> falha fail-closed
            plan = json.loads(orig_plan)
            plan["additional_targets"][0]["runtime_halt"]["target_instance"] = "10.0.0.99:9101"
            _rewrite_plan_and_rehash(plan)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, (
                f"({mode}) additional_targets[0].runtime_halt.target_instance divergente deveria falhar."
            )
            assert ir.RUNTIME_HALT_TARGET_INSTANCE_MISMATCH_CODE in {f.code for f in res.findings}
            _restore()

    # 3. Escopo kubernetes_pod em mode='runtime': injetar target_instance forjado -> falha fail-closed
    pod_webhook = _build_alertmanager_webhook(
        shell_rule,
        namespace="arkhe-prod",
        pod="arkhe-api-7d9f8c6b4-inst1",
        starts_at="2026-12-27T18:26:00Z",
    )
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-rh-pod-instance-") as tmp:
        tmp_path = Path(tmp)
        bundle_dir = tmp_path / "bundle"
        state_dir = tmp_path / "runtime-state"
        _, baseline = ir.execute_incident_response(
            pod_webhook,
            mode="runtime",
            output_dir=bundle_dir,
            runtime_state_dir=state_dir,
            detected_at="2026-12-27T18:26:00Z",
            contained_at="2026-12-27T18:26:20Z",
        )
        assert baseline.ok, f"Baseline pod runtime falhou: {baseline.findings}"

        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        plan["runtime_halt"]["target_instance"] = "10.0.0.99:9100"
        (bundle_dir / "quarantine-plan.json").write_text(
            json.dumps(plan, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        recomputed = ir.build_sha256sums_manifest(bundle_dir)
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "target_instance forjado em pod runtime deveria falhar."
        assert ir.RUNTIME_HALT_TARGET_INSTANCE_MISMATCH_CODE in {f.code for f in res.findings}


def test_verify_forensic_bundle_rejects_runtime_halt_planned_only_in_runtime_mode() -> None:
    """Rejeita runtime_halt.planned_only != False (True, ausente ou não booleano) em mode='runtime'."""
    assert ir.RUNTIME_HALT_PLANNED_ONLY_IN_RUNTIME_CODE == "RUNTIME_HALT_PLANNED_ONLY_IN_RUNTIME"

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    l10_rule = soc_rules["ArkheSocL10QuarantineActive"]
    sidecar_rule = soc_rules["ArkheSocSafetySidecarUnhealthy"]

    multi_instance_webhook: dict[str, Any] = {
        "receiver": "soc-webhook-critical",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": l10_rule["alertname"],
                    "severity": l10_rule["severity"],
                    "category": l10_rule["category"],
                    "instance": "127.0.0.1:9100",
                    "soc": "true",
                    "siem": "arkhe-jules",
                },
                "annotations": {"summary": "alvo primario planned_only"},
                "startsAt": "2026-12-27T18:30:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": sidecar_rule["alertname"],
                    "severity": sidecar_rule["severity"],
                    "category": sidecar_rule["category"],
                    "instance": "127.0.0.1:9101",
                    "soc": "true",
                    "siem": "arkhe-safety-sidecar",
                },
                "annotations": {"summary": "alvo secundario planned_only"},
                "startsAt": "2026-12-27T18:30:05Z",
            },
        ],
    }

    # 1. Em mode='dry-run', planned_only=True continua sendo aceito normalmente
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-rh-planned-dry-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, dry_res = ir.execute_incident_response(
            multi_instance_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T18:30:00Z",
            contained_at="2026-12-27T18:30:20Z",
        )
        assert dry_res.ok, f"dry-run com planned_only=True deveria passar: {dry_res.findings}"

    # 2. Em mode='runtime', planned_only != False falha no primário e em additional_targets
    with tempfile.TemporaryDirectory(prefix="arkhe-ir-rh-planned-runtime-") as tmp:
        tmp_path = Path(tmp)
        bundle_dir = tmp_path / "bundle"
        state_dir = tmp_path / "runtime-state"
        _, baseline = ir.execute_incident_response(
            multi_instance_webhook,
            mode="runtime",
            output_dir=bundle_dir,
            runtime_state_dir=state_dir,
            detected_at="2026-12-27T18:30:00Z",
            contained_at="2026-12-27T18:30:20Z",
        )
        assert baseline.ok, f"Baseline runtime falhou: {baseline.findings}"

        orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
        orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

        def _restore() -> None:
            (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

        def _rewrite_plan_and_rehash(doc: dict[str, Any]) -> None:
            (bundle_dir / "quarantine-plan.json").write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        for bad_mutator in (
            lambda rh: rh.__setitem__("planned_only", True),
            lambda rh: rh.__setitem__("planned_only", "true"),
            lambda rh: rh.__setitem__("planned_only", "false"),
            lambda rh: rh.__setitem__("planned_only", 1),
            lambda rh: rh.__setitem__("planned_only", 0),
            lambda rh: rh.pop("planned_only", None),
        ):
            plan = json.loads(orig_plan)
            bad_mutator(plan["runtime_halt"])
            _rewrite_plan_and_rehash(plan)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, (
                "runtime_halt.planned_only inválido/ausente em mode='runtime' deveria falhar."
            )
            assert ir.RUNTIME_HALT_PLANNED_ONLY_IN_RUNTIME_CODE in {f.code for f in res.findings}
            _restore()

        plan = json.loads(orig_plan)
        plan["additional_targets"][0]["runtime_halt"]["planned_only"] = True
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, (
            "additional_targets[0].runtime_halt.planned_only=True em mode='runtime' deveria falhar."
        )
        assert ir.RUNTIME_HALT_PLANNED_ONLY_IN_RUNTIME_CODE in {f.code for f in res.findings}
        _restore()


def test_verify_forensic_bundle_rejects_downgraded_alert_severity_on_mandatory_l5() -> None:
    """Rejeita alert.severity fora do domínio fechado ou rebaixado em alerta obrigatório TRACE L5."""
    assert ir.MANDATORY_L5_SEVERITIES == frozenset({"critical", "high", "sev-1", "p0"})
    assert "p0" in ir.SEVERITY_TO_SEV_LEVEL

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    indicator_rule = soc_rules["ArkheSocIndicatorRemovalDetected"]
    shell_rule = soc_rules["ArkheSocFalcoShellInContainer"]

    multi_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": indicator_rule["alertname"],
                    "severity": "critical",
                    "category": indicator_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-l5-sev-primary-1",
                    "tripwire": "TW5",
                },
                "annotations": {"summary": "alvo primario L5 severity"},
                "startsAt": "2026-12-27T19:30:00Z",
            },
            {
                "status": "firing",
                "labels": {
                    "alertname": shell_rule["alertname"],
                    "severity": "critical",
                    "category": shell_rule["category"],
                    "k8s_ns_name": "arkhe-prod",
                    "k8s_pod_name": "pod-l5-sev-secondary-2",
                    "tripwire": "TW4",
                },
                "annotations": {"summary": "alvo secundario L5 severity"},
                "startsAt": "2026-12-27T19:30:05Z",
            },
        ],
    }

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-l5-alert-severity-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            multi_webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T19:30:00Z",
            contained_at="2026-12-27T19:30:20Z",
        )
        assert baseline.ok, f"Baseline L5 falhou: {baseline.findings}"

        orig_meta = (bundle_dir / "incident-metadata.json").read_text(encoding="utf-8")
        orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

        def _restore() -> None:
            (bundle_dir / "incident-metadata.json").write_text(orig_meta, encoding="utf-8")
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

        def _rewrite_meta_and_rehash(doc: dict[str, Any]) -> None:
            (bundle_dir / "incident-metadata.json").write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        # 1. Rebaixamento de alert.severity para info/warning mantendo severity_level="SEV-1" -> L5_SEVERITY_FLOOR_VIOLATION
        for downgraded_sev in ("info", "warning"):
            meta = json.loads(orig_meta)
            meta["alert"]["severity"] = downgraded_sev
            assert meta["alert"]["severity_level"] == "SEV-1"
            _rewrite_meta_and_rehash(meta)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, (
                f"Rebaixamento de alert.severity={downgraded_sev!r} em alerta L5 deveria falhar."
            )
            assert ir.L5_SEVERITY_FLOOR_VIOLATION_CODE in {f.code for f in res.findings}
            _restore()

        # 2. Rebaixamento em additional_alerts[0].severity (TW4 obrigatório L5) -> L5_SEVERITY_FLOOR_VIOLATION
        meta = json.loads(orig_meta)
        meta["additional_alerts"][0]["severity"] = "warning"
        _rewrite_meta_and_rehash(meta)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, (
            "Rebaixamento de additional_alerts[0].severity='warning' em alerta L5 deveria falhar."
        )
        assert ir.L5_SEVERITY_FLOOR_VIOLATION_CODE in {f.code for f in res.findings}
        _restore()

        # 3. String arbitrária fora do domínio fechado SEVERITY_TO_SEV_LEVEL -> INCIDENT_METADATA_ALERT_MISSING
        for arbitrary_sev in ("bogus-severity", "none", "sev-99"):
            meta = json.loads(orig_meta)
            meta["alert"]["severity"] = arbitrary_sev
            _rewrite_meta_and_rehash(meta)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, (
                f"alert.severity arbitrário ({arbitrary_sev!r}) deveria ser rejeitado."
            )
            assert ir.INCIDENT_METADATA_ALERT_MISSING_CODE in {f.code for f in res.findings}
            _restore()

        # 4. Severidade permitida L5 ('p0') continua aceita
        meta = json.loads(orig_meta)
        meta["alert"]["severity"] = "p0"
        _rewrite_meta_and_rehash(meta)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert res.ok, f"alert.severity='p0' em alerta L5 deveria ser aceita: {res.findings}"
        _restore()


def test_verify_bundle_rejects_empty_network_policy_name() -> None:
    """Rejeita network_policy.metadata.name vazio, ausente ou incompatível com DNS-1123."""
    assert ir.QUARANTINE_NETPOL_NAME_INVALID_CODE == "QUARANTINE_NETPOL_NAME_INVALID"

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rule = soc_rules["ArkheSocFalcoShellInContainer"]
    webhook = _build_alertmanager_webhook(
        rule,
        namespace="arkhe-prod",
        pod="arkhe-api-7d9f8c6b4-npnm1",
        starts_at="2026-12-27T18:30:05Z",
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-netpol-name-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-27T18:30:00Z",
            contained_at="2026-12-27T18:30:20Z",
        )
        assert baseline.ok, f"Baseline falhou: {baseline.findings}"

        orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
        orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

        def _restore() -> None:
            (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

        def _rewrite_plan_and_rehash(doc: dict[str, Any]) -> None:
            (bundle_dir / "quarantine-plan.json").write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        for bad_name in ("", "   ", "INVALID_UPPER", "-leading-dash", "quarantine-pod\n", "a" * 64):
            plan = json.loads(orig_plan)
            plan["network_policy"]["metadata"]["name"] = bad_name
            _rewrite_plan_and_rehash(plan)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, f"network_policy.metadata.name={bad_name!r} deveria falhar."
            assert ir.QUARANTINE_NETPOL_NAME_INVALID_CODE in {f.code for f in res.findings}
            _restore()

        # Ausência da chave metadata.name
        plan = json.loads(orig_plan)
        plan["network_policy"]["metadata"].pop("name", None)
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok, "network_policy.metadata.name ausente deveria falhar."
        assert ir.QUARANTINE_NETPOL_NAME_INVALID_CODE in {f.code for f in res.findings}
        _restore()


def test_host_isolation_generates_ccnp_preserving_control_plane_and_verifies_fail_closed() -> None:
    """Valida schema 1.2.0 (host_isolation + CCNP host-quarantine-<node>) e rejeições fail-closed."""
    assert ir.QUARANTINE_PLAN_SCHEMA_VERSION == "1.2.0"
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rule = soc_rules["ArkheSocFalcoPrivilegeEscalation"]
    webhook = _build_alertmanager_webhook(
        rule,
        namespace="arkhe-prod",
        pod="arkhe-api-7d9f8c6b4-host1",
        starts_at="2026-12-28T10:00:05Z",
    )
    webhook["alerts"][0]["labels"]["k8s_node_name"] = "ip-10-0-12-45.ec2.internal"

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-host-isolation-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-28T10:00:00Z",
            contained_at="2026-12-28T10:00:25Z",
        )
        assert baseline.ok, f"Baseline host isolation falhou: {baseline.findings}"

        meta = json.loads((bundle_dir / "incident-metadata.json").read_text(encoding="utf-8"))
        assert meta["alert"]["node"] == "ip-10-0-12-45.ec2.internal"

        orig_plan_text = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
        orig_sums_text = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")
        plan = json.loads(orig_plan_text)
        assert plan["schema_version"] == "1.2.0"
        assert plan["target"]["node"] == "ip-10-0-12-45.ec2.internal"

        host_iso = plan.get("host_isolation")
        assert isinstance(host_iso, dict), (
            "host_isolation deve ser gerado para alerta de escape de host."
        )
        assert host_iso["required"] is True
        assert host_iso["node"] == "ip-10-0-12-45.ec2.internal"
        assert host_iso["cordon"] is True
        assert host_iso["taint"] == ir.HOST_QUARANTINE_TAINT_SPEC
        assert host_iso["preserve_control_plane"] is True
        assert host_iso["preserve_forensic_collection"] is True
        assert host_iso["fail_closed"] is True
        assert ["kubectl", "cordon", "ip-10-0-12-45.ec2.internal"] in host_iso["commands"]

        ccnp = plan.get("host_network_policy")
        assert isinstance(ccnp, dict), "host_network_policy (CCNP) deve ser gerado."
        assert ccnp["apiVersion"] == "cilium.io/v2"
        assert ccnp["kind"] == "CiliumClusterwideNetworkPolicy"
        assert ccnp["metadata"]["name"] == "host-quarantine-ip-10-0-12-45-ec2-internal"
        assert host_iso["host_firewall_policy_name"] == ccnp["metadata"]["name"]
        assert ccnp["spec"]["nodeSelector"] == {
            "matchLabels": {"kubernetes.io/hostname": "ip-10-0-12-45.ec2.internal"}
        }
        assert ccnp["spec"]["ingress"] == []
        egress = ccnp["spec"]["egress"]
        assert isinstance(egress, list) and len(egress) >= 2
        assert any(
            "kube-apiserver" in (rule_item.get("toEntities") or [])
            for rule_item in egress
            if isinstance(rule_item, dict)
        ), "CCNP de quarentena de host deve preservar explicitamente egress para kube-apiserver."

        def _restore() -> None:
            (bundle_dir / "quarantine-plan.json").write_text(orig_plan_text, encoding="utf-8")
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums_text, encoding="utf-8")

        def _rewrite(doc: dict[str, Any]) -> ir.VerificationResult:
            (bundle_dir / "quarantine-plan.json").write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            return ir.verify_forensic_bundle(bundle_dir)

        # Negativo 1: remover host_network_policy falha fechado
        tampered = json.loads(orig_plan_text)
        tampered["host_network_policy"] = None
        res = _rewrite(tampered)
        assert not res.ok
        assert ir.HOST_NETPOL_MISSING_CODE in {f.code for f in res.findings}
        _restore()

        # Negativo 2: abrir ingress na CCNP falha fechado
        tampered = json.loads(orig_plan_text)
        tampered["host_network_policy"]["spec"]["ingress"] = [{"fromEntities": ["all"]}]
        res = _rewrite(tampered)
        assert not res.ok
        assert ir.HOST_NETPOL_INGRESS_NOT_DENY_ALL_CODE in {f.code for f in res.findings}
        _restore()

        # Negativo 3: remover preservação do plano de controle (kube-apiserver) falha fechado
        tampered = json.loads(orig_plan_text)
        tampered["host_network_policy"]["spec"]["egress"] = [
            item
            for item in tampered["host_network_policy"]["spec"]["egress"]
            if "kube-apiserver" not in (item.get("toEntities") or [])
        ]
        res = _rewrite(tampered)
        assert not res.ok
        assert ir.HOST_NETPOL_CONTROL_PLANE_MISSING_CODE in {f.code for f in res.findings}
        _restore()

        # Negativo 4: egress irrestrito (world/all) falha fechado
        tampered = json.loads(orig_plan_text)
        tampered["host_network_policy"]["spec"]["egress"].append({"toEntities": ["world"]})
        res = _rewrite(tampered)
        assert not res.ok
        assert ir.HOST_NETPOL_EGRESS_OVERPERMISSIVE_CODE in {f.code for f in res.findings}
        _restore()

        # Negativo 5: nodeSelector divergente de target.node falha fechado
        tampered = json.loads(orig_plan_text)
        tampered["host_network_policy"]["spec"]["nodeSelector"]["matchLabels"][
            "kubernetes.io/hostname"
        ] = "other-node-99"
        res = _rewrite(tampered)
        assert not res.ok
        assert ir.HOST_NETPOL_NODE_SELECTOR_INVALID_CODE in {f.code for f in res.findings}
        _restore()


def test_host_endpoint_isolation_for_privilege_escalation_and_binary_write() -> None:
    """Exige kubectl cordon + taint em quarantine-plan.json e containment_actions para SEV-1 de host."""
    assert ir.AlertTargetScope.HOST_ENDPOINT.value == "host_endpoint"
    assert ir.QUARANTINE_PLAN_SCHEMA_VERSION == "1.2.0"
    assert {"1.0.0", "1.1.0", "1.2.0"}.issubset(ir.SUPPORTED_QUARANTINE_PLAN_SCHEMA_VERSIONS)
    assert {
        "ArkheSocFalcoPrivilegeEscalation",
        "ArkheSocFalcoSystemBinaryWrite",
        "ArkheSocFalcoExporterDown",
    }.issubset(ir.HOST_ISOLATION_ALERTNAMES)

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    expected_taint = f"{ir.HOST_QUARANTINE_TAINT_KEY}={ir.HOST_QUARANTINE_TAINT_VALUE}"
    assert expected_taint == "arkhe.io/endpoint-quarantine=true:NoSchedule"

    for alertname, node_name in (
        ("ArkheSocFalcoPrivilegeEscalation", "ip-10-0-1-42.ec2.internal"),
        ("ArkheSocFalcoSystemBinaryWrite", "aks-nodepool1-12345678-vmss000000"),
    ):
        rule = soc_rules[alertname]
        webhook = _build_alertmanager_webhook(
            rule,
            namespace="arkhe-prod",
            pod="arkhe-api-7d9f8c6b4-host1",
            starts_at="2026-12-28T10:00:05Z",
        )
        webhook["alerts"][0]["labels"]["k8s_node_name"] = node_name

        expected_cordon = ["kubectl", "cordon", node_name]
        expected_taint_cmd = [
            "kubectl",
            "taint",
            "nodes",
            node_name,
            expected_taint,
            "--overwrite",
        ]

        with tempfile.TemporaryDirectory(prefix=f"arkhe-ir-host-{alertname}-") as tmp:
            bundle_dir = Path(tmp) / "bundle"
            _, verification = ir.execute_incident_response(
                webhook,
                mode="dry-run",
                output_dir=bundle_dir,
                detected_at="2026-12-28T10:00:00Z",
                contained_at="2026-12-28T10:00:18Z",
            )
            assert verification.ok, f"Falha para {alertname}: {verification.findings}"

            plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
            assert plan["schema_version"] == "1.2.0"
            assert plan["target"]["node_name"] == node_name
            host_iso = plan.get("host_isolation")
            assert isinstance(host_iso, dict), f"host_isolation ausente para {alertname}"
            assert host_iso["node_name"] == node_name
            assert host_iso["cordon_command"] == expected_cordon
            assert host_iso["taint_command"] == expected_taint_cmd
            assert host_iso["taint"] == expected_taint
            assert host_iso["preserve_forensics_before_drain"] is True
            assert host_iso["applied"] is False
            assert expected_cordon in plan["commands"]
            assert expected_taint_cmd in plan["commands"]

            actions = plan["containment_actions"]
            assert any(
                a.get("action") == "cordon_host_node"
                and a.get("node_name") == node_name
                and a.get("command") == expected_cordon
                and a.get("preserve_forensics_before_drain") is True
                for a in actions
            ), f"Ação cordon_host_node ausente em containment_actions: {actions}"
            assert any(
                a.get("action") == "taint_host_node_quarantine"
                and a.get("node_name") == node_name
                and a.get("taint") == expected_taint
                and a.get("command") == expected_taint_cmd
                and a.get("preserve_forensics_before_drain") is True
                for a in actions
            ), f"Ação taint_host_node_quarantine ausente em containment_actions: {actions}"

    # Escopo host_endpoint puro (ArkheSocFalcoExporterDown com k8s_node_name em --mode kubernetes)
    exporter_rule = soc_rules["ArkheSocFalcoExporterDown"]
    host_only_node = "worker-node-07.cluster.local"
    host_only_webhook: dict[str, Any] = {
        "receiver": "arkhe-soc-ir-webhook",
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": exporter_rule["alertname"],
                    "severity": exporter_rule["severity"],
                    "category": exporter_rule["category"],
                    "k8s_node_name": host_only_node,
                    "soc": "true",
                    "siem": "falco",
                },
                "annotations": {
                    "summary": exporter_rule.get("summary", ""),
                    "description": exporter_rule.get("description", ""),
                },
                "startsAt": "2026-12-28T10:10:05Z",
            }
        ],
    }

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-host-k8s-") as tmp:
        tmp_path = Path(tmp)
        bundle_dir = tmp_path / "bundle-k8s"
        executed_cmds: list[list[str]] = []

        def _fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            executed_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

        orig_which = ir.shutil.which
        orig_run = ir.subprocess.run
        try:
            ir.shutil.which = lambda name: (
                "/usr/bin/kubectl" if name == "kubectl" else orig_which(name)
            )  # type: ignore[assignment]
            ir.subprocess.run = _fake_run  # type: ignore[assignment]
            _, verification = ir.execute_incident_response(
                host_only_webhook,
                mode="kubernetes",
                output_dir=bundle_dir,
                detected_at="2026-12-28T10:10:00Z",
                contained_at="2026-12-28T10:10:15Z",
            )
        finally:
            ir.shutil.which = orig_which
            ir.subprocess.run = orig_run

        assert verification.ok, (
            f"Falha em modo kubernetes para host_endpoint: {verification.findings}"
        )
        plan = json.loads((bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8"))
        assert plan["target_scope"] == ir.AlertTargetScope.HOST_ENDPOINT.value
        assert plan["host_isolation"]["applied"] is True
        assert plan["host_isolation"]["node_name"] == host_only_node
        assert ["/usr/bin/kubectl", "cordon", host_only_node] in executed_cmds
        assert [
            "/usr/bin/kubectl",
            "taint",
            "nodes",
            host_only_node,
            expected_taint,
            "--overwrite",
        ] in executed_cmds

    # Negativo fail-closed: nomes de nó inválidos (injeção / fora de RFC 1123) são rejeitados no parse
    for bad_node in ("-bad-start", "UPPER_NODE", "node;rm -rf /", "node..double", "a" * 64):
        bad_webhook = json.loads(json.dumps(host_only_webhook))
        bad_webhook["alerts"][0]["labels"]["k8s_node_name"] = bad_node
        try:
            ir.parse_alert_payload(bad_webhook, mode="dry-run")
        except ValueError as exc:
            assert ir.HOST_NODE_NAME_INVALID in str(exc)
        else:
            raise AssertionError(
                f"parse_alert_payload deveria rejeitar k8s_node_name inválido {bad_node!r}."
            )


def test_verify_bundle_fails_closed_when_host_isolation_missing_or_tampered() -> None:
    """Prova rejeição fail-closed em verify_forensic_bundle() se host_isolation for omitido ou adulterado."""
    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rule = soc_rules["ArkheSocFalcoPrivilegeEscalation"]
    node_name = "worker-node-01.arkhe.internal"
    webhook = _build_alertmanager_webhook(
        rule,
        namespace="arkhe-prod",
        pod="arkhe-api-7d9f8c6b4-priv1",
        starts_at="2026-12-28T11:00:05Z",
    )
    webhook["alerts"][0]["labels"]["k8s_node_name"] = node_name

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-host-tamper-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, baseline = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-28T11:00:00Z",
            contained_at="2026-12-28T11:00:20Z",
        )
        assert baseline.ok, f"Baseline host isolation falhou: {baseline.findings}"

        orig_plan = (bundle_dir / "quarantine-plan.json").read_text(encoding="utf-8")
        orig_sums = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")

        def _restore() -> None:
            (bundle_dir / "quarantine-plan.json").write_text(orig_plan, encoding="utf-8")
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums, encoding="utf-8")

        def _rewrite_plan_and_rehash(doc: dict[str, Any]) -> None:
            (bundle_dir / "quarantine-plan.json").write_text(
                json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(bundle_dir)
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        # 1. Remover host_isolation -> HOST_ISOLATION_MISSING
        plan = json.loads(orig_plan)
        plan.pop("host_isolation", None)
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.HOST_ISOLATION_MISSING in {f.code for f in res.findings}
        _restore()

        # 2. Adulterar taint -> HOST_ISOLATION_INVALID
        plan = json.loads(orig_plan)
        plan["host_isolation"]["taint"] = "arkhe.io/weak=false:PreferNoSchedule"
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.HOST_ISOLATION_INVALID in {f.code for f in res.findings}
        _restore()

        # 3. Adulterar preserve_forensics_before_drain para False -> HOST_ISOLATION_INVALID
        plan = json.loads(orig_plan)
        plan["host_isolation"]["preserve_forensics_before_drain"] = False
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.HOST_ISOLATION_INVALID in {f.code for f in res.findings}
        _restore()

        # 4. Adulterar cordon_command -> HOST_ISOLATION_INVALID
        plan = json.loads(orig_plan)
        plan["host_isolation"]["cordon_command"] = ["kubectl", "uncordon", node_name]
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.HOST_ISOLATION_INVALID in {f.code for f in res.findings}
        _restore()

        # 5. Adulterar applied=True em mode='dry-run' -> HOST_ISOLATION_INVALID
        plan = json.loads(orig_plan)
        plan["host_isolation"]["applied"] = True
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.HOST_ISOLATION_INVALID in {f.code for f in res.findings}
        _restore()

        # 6. Nome de nó inválido em host_isolation -> HOST_NODE_NAME_INVALID
        plan = json.loads(orig_plan)
        plan["host_isolation"]["node_name"] = "INVALID_NODE;id"
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.HOST_NODE_NAME_INVALID in {f.code for f in res.findings}
        _restore()

        # 7. Chave desconhecida em host_isolation (F0.1 fechado) -> FORENSIC_UNKNOWN_FIELD
        plan = json.loads(orig_plan)
        plan["host_isolation"]["bypass_drain"] = True
        _rewrite_plan_and_rehash(plan)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore()


def test_pb_ir_08_serious_incident_notification_packet_sla_and_sanitization() -> None:
    """Teste consumidor fail-closed para PB-IR-08 (serious_incident_notification.json, SLA <= 24h, PII/segredos e SHA-256)."""
    # 0. Contrato fechado F0.1 e disciplina epistêmica (τ)
    assert ir.NOTIFICATION_SLA_HOURS_MAX == 24
    assert ir.SERIOUS_INCIDENT_LEGAL_CERTIFICATION_CLAIMED is False
    assert ir.SERIOUS_INCIDENT_EPISTEMIC_STATUS == "TECHNICAL_EVIDENCE_ONLY"
    required_contract_fields = {
        "incident_id",
        "detected_at_utc",
        "notification_sla_hours",
        "notification_deadline_utc",
        "triggered_criteria",
        "affected_digests",
        "containment_actions",
        "authority_targets",
        "downstream_notice_targets",
        "epistemic_status",
        "legal_certification_claimed",
    }
    assert required_contract_fields.issubset(set(ir.SERIOUS_INCIDENT_NOTIFICATION_SCHEMA_FIELDS))

    soc_rules = _load_soc_alert_rules(SOC_RULES_PATH)
    rule = soc_rules["ArkheSocAiEgressDlpExfiltrationDetected"]
    webhook = _build_tenant_alertmanager_webhook(
        rule,
        tenant_id="tenant-pb-ir-08",
        starts_at="2026-12-28T10:00:15Z",
        siem="arkhe-dlp-gateway",
        mitre_atlas="AML.T0024",
        reason="egress_dlp_secret_and_pii_blocked",
    )
    # Injetar PII e segredo literal na descrição do alerta para validar sanitização no pacote PB-IR-08
    synthetic_email = "titular.teste@exemplo.org.br"
    synthetic_cpf = "123.456.789-00"
    synthetic_secret = "ghp_PbIr08SyntheticTokenValue1234567890"
    webhook["alerts"][0]["annotations"]["description"] = (
        f"Exfiltração bloqueada contendo {synthetic_email}, CPF {synthetic_cpf} "
        f"e token {synthetic_secret}."
    )

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-pb-ir-08-") as tmp:
        bundle_dir = Path(tmp) / "bundle"
        _, verification = ir.execute_incident_response(
            webhook,
            mode="dry-run",
            output_dir=bundle_dir,
            detected_at="2026-12-28T10:00:00Z",
            contained_at="2026-12-28T10:00:45Z",
            emit_serious_incident_notification=True,
        )
        assert verification.ok, f"Bundle PB-IR-08 válido falhou: {verification.findings}"

        packet_path = bundle_dir / ir.SERIOUS_INCIDENT_NOTIFICATION_FILENAME
        assert packet_path.is_file(), (
            "execute_incident_response deve gerar serious_incident_notification.json para incidentes graves (PB-IR-08)."
        )

        orig_packet_raw = packet_path.read_text(encoding="utf-8")
        orig_sums_raw = (bundle_dir / ir.SHA256SUMS_FILENAME).read_text(encoding="utf-8")
        packet = json.loads(orig_packet_raw)
        sums_doc = json.loads(orig_sums_raw)

        # Garantir integração no manifesto SHA256SUMS.json
        assert ir.SERIOUS_INCIDENT_NOTIFICATION_FILENAME in sums_doc["bundle_files"]
        assert sums_doc["bundle_files"][ir.SERIOUS_INCIDENT_NOTIFICATION_FILENAME][
            "sha256"
        ] == ir.compute_file_sha256(packet_path)

        # Garantir campos obrigatórios, SLA <= 24h e disciplina epistêmica (τ)
        for key in required_contract_fields:
            assert key in packet, f"Campo obrigatório PB-IR-08 ausente: {key}"
        assert packet["playbook_id"] == "PB-IR-08"
        assert packet["legal_certification_claimed"] is False
        assert packet["epistemic_status"] == "TECHNICAL_EVIDENCE_ONLY"
        assert isinstance(packet["notification_sla_hours"], int)
        assert not isinstance(packet["notification_sla_hours"], bool)
        assert 1 <= packet["notification_sla_hours"] <= ir.NOTIFICATION_SLA_HOURS_MAX
        assert packet["detected_at_utc"] == "2026-12-28T10:00:00Z"
        assert packet["notification_deadline_utc"] == "2026-12-29T10:00:00Z"
        assert packet["triggered_criteria"]
        assert packet["affected_digests"]
        assert packet["containment_actions"]
        assert packet["authority_targets"]
        assert packet["downstream_notice_targets"]

        # Nenhum PII nem segredo literal pode persistir em serious_incident_notification.json
        assert synthetic_email not in orig_packet_raw
        assert synthetic_cpf not in orig_packet_raw
        assert synthetic_secret not in orig_packet_raw

        # Validação direta da função verify_serious_incident_notification_packet
        direct_findings = ir.verify_serious_incident_notification_packet(
            packet,
            bundle_files=sums_doc["bundle_files"],
            expected_incident_id=packet["incident_id"],
            expected_detected_at_utc=packet["detected_at_utc"],
        )
        assert direct_findings == [], f"Pacote PB-IR-08 válido retornou achados: {direct_findings}"

        def _rewrite_packet_and_rehash(mutated: dict[str, Any]) -> None:
            packet_path.write_text(
                json.dumps(mutated, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )
            recomputed = ir.build_sha256sums_manifest(
                bundle_dir,
                generated_at=sums_doc["generated_at"],
            )
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
                json.dumps(recomputed, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                encoding="utf-8",
            )

        def _restore() -> None:
            packet_path.write_text(orig_packet_raw, encoding="utf-8")
            (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(orig_sums_raw, encoding="utf-8")

        # 1. Omissão de cada campo obrigatório deve falhar fail-closed
        for omitted_field in (
            "incident_id",
            "detected_at_utc",
            "notification_deadline_utc",
            "triggered_criteria",
            "affected_digests",
            "containment_actions",
            "authority_targets",
            "downstream_notice_targets",
        ):
            mutated = json.loads(orig_packet_raw)
            mutated.pop(omitted_field, None)
            _rewrite_packet_and_rehash(mutated)
            res = ir.verify_forensic_bundle(bundle_dir)
            assert not res.ok, f"Verificador aceitou omissão de '{omitted_field}' em PB-IR-08."
            assert ir.SERIOUS_INCIDENT_FIELD_MISSING_CODE in {f.code for f in res.findings}, (
                f"Esperava {ir.SERIOUS_INCIDENT_FIELD_MISSING_CODE} para omissão de '{omitted_field}': {res.findings}"
            )
            _restore()

        # 2. SLA excedendo 24h (notification_sla_hours=25 ou deadline além de 24h) -> SERIOUS_INCIDENT_SLA_EXCEEDED
        mutated = json.loads(orig_packet_raw)
        mutated["notification_sla_hours"] = 25
        mutated["notification_deadline_utc"] = "2026-12-29T11:00:00Z"
        _rewrite_packet_and_rehash(mutated)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.SERIOUS_INCIDENT_SLA_EXCEEDED_CODE in {f.code for f in res.findings}
        _restore()

        # 3. Deadline excedendo janela declarada (mesmo com notification_sla_hours=24) -> SERIOUS_INCIDENT_SLA_EXCEEDED
        mutated = json.loads(orig_packet_raw)
        mutated["notification_deadline_utc"] = "2026-12-29T10:00:01Z"
        _rewrite_packet_and_rehash(mutated)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.SERIOUS_INCIDENT_SLA_EXCEEDED_CODE in {f.code for f in res.findings}
        _restore()

        # 4. Violação epistêmica (legal_certification_claimed=True) -> SERIOUS_INCIDENT_EPISTEMIC_VIOLATION
        mutated = json.loads(orig_packet_raw)
        mutated["legal_certification_claimed"] = True
        _rewrite_packet_and_rehash(mutated)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.SERIOUS_INCIDENT_EPISTEMIC_VIOLATION_CODE in {f.code for f in res.findings}
        _restore()

        # 5. Vazamento de PII (e-mail/CPF) -> SERIOUS_INCIDENT_PII_LEAK_DETECTED
        mutated = json.loads(orig_packet_raw)
        mutated["triggered_criteria"] = [
            f"Incidente envolvendo {synthetic_email} e CPF {synthetic_cpf}"
        ]
        _rewrite_packet_and_rehash(mutated)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.SERIOUS_INCIDENT_PII_LEAK_DETECTED_CODE in {f.code for f in res.findings}
        _restore()

        # 6. Vazamento de segredo literal -> SECRET_LEAK_DETECTED
        mutated = json.loads(orig_packet_raw)
        mutated["containment_actions"] = [f"revoked token {synthetic_secret}"]
        _rewrite_packet_and_rehash(mutated)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert "SECRET_LEAK_DETECTED" in {f.code for f in res.findings}
        _restore()

        # 7. Divergência de affected_digests em relação ao manifesto SHA256SUMS.json -> SERIOUS_INCIDENT_DIGEST_MISMATCH
        mutated = json.loads(orig_packet_raw)
        mutated["affected_digests"][0]["sha256"] = "a" * 64
        _rewrite_packet_and_rehash(mutated)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.SERIOUS_INCIDENT_DIGEST_MISMATCH_CODE in {f.code for f in res.findings}
        _restore()

        # 8. Adulteração direta de serious_incident_notification.json sem atualizar SHA256SUMS.json -> SHA256_MISMATCH
        mutated = json.loads(orig_packet_raw)
        mutated["triggered_criteria"].append("criterio-adulterado-sem-rehash")
        packet_path.write_text(
            json.dumps(mutated, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert "SHA256_MISMATCH" in {f.code for f in res.findings}
        _restore()

        # 9. Chave desconhecida (F0.1 fechado) -> FORENSIC_UNKNOWN_FIELD
        mutated = json.loads(orig_packet_raw)
        mutated["unexpected_extra_field"] = "forbidden"
        _rewrite_packet_and_rehash(mutated)
        res = ir.verify_forensic_bundle(bundle_dir)
        assert not res.ok
        assert ir.FORENSIC_UNKNOWN_FIELD_CODE in {f.code for f in res.findings}
        _restore()

        # 10. Remoção de serious_incident_notification.json em incidente SEV-1 -> SERIOUS_INCIDENT_NOTIFICATION_MISSING
        packet_path.unlink()
        recomputed_without_notif = ir.build_sha256sums_manifest(
            bundle_dir,
            generated_at=sums_doc["generated_at"],
        )
        (bundle_dir / ir.SHA256SUMS_FILENAME).write_text(
            json.dumps(recomputed_without_notif, indent=2, ensure_ascii=False, allow_nan=False)
            + "\n",
            encoding="utf-8",
        )
        res = ir.verify_forensic_bundle(
            bundle_dir,
            require_serious_incident_notification=True,
        )
        assert not res.ok
        assert ir.SERIOUS_INCIDENT_NOTIFICATION_MISSING_CODE in {f.code for f in res.findings}
        _restore()


if __name__ == "__main__":
    unittest.main()
