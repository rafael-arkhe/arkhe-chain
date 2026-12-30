"""Suíte de validação Cloud Security & SOC (NetworkPolicy, Falco/SIEM, IAM e SG/NSG).

Compatível com `pytest` e `python -m unittest discover -s ops/multicloud/tests`.
Inclui testes contra os manifestos reais do repositório e testes negativos
(mutações em diretórios temporários) comprovando que remover ou enfraquecer
qualquer controle faz o validador falhar (fail-closed).
"""

from __future__ import annotations

import json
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
import check_stride_threat_models as stride  # noqa: E402

CHART = ROOT / "ops/multicloud/charts/arkhe-service"
INFRA = ROOT / "ops/multicloud/infra"
PROMETHEUS = ROOT / "ops/prometheus"
DUMMY_DIGEST = "sha256:" + "a" * 64


def _copy_tree(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst)
    return dst


def test_soc_rules_cover_l10_quarantine_and_safety_sidecar() -> None:
    """Garante cobertura dos alertas L10/Safety Sidecar e falha fail-closed se removidos."""
    soc_rules_path = PROMETHEUS / "soc-security-rules.yml"
    soc_doc = yaml.safe_load(soc_rules_path.read_text(encoding="utf-8"))
    groups = {g["name"]: g for g in soc_doc.get("groups", []) if isinstance(g, dict)}
    assert "arkhe-soc-security" in groups, (
        "Grupo obrigatório `arkhe-soc-security` ausente em ops/prometheus/soc-security-rules.yml."
    )

    rules_by_name = {
        r["alert"]: r
        for r in groups["arkhe-soc-security"].get("rules", [])
        if isinstance(r, dict) and "alert" in r
    }
    expected_specs = {
        "ArkheSocL10QuarantineActive": (
            "arkhe_jules_daemon_l10_quarantine_active == 1",
            "critical",
        ),
        "ArkheSocSafetySidecarUnhealthy": (
            "arkhe_safety_sidecar_health_ready == 0",
            "critical",
        ),
        "ArkheSocSafetySidecarVetoSpike": (
            'increase(arkhe_safety_sidecar_decisions_total{decision=~"veto|error"}[5m]) >= 5',
            "warning",
        ),
    }
    expected_runbook = "ops/runbooks/ir-playbooks.md#pb-ir-05-quarentena-l10-e-safety-sidecar"
    for alert_name, (expected_expr, expected_severity) in expected_specs.items():
        assert alert_name in rules_by_name, (
            f"Alerta obrigatório `{alert_name}` ausente no grupo `arkhe-soc-security`."
        )
        rule = rules_by_name[alert_name]
        assert rule.get("expr") == expected_expr
        assert rule.get("for") == "1m"
        assert (rule.get("labels") or {}).get("severity") == expected_severity
        annotations = rule.get("annotations") or {}
        assert annotations.get("runbook_url") == expected_runbook
        assert annotations.get("mttd_slo") and annotations.get("mttr_slo")
        assert annotations.get("mttd_target") and annotations.get("mttr_target")

    assert (rules_by_name["ArkheSocL10QuarantineActive"].get("labels") or {}).get(
        "mitre_atlas_tactic"
    ) == "impact", (
        "Alerta `ArkheSocL10QuarantineActive` deve declarar `labels.mitre_atlas_tactic: impact`."
    )

    # Teste negativo fail-closed: deletar alertas L10/Safety Sidecar deve falhar auditoria
    runbooks = ROOT / "ops/runbooks"
    for dropped_alert in expected_specs:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            mut_path = prom_copy / "soc-security-rules.yml"
            mut_doc = yaml.safe_load(mut_path.read_text(encoding="utf-8"))
            for grp in mut_doc.get("groups", []):
                grp["rules"] = [r for r in grp.get("rules", []) if r.get("alert") != dropped_alert]
            mut_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert "PROM_SOC_L10_SIDECAR_ALERT_MISSING" in codes, (
                f"Remover `{dropped_alert}` deveria falhar com PROM_SOC_L10_SIDECAR_ALERT_MISSING, "
                f"obtido: {findings}"
            )

    # Teste negativo fail-closed: remover mitre_atlas_tactic: impact de ArkheSocL10QuarantineActive
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_path = prom_copy / "soc-security-rules.yml"
        mut_doc = yaml.safe_load(mut_path.read_text(encoding="utf-8"))
        for grp in mut_doc.get("groups", []):
            for rule in grp.get("rules", []):
                if rule.get("alert") == "ArkheSocL10QuarantineActive":
                    (rule.get("labels") or {}).pop("mitre_atlas_tactic", None)
        mut_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert soc.SOC_MITRE_ATLAS_TACTIC_MISSING in codes, (
            "Remover `mitre_atlas_tactic: impact` de `ArkheSocL10QuarantineActive` deveria falhar "
            f"com {soc.SOC_MITRE_ATLAS_TACTIC_MISSING}, obtido: {findings}"
        )


def test_pb_ir_05_loopback_scrape_and_blindspot_alerts_enforced() -> None:
    """Garante scrape loopback CG-7 e alertas de ponto cego PB-IR-05 com falha fail-closed."""
    assert set(soc.REQUIRED_PB_IR_05_LOOPBACK_JOBS) == {
        "arkhe-jules-daemon",
        "arkhe-jules-safety-sidecar",
    }

    prom_cfg = yaml.safe_load((PROMETHEUS / "prometheus.yml").read_text(encoding="utf-8"))
    jobs_by_name = {
        j["job_name"]: j
        for j in (prom_cfg.get("scrape_configs") or [])
        if isinstance(j, dict) and "job_name" in j
    }
    for job_name in soc.REQUIRED_PB_IR_05_LOOPBACK_JOBS:
        assert job_name in jobs_by_name, (
            f"Job loopback obrigatório `{job_name}` ausente em ops/prometheus/prometheus.yml."
        )
        targets = [
            t
            for cfg in (jobs_by_name[job_name].get("static_configs") or [])
            if isinstance(cfg, dict)
            for t in (cfg.get("targets") or [])
        ]
        assert targets, f"Job `{job_name}` deve declarar ao menos um target loopback 127.0.0.1."
        assert all(str(t).startswith("127.0.0.1:") for t in targets), (
            f"Job `{job_name}` deve restringir targets a loopback 127.0.0.1 (CG-7), obtido: {targets}"
        )

    soc_doc = yaml.safe_load((PROMETHEUS / "soc-security-rules.yml").read_text(encoding="utf-8"))
    alerts_by_name = {
        r["alert"]: r
        for g in (soc_doc.get("groups") or [])
        if isinstance(g, dict)
        for r in (g.get("rules") or [])
        if isinstance(r, dict) and "alert" in r
    }
    for alert_name, expected_expr in soc.REQUIRED_PB_IR_05_BLINDSPOT_ALERTS:
        assert alert_name in alerts_by_name, (
            f"Alerta de ponto cego obrigatório `{alert_name}` ausente em soc-security-rules.yml."
        )
        assert alerts_by_name[alert_name].get("expr") == expected_expr
        assert (alerts_by_name[alert_name].get("labels") or {}).get("severity") == "critical"
        assert (alerts_by_name[alert_name].get("labels") or {}).get("category") == (
            "telemetry-blindspot"
        )

    runbooks = ROOT / "ops/runbooks"

    # Negativo 1: remover job loopback de prometheus.yml deve falhar fail-closed
    for dropped_job in soc.REQUIRED_PB_IR_05_LOOPBACK_JOBS:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            prom_path = prom_copy / "prometheus.yml"
            mut_prom = yaml.safe_load(prom_path.read_text(encoding="utf-8"))
            mut_prom["scrape_configs"] = [
                j for j in mut_prom["scrape_configs"] if j.get("job_name") != dropped_job
            ]
            prom_path.write_text(yaml.safe_dump(mut_prom), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert "PROM_PB_IR_05_SCRAPE_MISSING" in codes, (
                f"Remover `{dropped_job}` deveria falhar com PROM_PB_IR_05_SCRAPE_MISSING, "
                f"obtido: {findings}"
            )

    # Negativo 2: expor target não-loopback (violação CG-7) deve falhar fail-closed
    for bad_target in ("0.0.0.0:9100", "arkhe-jules-daemon:9100", "10.0.0.12:9101"):
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            prom_path = prom_copy / "prometheus.yml"
            mut_prom = yaml.safe_load(prom_path.read_text(encoding="utf-8"))
            for job in mut_prom["scrape_configs"]:
                if job.get("job_name") == "arkhe-jules-daemon":
                    job["static_configs"] = [{"targets": [bad_target]}]
            prom_path.write_text(yaml.safe_dump(mut_prom), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert "PROM_PB_IR_05_NON_LOOPBACK_TARGET" in codes, (
                f"Target não-loopback `{bad_target}` deveria falhar com "
                f"PROM_PB_IR_05_NON_LOOPBACK_TARGET (CG-7), obtido: {findings}"
            )

    # Negativo 3: remover alerta de ponto cego PB-IR-05 deve falhar fail-closed
    for dropped_alert, _ in soc.REQUIRED_PB_IR_05_BLINDSPOT_ALERTS:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            soc_path = prom_copy / "soc-security-rules.yml"
            mut_soc = yaml.safe_load(soc_path.read_text(encoding="utf-8"))
            for grp in mut_soc.get("groups", []):
                grp["rules"] = [r for r in grp.get("rules", []) if r.get("alert") != dropped_alert]
            soc_path.write_text(yaml.safe_dump(mut_soc), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert "PROM_SOC_PB_IR_05_BLINDSPOT_ALERT_MISSING" in codes, (
                f"Remover `{dropped_alert}` deveria falhar com "
                f"PROM_SOC_PB_IR_05_BLINDSPOT_ALERT_MISSING, obtido: {findings}"
            )


def test_soc_rules_cover_ai_cost_harvesting_dos_and_rag_chaff() -> None:
    """Garante cobertura SOC para Cost Harvesting, DoS de IA e RAG Chaff com falha fail-closed."""
    assert soc.REQUIRED_MITRE_ATLAS_TACTICS == (
        "collection",
        "discovery",
        "defense_evasion",
        "exfiltration",
        "impact",
    )

    soc_rules_path = PROMETHEUS / "soc-security-rules.yml"
    soc_doc = yaml.safe_load(soc_rules_path.read_text(encoding="utf-8"))
    groups = {g["name"]: g for g in soc_doc.get("groups", []) if isinstance(g, dict)}
    assert "arkhe-soc-security" in groups, (
        "Grupo obrigatório `arkhe-soc-security` ausente em ops/prometheus/soc-security-rules.yml."
    )

    rules_by_name = {
        r["alert"]: r
        for r in groups["arkhe-soc-security"].get("rules", [])
        if isinstance(r, dict) and "alert" in r
    }
    expected_specs = {
        "ArkheSocAiCostHarvestingSpike": (
            "arkhe_gateway_tenant_tokens_total",
            "warning",
            "ops/runbooks/ir-playbooks.md#ArkheSocAiCostHarvestingSpike",
        ),
        "ArkheSocAiDenialOfServiceSaturation": (
            "arkhe_gateway_quota_rejections_total",
            "critical",
            "ops/runbooks/ir-playbooks.md#ArkheSocAiDenialOfServiceSaturation",
        ),
        "ArkheSocRagChaffPoisoningSpike": (
            "arkhe_rag_chaff_rejections_total",
            "warning",
            "ops/runbooks/ir-playbooks.md#ArkheSocRagChaffPoisoningSpike",
        ),
    }

    for alert_name, (
        expected_metric,
        expected_severity,
        expected_runbook,
    ) in expected_specs.items():
        assert alert_name in rules_by_name, (
            f"Alerta obrigatório `{alert_name}` ausente no grupo `arkhe-soc-security`."
        )
        rule = rules_by_name[alert_name]
        assert expected_metric in str(rule.get("expr") or ""), (
            f"Expressão de `{alert_name}` deve referenciar `{expected_metric}`."
        )
        labels = rule.get("labels") or {}
        assert labels.get("severity") == expected_severity
        assert str(labels.get("soc")).lower() == "true"
        assert labels.get("mitre_atlas"), f"Alerta `{alert_name}` deve declarar label mitre_atlas."
        assert labels.get("mitre_atlas_tactic") == "impact", (
            f"Alerta `{alert_name}` deve declarar `labels.mitre_atlas_tactic: impact`."
        )
        annotations = rule.get("annotations") or {}
        assert annotations.get("runbook_url") == expected_runbook
        assert annotations.get("mttd_target") and annotations.get("mttr_target")

    # Valida cobertura dos 3 alertas na suíte promtool soc-security-rules.test.yml
    promtool_test_doc = yaml.safe_load(
        (PROMETHEUS / "soc-security-rules.test.yml").read_text(encoding="utf-8")
    )
    tested_alerts = {
        case.get("alertname")
        for test_block in (promtool_test_doc.get("tests") or [])
        if isinstance(test_block, dict)
        for case in (test_block.get("alert_rule_test") or [])
        if isinstance(case, dict)
    }
    for alert_name in expected_specs:
        assert alert_name in tested_alerts, (
            f"Alerta `{alert_name}` deve possuir caso de teste em ops/prometheus/soc-security-rules.test.yml."
        )

    # Teste negativo fail-closed: deletar qualquer um dos 3 alertas deve falhar auditoria SOC
    runbooks = ROOT / "ops/runbooks"
    for dropped_alert in expected_specs:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            mut_path = prom_copy / "soc-security-rules.yml"
            mut_doc = yaml.safe_load(mut_path.read_text(encoding="utf-8"))
            for grp in mut_doc.get("groups", []):
                grp["rules"] = [r for r in grp.get("rules", []) if r.get("alert") != dropped_alert]
            mut_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert "PROM_SOC_AI_SECURITY_ALERT_MISSING" in codes, (
                f"Remover `{dropped_alert}` deveria falhar com PROM_SOC_AI_SECURITY_ALERT_MISSING, "
                f"obtido: {findings}"
            )

    # Teste negativo fail-closed: remover mitre_atlas_tactic: impact de cada um dos 3 alertas
    for mutated_alert in expected_specs:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            mut_path = prom_copy / "soc-security-rules.yml"
            mut_doc = yaml.safe_load(mut_path.read_text(encoding="utf-8"))
            for grp in mut_doc.get("groups", []):
                for rule in grp.get("rules", []):
                    if rule.get("alert") == mutated_alert:
                        (rule.get("labels") or {}).pop("mitre_atlas_tactic", None)
            mut_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert soc.SOC_MITRE_ATLAS_TACTIC_MISSING in codes, (
                f"Remover `mitre_atlas_tactic: impact` de `{mutated_alert}` deveria falhar com "
                f"{soc.SOC_MITRE_ATLAS_TACTIC_MISSING}, obtido: {findings}"
            )

    # Teste negativo fail-closed: omitir qualquer uma das 5 táticas obrigatórias MITRE ATLAS
    for dropped_tactic in soc.REQUIRED_MITRE_ATLAS_TACTICS:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            mut_path = prom_copy / "soc-security-rules.yml"
            mut_doc = yaml.safe_load(mut_path.read_text(encoding="utf-8"))
            for grp in mut_doc.get("groups", []):
                for rule in grp.get("rules", []):
                    labels = rule.get("labels") or {}
                    if labels.get("mitre_atlas_tactic") == dropped_tactic:
                        labels.pop("mitre_atlas_tactic", None)
            mut_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert soc.SOC_MITRE_ATLAS_TACTIC_MISSING in codes, (
                f"Omitir a tática `{dropped_tactic}` de `soc-security-rules.yml` deveria falhar "
                f"com {soc.SOC_MITRE_ATLAS_TACTIC_MISSING}, obtido: {findings}"
            )


def test_soc_ai_atlas_scrape_and_alertmanager_tenant_grouping() -> None:
    """Garante jobs de scrape AI/ATLAS, alertas de ponto cego e group_by com tenant_id no Alertmanager."""
    assert set(soc.REQUIRED_AI_ATLAS_SCRAPE_JOBS) == {
        "arkhe-serving-gateway",
        "arkhe-ask",
    }

    prom_cfg = yaml.safe_load((PROMETHEUS / "prometheus.yml").read_text(encoding="utf-8"))
    jobs_by_name = {
        j["job_name"]: j
        for j in (prom_cfg.get("scrape_configs") or [])
        if isinstance(j, dict) and "job_name" in j
    }
    for job_name in soc.REQUIRED_AI_ATLAS_SCRAPE_JOBS:
        assert job_name in jobs_by_name, (
            f"Job obrigatório MITRE ATLAS `{job_name}` ausente em ops/prometheus/prometheus.yml."
        )
        assert jobs_by_name[job_name].get("metrics_path", "/metrics") == "/metrics"
        targets = [
            t
            for cfg in (jobs_by_name[job_name].get("static_configs") or [])
            if isinstance(cfg, dict)
            for t in (cfg.get("targets") or [])
        ]
        assert targets, f"Job `{job_name}` deve declarar ao menos um target válido."

    am_cfg = yaml.safe_load((PROMETHEUS / "alertmanager.yml").read_text(encoding="utf-8"))
    soc_routes = soc._find_soc_routes(am_cfg["route"])
    assert soc_routes, "Rota SOC dedicada ausente em ops/prometheus/alertmanager.yml."
    assert any(
        isinstance(r.get("group_by"), list) and "tenant_id" in r["group_by"] for r in soc_routes
    ), "Rota SOC em ops/prometheus/alertmanager.yml deve incluir 'tenant_id' em group_by."

    soc_doc = yaml.safe_load((PROMETHEUS / "soc-security-rules.yml").read_text(encoding="utf-8"))
    alerts_by_name = {
        r["alert"]: r
        for g in (soc_doc.get("groups") or [])
        if isinstance(g, dict)
        for r in (g.get("rules") or [])
        if isinstance(r, dict) and "alert" in r
    }
    for alert_name, expected_expr in soc.REQUIRED_AI_ATLAS_BLINDSPOT_ALERTS:
        assert alert_name in alerts_by_name, (
            f"Alerta de ponto cego MITRE ATLAS `{alert_name}` ausente em soc-security-rules.yml."
        )
        assert alerts_by_name[alert_name].get("expr") == expected_expr
        assert (alerts_by_name[alert_name].get("labels") or {}).get("category") == (
            "telemetry-blindspot"
        )

    # Contrato do produtor: arkhe_rag_chaff_rejections_total (arkhe-ask) emite `tenant_id`
    # (com teto MAX_TRACKED_CHAFF_TENANTS + "__other__") e o scrape Prometheus adiciona
    # `instance="arkhe-ask:3000"`. ArkheSocRagChaffPoisoningSpike deve interpolar ambos os
    # labels reais em produção e refletir esses mesmos labels nos fixtures promtool.
    assert "ArkheSocRagChaffPoisoningSpike" in alerts_by_name, (
        "Alerta obrigatório `ArkheSocRagChaffPoisoningSpike` ausente em soc-security-rules.yml."
    )
    chaff_rule = alerts_by_name["ArkheSocRagChaffPoisoningSpike"]
    chaff_annotations = chaff_rule.get("annotations") or {}
    chaff_summary = str(chaff_annotations.get("summary") or "")
    chaff_description = str(chaff_annotations.get("description") or "")
    assert "{{ $labels.tenant_id }}" in chaff_summary, (
        "Anotação `summary` de `ArkheSocRagChaffPoisoningSpike` deve interpolar "
        "`{{ $labels.tenant_id }}` emitido pelo produtor `arkhe-ask/src/telemetry.rs`."
    )
    assert "{{ $labels.instance }}" in chaff_summary, (
        "Anotação `summary` de `ArkheSocRagChaffPoisoningSpike` deve interpolar "
        "`{{ $labels.instance }}` compatível com o scrape real de `arkhe-ask`."
    )
    assert "{{ $labels.tenant_id }}" in chaff_description, (
        "Anotação `description` de `ArkheSocRagChaffPoisoningSpike` deve citar "
        "`{{ $labels.tenant_id }}` para triagem imediata por tenant."
    )
    assert "FS -> H5 + V1" in chaff_description, (
        "Anotação `description` de `ArkheSocRagChaffPoisoningSpike` deve referenciar "
        "a trilha imutável `FS -> H5 + V1`."
    )

    promtool_test_doc = yaml.safe_load(
        (PROMETHEUS / "soc-security-rules.test.yml").read_text(encoding="utf-8")
    )
    chaff_positive_series_found = False
    chaff_negative_series_found = False
    chaff_exp_alert_found = False
    for test_block in promtool_test_doc.get("tests") or []:
        if not isinstance(test_block, dict):
            continue
        for item in test_block.get("input_series") or []:
            if not isinstance(item, dict):
                continue
            series_expr = str(item.get("series") or "")
            if series_expr.startswith("arkhe_rag_chaff_rejections_total"):
                if (
                    series_expr
                    == 'arkhe_rag_chaff_rejections_total{tenant_id="tenant-abuse",instance="arkhe-ask:3000"}'
                ):
                    chaff_positive_series_found = True
                elif (
                    series_expr
                    == 'arkhe_rag_chaff_rejections_total{tenant_id="tenant-normal",instance="arkhe-ask:3000"}'
                ):
                    chaff_negative_series_found = True
                else:
                    raise AssertionError(
                        "Fixture promtool de `arkhe_rag_chaff_rejections_total` deve declarar "
                        '`tenant_id` (`tenant-abuse` ou `tenant-normal`) e `instance="arkhe-ask:3000"`: '
                        f"{series_expr}"
                    )
        for case in test_block.get("alert_rule_test") or []:
            if not isinstance(case, dict) or case.get("alertname") != (
                "ArkheSocRagChaffPoisoningSpike"
            ):
                continue
            for exp_alert in case.get("exp_alerts") or []:
                if not isinstance(exp_alert, dict):
                    continue
                chaff_exp_alert_found = True
                exp_labels = exp_alert.get("exp_labels") or {}
                exp_annotations = exp_alert.get("exp_annotations") or {}
                assert exp_labels.get("tenant_id") == "tenant-abuse", (
                    "`exp_labels` de `ArkheSocRagChaffPoisoningSpike` deve conter "
                    '`tenant_id="tenant-abuse"`.'
                )
                assert exp_labels.get("instance") == "arkhe-ask:3000"
                assert exp_annotations.get("summary") == (
                    chaff_summary.replace("{{ $labels.tenant_id }}", "tenant-abuse").replace(
                        "{{ $labels.instance }}", "arkhe-ask:3000"
                    )
                )
                assert exp_annotations.get("description") == (
                    chaff_description.replace("{{ $labels.tenant_id }}", "tenant-abuse").replace(
                        "{{ $labels.instance }}", "arkhe-ask:3000"
                    )
                )
    assert chaff_positive_series_found, (
        'Série positiva `arkhe_rag_chaff_rejections_total{tenant_id="tenant-abuse",instance="arkhe-ask:3000"}` '
        "ausente em ops/prometheus/soc-security-rules.test.yml."
    )
    assert chaff_negative_series_found, (
        'Série negativa `arkhe_rag_chaff_rejections_total{tenant_id="tenant-normal",instance="arkhe-ask:3000"}` '
        "ausente em ops/prometheus/soc-security-rules.test.yml."
    )
    assert chaff_exp_alert_found, (
        "Caso positivo de `ArkheSocRagChaffPoisoningSpike` ausente em "
        "ops/prometheus/soc-security-rules.test.yml."
    )

    runbooks = ROOT / "ops/runbooks"

    # Negativo 1: remover job arkhe-serving-gateway ou arkhe-ask deve falhar fail-closed
    for dropped_job in soc.REQUIRED_AI_ATLAS_SCRAPE_JOBS:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            prom_path = prom_copy / "prometheus.yml"
            mut_prom = yaml.safe_load(prom_path.read_text(encoding="utf-8"))
            mut_prom["scrape_configs"] = [
                j for j in mut_prom["scrape_configs"] if j.get("job_name") != dropped_job
            ]
            prom_path.write_text(yaml.safe_dump(mut_prom), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert "PROM_AI_ATLAS_SCRAPE_MISSING" in codes, (
                f"Remover `{dropped_job}` deveria falhar com PROM_AI_ATLAS_SCRAPE_MISSING, "
                f"obtido: {findings}"
            )

    # Negativo 2: remover tenant_id do group_by da rota SOC no Alertmanager deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        am_path = prom_copy / "alertmanager.yml"
        mut_am = yaml.safe_load(am_path.read_text(encoding="utf-8"))
        for route in soc._find_soc_routes(mut_am["route"]):
            route["group_by"] = [g for g in (route.get("group_by") or []) if g != "tenant_id"]
        am_path.write_text(yaml.safe_dump(mut_am), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert "AM_SOC_TENANT_GROUP_BY_MISSING" in codes, (
            f"Remover 'tenant_id' de group_by deveria falhar com AM_SOC_TENANT_GROUP_BY_MISSING, "
            f"obtido: {findings}"
        )

    # Negativo 3: remover alerta de ponto cego MITRE ATLAS deve falhar fail-closed
    for dropped_alert, _ in soc.REQUIRED_AI_ATLAS_BLINDSPOT_ALERTS:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            soc_path = prom_copy / "soc-security-rules.yml"
            mut_soc = yaml.safe_load(soc_path.read_text(encoding="utf-8"))
            for grp in mut_soc.get("groups", []):
                grp["rules"] = [r for r in grp.get("rules", []) if r.get("alert") != dropped_alert]
            soc_path.write_text(yaml.safe_dump(mut_soc), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert "PROM_SOC_AI_ATLAS_BLINDSPOT_ALERT_MISSING" in codes, (
                f"Remover `{dropped_alert}` deveria falhar com "
                f"PROM_SOC_AI_ATLAS_BLINDSPOT_ALERT_MISSING, obtido: {findings}"
            )


def test_soc_indicator_removal_falco_and_alert_present() -> None:
    """Garante presença da cadeia Falco -> Prometheus -> Runbook PB-IR-06 para Indicator Removal."""
    falco_path = PROMETHEUS / "falco/arkhe-runtime-rules.yaml"
    falco_entries = yaml.safe_load(falco_path.read_text(encoding="utf-8"))
    lists_by_name = {e["list"]: e for e in falco_entries if isinstance(e, dict) and "list" in e}
    rules_by_name = {e["rule"]: e for e in falco_entries if isinstance(e, dict) and "rule" in e}

    assert "arkhe_audit_evidence_paths" in lists_by_name, (
        "Lista obrigatória `arkhe_audit_evidence_paths` ausente em arkhe-runtime-rules.yaml."
    )
    expected_paths = {
        "/var/log/arkhe",
        "/var/lib/arkhe/evidence",
        "/var/lib/arkhe/v1",
        "/var/lib/arkhe/h5",
    }
    declared_paths = set(lists_by_name["arkhe_audit_evidence_paths"].get("items") or [])
    assert expected_paths.issubset(declared_paths), (
        f"Caminhos ausentes em `arkhe_audit_evidence_paths`: {expected_paths - declared_paths}"
    )
    assert not any(
        any(ch in str(item) for ch in ("*", "?", "[", "]")) for item in declared_paths
    ), f"Lista `arkhe_audit_evidence_paths` não deve conter globs em pmatch: {declared_paths}"

    macros_by_name = {
        e["macro"]: str(e.get("condition") or "")
        for e in falco_entries
        if isinstance(e, dict) and "macro" in e
    }
    assert "arkhe_audit_evidence_path_target" in macros_by_name, (
        "Macro obrigatória `arkhe_audit_evidence_path_target` ausente em arkhe-runtime-rules.yaml."
    )
    path_macro = macros_by_name["arkhe_audit_evidence_path_target"]
    for req_field in ("fs.path.name", "fs.path.source", "fs.path.target"):
        assert req_field in path_macro, (
            f"Campo `{req_field}` ausente na macro `arkhe_audit_evidence_path_target`."
        )

    falco_rule_name = "Arkhe Audit Log or Evidence Tampering"
    assert falco_rule_name in rules_by_name, (
        f"Regra Falco obrigatória `{falco_rule_name}` ausente em arkhe-runtime-rules.yaml."
    )
    falco_rule = rules_by_name[falco_rule_name]
    assert str(falco_rule.get("priority", "")).upper() == "CRITICAL"
    assert falco_rule.get("enabled") is not False
    falco_output = str(falco_rule.get("output") or "")
    for required_output_field in (
        "file=%fd.name",
        "path=%fs.path.name",
        "src=%fs.path.source",
        "dst=%fs.path.target",
        "arg_path=%evt.arg.path",
        "oldpath=%evt.arg.oldpath",
        "newpath=%evt.arg.newpath",
        "syscall=%evt.type",
    ):
        assert required_output_field in falco_output, (
            f"Campo `{required_output_field}` ausente no `output` da regra Falco `{falco_rule_name}`."
        )
    falco_tags = set(falco_rule.get("tags") or [])
    for required_tag in (
        "soc",
        "mitre_defense_evasion",
        "mitre_atlas_indicator_removal",
        "arkhe_soc",
    ):
        assert required_tag in falco_tags, (
            f"Tag obrigatória `{required_tag}` ausente na regra Falco `{falco_rule_name}`."
        )

    soc_doc = yaml.safe_load((PROMETHEUS / "soc-security-rules.yml").read_text(encoding="utf-8"))
    alerts_by_name = {
        r["alert"]: r
        for g in (soc_doc.get("groups") or [])
        if isinstance(g, dict)
        for r in (g.get("rules") or [])
        if isinstance(r, dict) and "alert" in r
    }
    alert_name = "ArkheSocIndicatorRemovalDetected"
    assert alert_name in alerts_by_name, (
        f"Alerta obrigatório `{alert_name}` ausente em soc-security-rules.yml."
    )
    alert_rule = alerts_by_name[alert_name]
    assert falco_rule_name in str(alert_rule.get("expr") or "")
    labels = alert_rule.get("labels") or {}
    assert labels.get("category") == "defense_evasion"
    assert labels.get("mitre_atlas_tactic") == "defense_evasion"
    assert labels.get("mitre_atlas_technique") == "indicator_removal"
    assert labels.get("severity") == "critical"
    assert str(labels.get("soc")).lower() == "true"
    assert labels.get("pager") == "oncall-soc"
    annotations = alert_rule.get("annotations") or {}
    assert annotations.get("runbook_url") == (
        "ops/runbooks/ir-playbooks.md#ArkheSocIndicatorRemovalDetected"
    )
    assert annotations.get("mttd_target") and annotations.get("mttr_target")

    # Valida cobertura do alerta na suíte promtool soc-security-rules.test.yml
    promtool_test_doc = yaml.safe_load(
        (PROMETHEUS / "soc-security-rules.test.yml").read_text(encoding="utf-8")
    )
    tested_alerts = {
        case.get("alertname")
        for test_block in (promtool_test_doc.get("tests") or [])
        if isinstance(test_block, dict)
        for case in (test_block.get("alert_rule_test") or [])
        if isinstance(case, dict)
    }
    assert alert_name in tested_alerts, (
        f"Alerta `{alert_name}` deve possuir caso de teste em ops/prometheus/soc-security-rules.test.yml."
    )

    # Valida presença da seção PB-IR-06 no runbook
    ir_text = (ROOT / "ops/runbooks/ir-playbooks.md").read_text(encoding="utf-8")
    assert "## ArkheSocIndicatorRemovalDetected" in ir_text
    assert "PB-IR-06" in ir_text

    runbooks = ROOT / "ops/runbooks"

    # Negativo 1: deletar a regra Falco deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        mut_entries = [
            e
            for e in yaml.safe_load(mut_falco_path.read_text(encoding="utf-8"))
            if not (isinstance(e, dict) and e.get("rule") == falco_rule_name)
        ]
        mut_falco_path.write_text(yaml.safe_dump(mut_entries), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert "FALCO_REQUIRED_RULE_MISSING" in codes, (
            f"Remover `{falco_rule_name}` deveria falhar com FALCO_REQUIRED_RULE_MISSING, "
            f"obtido: {findings}"
        )

    # Negativo 2: deletar o alerta Prometheus deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_soc_path = prom_copy / "soc-security-rules.yml"
        mut_doc = yaml.safe_load(mut_soc_path.read_text(encoding="utf-8"))
        for grp in mut_doc.get("groups", []):
            grp["rules"] = [r for r in grp.get("rules", []) if r.get("alert") != alert_name]
        mut_soc_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert "PROM_SOC_INDICATOR_REMOVAL_ALERT_MISSING" in codes, (
            f"Remover `{alert_name}` deveria falhar com "
            f"PROM_SOC_INDICATOR_REMOVAL_ALERT_MISSING, obtido: {findings}"
        )

    # Negativo 3: remover âncora do runbook deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_ir_path = runbooks_copy / "ir-playbooks.md"
        mut_ir_path.write_text(
            mut_ir_path.read_text(encoding="utf-8").replace(
                "## ArkheSocIndicatorRemovalDetected",
                "## SecaoIndicatorRemovalRemovida",
            ),
            encoding="utf-8",
        )

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert "PROM_SOC_RUNBOOK_SECTION_MISSING" in codes, (
            f"Remover âncora `{alert_name}` do runbook deveria falhar com "
            f"PROM_SOC_RUNBOOK_SECTION_MISSING, obtido: {findings}"
        )

    # Negativo 4: remover campos path-based (mantendo apenas fd.name) deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        mut_entries = yaml.safe_load(mut_falco_path.read_text(encoding="utf-8"))
        for entry in mut_entries:
            if isinstance(entry, dict) and entry.get("macro") == "arkhe_audit_evidence_target":
                entry["condition"] = "(fd.name pmatch (arkhe_audit_evidence_paths))"
        mut_falco_path.write_text(yaml.safe_dump(mut_entries), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert soc.FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING in codes, (
            "Remover campos path-based da macro `arkhe_audit_evidence_target` deveria falhar com "
            f"{soc.FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING}, obtido: {findings}"
        )

    # Negativo 5: reintroduzir glob inválido em lista usada por pmatch deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        mut_entries = yaml.safe_load(mut_falco_path.read_text(encoding="utf-8"))
        for entry in mut_entries:
            if isinstance(entry, dict) and entry.get("list") == "arkhe_audit_evidence_paths":
                items = list(entry.get("items") or [])
                items.append("*.wal")
                entry["items"] = items
        mut_falco_path.write_text(yaml.safe_dump(mut_entries), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert soc.FALCO_PMATCH_GLOB_INVALID in codes, (
            "Incluir glob `*.wal` em `arkhe_audit_evidence_paths` usada por `pmatch` deveria "
            f"falhar com {soc.FALCO_PMATCH_GLOB_INVALID}, obtido: {findings}"
        )

    # Positivo de compatibilidade: campos modernos fs.path.* também satisfazem o auditor
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        mut_entries = yaml.safe_load(mut_falco_path.read_text(encoding="utf-8"))
        for entry in mut_entries:
            if isinstance(entry, dict) and entry.get("macro") == "arkhe_audit_evidence_target":
                entry["condition"] = (
                    "(fs.path.name pmatch (arkhe_audit_evidence_paths) or "
                    "fs.path.source pmatch (arkhe_audit_evidence_paths) or "
                    "fs.path.target pmatch (arkhe_audit_evidence_paths) or "
                    "fd.name pmatch (arkhe_audit_evidence_paths))"
                )
        mut_falco_path.write_text(yaml.safe_dump(mut_entries), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert soc.FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING not in codes, (
            "Conjunto moderno `fs.path.*` deveria satisfazer o auditor sem "
            f"{soc.FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING}, obtido: {findings}"
        )


def test_soc_indicator_removal_rejects_fd_only_condition_and_pmatch_globs() -> None:
    """Garante falha fail-closed ao remover `fs.path.*` ou reintroduzir globs `*` em `pmatch`."""
    runbooks = ROOT / "ops/runbooks"
    falco_rule_name = "Arkhe Audit Log or Evidence Tampering"

    # Negativo 1: substituir condição por fd.name-only (sem fs.path.name/source/target)
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        mut_entries = yaml.safe_load(mut_falco_path.read_text(encoding="utf-8"))
        for entry in mut_entries:
            if isinstance(entry, dict) and entry.get("macro") == "arkhe_audit_evidence_path_target":
                entry["condition"] = "fd.name pmatch (arkhe_audit_evidence_paths)"
            if isinstance(entry, dict) and entry.get("rule") == falco_rule_name:
                entry["condition"] = (
                    "arkhe_container and fd.name pmatch (arkhe_audit_evidence_paths) and "
                    "evt.type in (unlink, unlinkat, rename, renameat, renameat2, truncate, ftruncate)"
                )
        mut_falco_path.write_text(yaml.safe_dump(mut_entries), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert soc.FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING in codes, (
            "Condição fd.name-only sem `fs.path.*` deveria falhar com "
            f"{soc.FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING}, obtido: {findings}"
        )

    # Negativo 2: remover apenas `fs.path.target` da macro de caminho deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        mut_entries = yaml.safe_load(mut_falco_path.read_text(encoding="utf-8"))
        for entry in mut_entries:
            if isinstance(entry, dict) and entry.get("macro") == "arkhe_audit_evidence_path_target":
                entry["condition"] = str(entry.get("condition") or "").replace(
                    "fs.path.target", "fs.path.source"
                )
        mut_falco_path.write_text(yaml.safe_dump(mut_entries), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert soc.FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING in codes, (
            "Remover `fs.path.target` da macro de caminho deveria falhar com "
            f"{soc.FALCO_INDICATOR_REMOVAL_PATH_FIELDS_MISSING}, obtido: {findings}"
        )

    # Negativo 3: reintroduzir glob `*` em lista usada por `pmatch` deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        mut_entries = yaml.safe_load(mut_falco_path.read_text(encoding="utf-8"))
        for entry in mut_entries:
            if isinstance(entry, dict) and entry.get("list") == "arkhe_audit_evidence_paths":
                items = list(entry.get("items") or [])
                items.append("*.wal")
                entry["items"] = items
        mut_falco_path.write_text(yaml.safe_dump(mut_entries), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert soc.FALCO_PMATCH_GLOB_INVALID in codes, (
            "Reintroduzir glob `*` em `arkhe_audit_evidence_paths` deveria falhar com "
            f"{soc.FALCO_PMATCH_GLOB_INVALID}, obtido: {findings}"
        )


def test_soc_rules_cover_ai_exfiltration_and_rag_collection() -> None:
    """Garante cobertura SOC para Exfiltração DLP e Collection RAG (PB-IR-07) com falha fail-closed."""
    soc_rules_path = PROMETHEUS / "soc-security-rules.yml"
    soc_doc = yaml.safe_load(soc_rules_path.read_text(encoding="utf-8"))
    groups = {g["name"]: g for g in soc_doc.get("groups", []) if isinstance(g, dict)}
    assert "arkhe-soc-security" in groups, (
        "Grupo obrigatório `arkhe-soc-security` ausente em ops/prometheus/soc-security-rules.yml."
    )

    rules_by_name = {
        r["alert"]: r
        for r in groups["arkhe-soc-security"].get("rules", [])
        if isinstance(r, dict) and "alert" in r
    }
    expected_specs = {
        "ArkheSocAiEgressDlpExfiltrationDetected": (
            "arkhe_serving_egress_dlp_blocks_total",
            "ai-exfiltration",
            "critical",
            "exfiltration",
            "ops/runbooks/ir-playbooks.md#ArkheSocAiEgressDlpExfiltrationDetected",
        ),
        "ArkheSocRagSecurityCollectionSpike": (
            "arkhe_rag_security_rejections_total",
            "rag-collection-violation",
            "warning",
            "collection",
            "ops/runbooks/ir-playbooks.md#ArkheSocRagSecurityCollectionSpike",
        ),
    }

    ir_text = (ROOT / "ops/runbooks/ir-playbooks.md").read_text(encoding="utf-8")
    assert "PB-IR-07" in ir_text

    for alert_name, (
        expected_metric,
        expected_category,
        expected_severity,
        expected_tactic,
        expected_runbook,
    ) in expected_specs.items():
        assert alert_name in rules_by_name, (
            f"Alerta obrigatório `{alert_name}` ausente no grupo `arkhe-soc-security`."
        )
        rule = rules_by_name[alert_name]
        assert expected_metric in str(rule.get("expr") or ""), (
            f"Expressão de `{alert_name}` deve referenciar `{expected_metric}`."
        )
        labels = rule.get("labels") or {}
        assert labels.get("category") == expected_category
        assert labels.get("severity") == expected_severity
        assert labels.get("mitre_atlas_tactic") == expected_tactic
        assert str(labels.get("soc")).lower() == "true"
        assert labels.get("pager") == "oncall-soc"
        annotations = rule.get("annotations") or {}
        assert annotations.get("runbook_url") == expected_runbook
        assert annotations.get("mttd_target") and annotations.get("mttr_target")
        assert f"## {alert_name}" in ir_text

    promtool_test_doc = yaml.safe_load(
        (PROMETHEUS / "soc-security-rules.test.yml").read_text(encoding="utf-8")
    )
    tested_alerts = {
        case.get("alertname")
        for test_block in (promtool_test_doc.get("tests") or [])
        if isinstance(test_block, dict)
        for case in (test_block.get("alert_rule_test") or [])
        if isinstance(case, dict)
    }
    for alert_name in expected_specs:
        assert alert_name in tested_alerts, (
            f"Alerta `{alert_name}` deve possuir caso de teste em ops/prometheus/soc-security-rules.test.yml."
        )

    runbooks = ROOT / "ops/runbooks"
    for dropped_alert in expected_specs:
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            mut_path = prom_copy / "soc-security-rules.yml"
            mut_doc = yaml.safe_load(mut_path.read_text(encoding="utf-8"))
            for grp in mut_doc.get("groups", []):
                grp["rules"] = [r for r in grp.get("rules", []) if r.get("alert") != dropped_alert]
            mut_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            assert "PROM_SOC_AI_EXFIL_RAG_SECURITY_ALERT_MISSING" in codes, (
                f"Remover `{dropped_alert}` deveria falhar com "
                f"PROM_SOC_AI_EXFIL_RAG_SECURITY_ALERT_MISSING, obtido: {findings}"
            )


def test_soc_discovery_falco_and_alert_present() -> None:
    """Garante presença da cadeia Falco -> Prometheus -> Runbook para MITRE ATLAS Discovery."""
    falco_path = PROMETHEUS / "falco/arkhe-runtime-rules.yaml"
    falco_entries = yaml.safe_load(falco_path.read_text(encoding="utf-8"))
    rules_by_name = {e["rule"]: e for e in falco_entries if isinstance(e, dict) and "rule" in e}

    falco_rule_name = "Arkhe Cloud Metadata or K8s Discovery"
    assert falco_rule_name in rules_by_name, (
        f"Regra Falco obrigatória `{falco_rule_name}` ausente em arkhe-runtime-rules.yaml."
    )
    falco_rule = rules_by_name[falco_rule_name]
    assert str(falco_rule.get("priority", "")).upper() == "WARNING"
    assert falco_rule.get("enabled") is not False
    condition = str(falco_rule.get("condition") or "")
    assert "169.254.169.254" in condition
    assert "fd00:ec2::254" in condition
    falco_tags = set(falco_rule.get("tags") or [])
    for required_tag in ("soc", "mitre_discovery", "mitre_atlas_discovery"):
        assert required_tag in falco_tags, (
            f"Tag obrigatória `{required_tag}` ausente na regra Falco `{falco_rule_name}`."
        )

    soc_doc = yaml.safe_load((PROMETHEUS / "soc-security-rules.yml").read_text(encoding="utf-8"))
    alerts_by_name = {
        r["alert"]: r
        for g in (soc_doc.get("groups") or [])
        if isinstance(g, dict)
        for r in (g.get("rules") or [])
        if isinstance(r, dict) and "alert" in r
    }
    alert_name = "ArkheSocFalcoDiscoveryDetected"
    assert alert_name in alerts_by_name, (
        f"Alerta obrigatório `{alert_name}` ausente em soc-security-rules.yml."
    )
    alert_rule = alerts_by_name[alert_name]
    assert falco_rule_name in str(alert_rule.get("expr") or "")
    labels = alert_rule.get("labels") or {}
    assert labels.get("category") == "discovery"
    assert labels.get("severity") == "warning"
    assert str(labels.get("soc")).lower() == "true"
    assert labels.get("pager") == "oncall-soc"
    annotations = alert_rule.get("annotations") or {}
    assert annotations.get("runbook_url") == (
        "ops/runbooks/ir-playbooks.md#ArkheSocFalcoDiscoveryDetected"
    )
    assert annotations.get("mttd_target") and annotations.get("mttr_target")

    # Valida cobertura do alerta na suíte promtool soc-security-rules.test.yml
    promtool_test_doc = yaml.safe_load(
        (PROMETHEUS / "soc-security-rules.test.yml").read_text(encoding="utf-8")
    )
    tested_alerts = {
        case.get("alertname")
        for test_block in (promtool_test_doc.get("tests") or [])
        if isinstance(test_block, dict)
        for case in (test_block.get("alert_rule_test") or [])
        if isinstance(case, dict)
    }
    assert alert_name in tested_alerts, (
        f"Alerta `{alert_name}` deve possuir caso de teste em ops/prometheus/soc-security-rules.test.yml."
    )

    # Valida presença da seção no runbook IR
    ir_text = (ROOT / "ops/runbooks/ir-playbooks.md").read_text(encoding="utf-8")
    assert "## ArkheSocFalcoDiscoveryDetected" in ir_text

    runbooks = ROOT / "ops/runbooks"

    # Negativo 1: deletar a regra Falco deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        mut_entries = [
            e
            for e in yaml.safe_load(mut_falco_path.read_text(encoding="utf-8"))
            if not (isinstance(e, dict) and e.get("rule") == falco_rule_name)
        ]
        mut_falco_path.write_text(yaml.safe_dump(mut_entries), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert "FALCO_REQUIRED_RULE_MISSING" in codes, (
            f"Remover `{falco_rule_name}` deveria falhar com FALCO_REQUIRED_RULE_MISSING, "
            f"obtido: {findings}"
        )

    # Negativo 2: deletar o alerta Prometheus deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_soc_path = prom_copy / "soc-security-rules.yml"
        mut_doc = yaml.safe_load(mut_soc_path.read_text(encoding="utf-8"))
        for grp in mut_doc.get("groups", []):
            grp["rules"] = [r for r in grp.get("rules", []) if r.get("alert") != alert_name]
        mut_soc_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert "PROM_SOC_DISCOVERY_ALERT_MISSING" in codes, (
            f"Remover `{alert_name}` deveria falhar com "
            f"PROM_SOC_DISCOVERY_ALERT_MISSING, obtido: {findings}"
        )

    # Negativo 3: remover âncora do runbook deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        mut_ir_path = runbooks_copy / "ir-playbooks.md"
        mut_ir_path.write_text(
            mut_ir_path.read_text(encoding="utf-8").replace(
                "## ArkheSocFalcoDiscoveryDetected",
                "## SecaoDiscoveryRemovida",
            ),
            encoding="utf-8",
        )

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert "PROM_SOC_RUNBOOK_SECTION_MISSING" in codes, (
            f"Remover âncora `{alert_name}` do runbook deveria falhar com "
            f"PROM_SOC_RUNBOOK_SECTION_MISSING, obtido: {findings}"
        )


class CloudSecuritySocTests(unittest.TestCase):
    def test_soc_rules_cover_l10_quarantine_and_safety_sidecar(self) -> None:
        test_soc_rules_cover_l10_quarantine_and_safety_sidecar()

    def test_soc_rules_cover_ai_cost_harvesting_dos_and_rag_chaff(self) -> None:
        test_soc_rules_cover_ai_cost_harvesting_dos_and_rag_chaff()

    def test_soc_rules_cover_ai_exfiltration_and_rag_collection(self) -> None:
        test_soc_rules_cover_ai_exfiltration_and_rag_collection()

    def test_soc_indicator_removal_falco_and_alert_present(self) -> None:
        test_soc_indicator_removal_falco_and_alert_present()

    def test_soc_indicator_removal_rejects_fd_only_condition_and_pmatch_globs(self) -> None:
        test_soc_indicator_removal_rejects_fd_only_condition_and_pmatch_globs()

    def test_soc_discovery_falco_and_alert_present(self) -> None:
        test_soc_discovery_falco_and_alert_present()

    def test_pb_ir_05_loopback_scrape_and_blindspot_alerts_enforced(self) -> None:
        test_pb_ir_05_loopback_scrape_and_blindspot_alerts_enforced()

    def test_soc_ai_atlas_scrape_and_alertmanager_tenant_grouping(self) -> None:
        test_soc_ai_atlas_scrape_and_alertmanager_tenant_grouping()

    def test_alertmanager_inhibit_rules_never_suppress_soc_alerts(self) -> None:
        test_alertmanager_inhibit_rules_never_suppress_soc_alerts()

    def test_real_repository_passes_all_cloud_security_soc_checks(self) -> None:
        findings = soc.run_all_checks(ROOT, run_helm=True)
        self.assertEqual(
            findings,
            [],
            f"Auditoria Cloud Security & SOC encontrou violações no repositório: {findings}",
        )
        self.assertEqual(soc.main(["--root", str(ROOT)]), 0)

    def test_deleting_network_policy_template_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            chart_copy = _copy_tree(CHART, Path(tmp) / "arkhe-service")
            (chart_copy / "templates/network-policy.yaml").unlink()

            findings = soc.audit_network_policy(chart_copy, base=Path(tmp), run_helm=False)
            codes = {f.code for f in findings}
            self.assertIn("NETPOL_TEMPLATE_MISSING", codes)

    def test_disabling_default_deny_or_wide_cidr_in_network_policy_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            chart_copy = _copy_tree(CHART, Path(tmp) / "arkhe-service")
            values_path = chart_copy / "values.yaml"
            data = yaml.safe_load(values_path.read_text(encoding="utf-8"))
            data["networkPolicy"]["enabled"] = False
            data["networkPolicy"]["defaultDeny"] = False
            data["networkPolicy"]["egress"]["extraRules"] = [
                {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]}
            ]
            values_path.write_text(yaml.safe_dump(data), encoding="utf-8")

            findings = soc.audit_network_policy(chart_copy, base=Path(tmp), run_helm=False)
            codes = {f.code for f in findings}
            self.assertIn("NETPOL_DISABLED_BY_DEFAULT", codes)
            self.assertIn("NETPOL_DEFAULT_DENY_DISABLED", codes)
            self.assertIn("NETPOL_UNRESTRICTED_CIDR", codes)

    def test_terraform_iam_wildcard_action_and_resource_fail_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            infra_copy = _copy_tree(INFRA, Path(tmp) / "infra")
            bad_tf = infra_copy / "modules/aws-eks/bad_iam.tf"
            bad_tf.write_text(
                """
resource "aws_iam_policy" "overly_permissive" {
  name = "bad-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "*"
      Resource = "*"
    }]
  })
}
""",
                encoding="utf-8",
            )

            findings = soc.audit_terraform_iam_and_sg(infra_copy, base=Path(tmp))
            codes = {f.code for f in findings}
            self.assertIn("IAM_WILDCARD_ACTION", codes)
            self.assertIn("IAM_WILDCARD_RESOURCE", codes)

    def test_terraform_iam_deny_wildcard_is_permitted_for_tls_enforcement(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            infra_copy = _copy_tree(INFRA, Path(tmp) / "infra")
            # evidence-storage/main.tf já possui Effect="Deny" + Action="s3:*" para TLS.
            findings = soc.audit_terraform_iam_and_sg(infra_copy, base=Path(tmp))
            self.assertEqual(findings, [])

    def test_terraform_aws_sg_open_sensitive_ports_fail_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            infra_copy = _copy_tree(INFRA, Path(tmp) / "infra")
            bad_sg = infra_copy / "modules/aws-eks/bad_sg.tf"
            bad_sg.write_text(
                """
resource "aws_security_group" "unsafe" {
  name = "unsafe-sg"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  ingress {
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = ["::/0"]
  }
}
""",
                encoding="utf-8",
            )

            findings = soc.audit_terraform_iam_and_sg(infra_copy, base=Path(tmp))
            sg_findings = [f for f in findings if f.code == "SG_OPEN_SENSITIVE_PORT"]
            self.assertEqual(len(sg_findings), 2, f"Esperadas 2 violações de SG: {findings}")

    def test_terraform_azure_nsg_open_rdp_fails_and_public_https_lb_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            infra_copy = _copy_tree(INFRA, Path(tmp) / "infra")
            lb_ok = infra_copy / "modules/global-lb/public_https_sg.tf"
            lb_ok.write_text(
                """
resource "aws_security_group" "public_lb" {
  name = "public-lb"
  ingress {
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
""",
                encoding="utf-8",
            )
            self.assertEqual(soc.audit_terraform_iam_and_sg(infra_copy, base=Path(tmp)), [])

            bad_nsg = infra_copy / "modules/azure-aks/bad_nsg.tf"
            bad_nsg.write_text(
                """
resource "azurerm_network_security_group" "unsafe" {
  name = "unsafe-nsg"
  security_rule {
    name                       = "AllowRDP"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_address_prefix      = "*"
    destination_port_range     = "3389"
  }
}
""",
                encoding="utf-8",
            )
            findings = soc.audit_terraform_iam_and_sg(infra_copy, base=Path(tmp))
            codes = {f.code for f in findings}
            self.assertIn("NSG_OPEN_SENSITIVE_PORT", codes)

    def test_removing_falco_rule_or_corrupting_prometheus_soc_wiring_fails_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prom_copy = _copy_tree(PROMETHEUS, Path(tmp) / "prometheus")
            falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
            entries = yaml.safe_load(falco_path.read_text(encoding="utf-8"))
            # Remove regra crítica de shell em container
            mutated = [e for e in entries if e.get("rule") != "Arkhe Terminal Shell in Container"]
            falco_path.write_text(yaml.safe_dump(mutated), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(prom_copy, base=Path(tmp))
            codes = {f.code for f in findings}
            self.assertIn("FALCO_REQUIRED_RULE_MISSING", codes)

        with tempfile.TemporaryDirectory() as tmp:
            prom_copy = _copy_tree(PROMETHEUS, Path(tmp) / "prometheus")
            (prom_copy / "soc-security-rules.yml").unlink()
            prom_cfg_path = prom_copy / "prometheus.yml"
            prom_cfg = yaml.safe_load(prom_cfg_path.read_text(encoding="utf-8"))
            prom_cfg["rule_files"] = [
                rf for rf in prom_cfg["rule_files"] if rf != "soc-security-rules.yml"
            ]
            prom_cfg["scrape_configs"] = [
                j for j in prom_cfg["scrape_configs"] if j.get("job_name") != "falco-exporter"
            ]
            prom_cfg_path.write_text(yaml.safe_dump(prom_cfg), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(prom_copy, base=Path(tmp))
            codes = {f.code for f in findings}
            self.assertIn("PROM_SOC_RULES_MISSING", codes)
            self.assertIn("PROM_SOC_RULE_FILE_NOT_WIRED", codes)
            self.assertIn("PROM_FALCO_SCRAPE_MISSING", codes)

    def test_missing_ir_playbook_section_or_soc_alertmanager_route_fails_audit(self) -> None:
        runbooks = ROOT / "ops/runbooks"

        # 1. Remover seção do playbook IR referenciada por runbook_url deve falhar (fail-closed)
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            ir_path = runbooks_copy / "ir-playbooks.md"
            text = ir_path.read_text(encoding="utf-8")
            mutated_text = text.replace(
                "## ArkheSocFalcoShellInContainer",
                "## SecaoRemovidaIntencionalmente",
            )
            ir_path.write_text(mutated_text, encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            self.assertIn("PROM_SOC_RUNBOOK_SECTION_MISSING", codes)

        # 2. Remover rota `oncall-soc` e receivers `soc-webhook-*` no Alertmanager deve falhar
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            am_path = prom_copy / "alertmanager.yml"
            am_cfg = yaml.safe_load(am_path.read_text(encoding="utf-8"))
            am_cfg["route"]["routes"] = [
                r
                for r in am_cfg["route"].get("routes", [])
                if not any('soc="true"' in str(m).replace(" ", "") for m in r.get("matchers", []))
            ]
            am_cfg["receivers"] = [
                rec
                for rec in am_cfg.get("receivers", [])
                if not str(rec.get("name", "")).startswith("soc-webhook-")
            ]
            am_path.write_text(yaml.safe_dump(am_cfg), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            self.assertIn("AM_SOC_ROUTE_MISSING", codes)
            self.assertIn("AM_SOC_RECEIVER_MISSING", codes)

        # 3. Remover `runbook_url` de uma regra em soc-security-rules.yml deve falhar
        with tempfile.TemporaryDirectory() as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            soc_rules_path = prom_copy / "soc-security-rules.yml"
            soc_doc = yaml.safe_load(soc_rules_path.read_text(encoding="utf-8"))
            soc_doc["groups"][0]["rules"][0]["annotations"].pop("runbook_url", None)
            soc_rules_path.write_text(yaml.safe_dump(soc_doc), encoding="utf-8")

            findings = soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )
            codes = {f.code for f in findings}
            self.assertIn("PROM_SOC_RUNBOOK_URL_MISSING", codes)

    def test_helm_network_policy_fail_closed_disable_when_helm_available(self) -> None:
        helm = shutil.which("helm")
        if not helm:
            self.skipTest("helm binary not installed in local environment")

        base_args = [
            helm,
            "template",
            "arkhe-ask",
            str(CHART),
            "-f",
            str(CHART / "values-aws.yaml"),
            "--set",
            "image.repository=ghcr.io/rafael-arkhe/arkhe-provenance-mcp",
            "--set",
            f"image.digest={DUMMY_DIGEST}",
            "--set",
            "configSecret=arkhe-runtime",
        ]
        # Desabilitar sem escape explícito deve falhar (fail-closed)
        denied = subprocess.run(
            [*base_args, "--set", "networkPolicy.enabled=false"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(denied.returncode, 0)

        # Desabilitar com escape explícito allowUnsafeDisable=true (e ciliumL7.enabled=false) é permitido
        escaped = subprocess.run(
            [
                *base_args,
                "--set",
                "ciliumL7.enabled=false",
                "--set",
                "networkPolicy.enabled=false",
                "--set",
                "networkPolicy.allowUnsafeDisable=true",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(escaped.returncode, 0, escaped.stderr)
        self.assertNotIn("kind: NetworkPolicy", escaped.stdout)

    def test_ray_cluster_chart_covered_by_soc_audit(self) -> None:
        ray_chart = ROOT / "ops/multicloud/charts/arkhe-ray-cluster"
        with tempfile.TemporaryDirectory() as tmp:
            tmp_root = Path(tmp)
            charts_dir = tmp_root / "ops/multicloud/charts"
            charts_dir.mkdir(parents=True, exist_ok=True)
            (charts_dir / "arkhe-service").symlink_to(CHART)
            ray_copy = _copy_tree(ray_chart, charts_dir / "arkhe-ray-cluster")
            (tmp_root / "ops/multicloud/infra").symlink_to(INFRA)
            (tmp_root / "ops/prometheus").symlink_to(PROMETHEUS)
            (tmp_root / "ops/runbooks").symlink_to(ROOT / "ops/runbooks")
            (tmp_root / "docs").symlink_to(ROOT / "docs")
            (tmp_root / ".github").symlink_to(ROOT / ".github")

            # Repositório íntegro deve passar sem violações
            self.assertEqual(soc.run_all_checks(tmp_root, run_helm=False), [])

            # Deletar templates/network-policy.yaml de arkhe-ray-cluster deve falhar em run_all_checks
            np_tpl = ray_copy / "templates/network-policy.yaml"
            self.assertTrue(
                np_tpl.is_file(),
                "templates/network-policy.yaml ausente em ops/multicloud/charts/arkhe-ray-cluster.",
            )
            np_tpl.unlink()
            findings_missing = soc.run_all_checks(tmp_root, run_helm=False)
            self.assertTrue(
                any(
                    f.code == "NETPOL_TEMPLATE_MISSING" and "arkhe-ray-cluster" in f.path
                    for f in findings_missing
                ),
                f"run_all_checks deveria detectar ausência de network-policy.yaml em arkhe-ray-cluster: {findings_missing}",
            )

            # Desabilitar networkPolicy.enabled em arkhe-ray-cluster/values.yaml deve falhar em run_all_checks
            values_path = ray_copy / "values.yaml"
            values_data = yaml.safe_load(values_path.read_text(encoding="utf-8"))
            values_data["networkPolicy"]["enabled"] = False
            values_path.write_text(yaml.safe_dump(values_data), encoding="utf-8")
            findings_disabled = soc.run_all_checks(tmp_root, run_helm=False)
            self.assertTrue(
                any(
                    f.code == "NETPOL_DISABLED_BY_DEFAULT" and "arkhe-ray-cluster" in f.path
                    for f in findings_disabled
                ),
                f"run_all_checks deveria detectar networkPolicy.enabled=false em arkhe-ray-cluster: {findings_disabled}",
            )

    def test_soc_auditor_rejects_duplicate_yaml_keys_in_rules(self) -> None:
        test_soc_auditor_rejects_duplicate_yaml_keys_in_rules()

    def test_soc_manifest_audit_rejects_unknown_keys_and_duplicate_anchors(self) -> None:
        test_soc_manifest_audit_rejects_unknown_keys_and_duplicate_anchors()

    def test_host_isolation_audit_detects_missing_ccnp_control_plane_preservation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="arkhe-soc-host-iso-") as tmp:
            tmp_root = Path(tmp)
            _copy_tree(
                ROOT / "ops/multicloud/charts/arkhe-service",
                tmp_root / "ops/multicloud/charts/arkhe-service",
            )
            _copy_tree(ROOT / "ops/multicloud/scripts", tmp_root / "ops/multicloud/scripts")
            _copy_tree(ROOT / "ops/runbooks", tmp_root / "ops/runbooks")

            self.assertEqual(soc.audit_host_isolation_contract(tmp_root, base=tmp_root), [])

            cilium_tpl = (
                tmp_root
                / "ops/multicloud/charts/arkhe-service/templates/cilium-network-policy.yaml"
            )
            cilium_tpl.write_text(
                cilium_tpl.read_text(encoding="utf-8").replace("kube-apiserver", "removed-cp"),
                encoding="utf-8",
            )
            findings = soc.audit_host_isolation_contract(tmp_root, base=tmp_root)
            self.assertTrue(
                any(f.code == "HOST_ISOLATION_CCNP_TEMPLATE_INCOMPLETE" for f in findings),
                f"Esperado HOST_ISOLATION_CCNP_TEMPLATE_INCOMPLETE ao remover kube-apiserver: {findings}",
            )


def test_soc_auditor_rejects_duplicate_yaml_keys_in_rules() -> None:
    """Auditor SOC falha em modo fail-closed ao detectar chave YAML duplicada em regras Falco/Prometheus."""
    runbooks = ROOT / "ops/runbooks"

    # 1. Chave duplicada em regra Falco (arkhe-runtime-rules.yaml)
    with tempfile.TemporaryDirectory(prefix="arkhe-soc-dup-falco-") as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        falco_path = prom_copy / "falco/arkhe-runtime-rules.yaml"
        falco_raw = falco_path.read_text(encoding="utf-8")
        mutated_falco = falco_raw.replace(
            "  priority: CRITICAL",
            "  priority: DEBUG\n  priority: CRITICAL",
            1,
        )
        assert mutated_falco != falco_raw
        falco_path.write_text(mutated_falco, encoding="utf-8")

        findings_falco = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            runbooks_dir=runbooks_copy,
            base=Path(tmp),
        )
        codes_falco = {f.code for f in findings_falco}
        assert "FALCO_RULES_INVALID_YAML" in codes_falco, (
            f"Esperado FALCO_RULES_INVALID_YAML para chave duplicada em Falco, obtido: {findings_falco}"
        )

    # 2. Chave duplicada em regra Prometheus SOC (soc-security-rules.yml)
    with tempfile.TemporaryDirectory(prefix="arkhe-soc-dup-prom-") as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        soc_path = prom_copy / "soc-security-rules.yml"
        soc_raw = soc_path.read_text(encoding="utf-8")
        mutated_soc = soc_raw.replace(
            "          severity: critical",
            "          severity: warning\n          severity: critical",
            1,
        )
        assert mutated_soc != soc_raw
        soc_path.write_text(mutated_soc, encoding="utf-8")

        findings_prom = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            runbooks_dir=runbooks_copy,
            base=Path(tmp),
        )
        codes_prom = {f.code for f in findings_prom}
        assert "PROM_SOC_RULES_INVALID_YAML" in codes_prom, (
            f"Esperado PROM_SOC_RULES_INVALID_YAML para chave duplicada em Prometheus SOC, obtido: {findings_prom}"
        )


def test_soc_manifest_audit_rejects_unknown_keys_and_duplicate_anchors() -> None:
    """Teste consumidor fail-closed (F0.1): auditor SOC e STRIDE rejeitam chaves desconhecidas e âncoras duplicadas no manifesto."""
    manifest_src = ROOT / soc.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
    matrix_src = ROOT / soc.ZERO_TRUST_MATRIX_REL_PATH
    base_manifest = json.loads(manifest_src.read_text(encoding="utf-8"))

    # Caso positivo: repositório real passa integralmente.
    assert soc.audit_security_boundaries_manifest(ROOT) == []

    def _run_mutated_manifest(mutated_payload: dict[str, object]) -> tuple[set[str], set[str]]:
        with tempfile.TemporaryDirectory(prefix="arkhe-soc-manifest-f01-") as tmp:
            tmp_root = Path(tmp)
            manifest_dst = tmp_root / soc.SECURITY_BOUNDARIES_MANIFEST_REL_PATH
            manifest_dst.parent.mkdir(parents=True, exist_ok=True)
            manifest_dst.write_text(
                json.dumps(mutated_payload, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
            matrix_dst = tmp_root / soc.ZERO_TRUST_MATRIX_REL_PATH
            matrix_dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(matrix_src, matrix_dst)

            soc_findings = soc.audit_security_boundaries_manifest(tmp_root)
            _, _, stride_findings = stride.load_security_boundaries_manifest(tmp_root)
            return {f.code for f in soc_findings}, {f.code for f in stride_findings}

    # 1. Chave desconhecida na raiz do manifesto (F0.1)
    mut_root = json.loads(json.dumps(base_manifest))
    mut_root["unexpected_root_key"] = True
    soc_codes, stride_codes = _run_mutated_manifest(mut_root)
    assert soc.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID in soc_codes, (
        f"Auditor SOC deve rejeitar chave desconhecida na raiz (F0.1), obtido: {soc_codes}"
    )
    assert stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID in stride_codes

    # 2. Chave desconhecida em `enums` (F0.1)
    mut_enums = json.loads(json.dumps(base_manifest))
    mut_enums["enums"]["unexpected_enum"] = ["x"]
    soc_codes, stride_codes = _run_mutated_manifest(mut_enums)
    assert soc.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID in soc_codes, (
        f"Auditor SOC deve rejeitar chave desconhecida em `enums` (F0.1), obtido: {soc_codes}"
    )
    assert stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID in stride_codes

    # 3. Chave desconhecida em um item de `boundaries[]` (F0.1)
    mut_entry = json.loads(json.dumps(base_manifest))
    mut_entry["boundaries"][0]["unexpected_boundary_key"] = "bypass"
    soc_codes, stride_codes = _run_mutated_manifest(mut_entry)
    assert soc.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID in soc_codes, (
        f"Auditor SOC deve rejeitar chave desconhecida em `boundaries[0]` (F0.1), obtido: {soc_codes}"
    )
    assert stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID in stride_codes

    # 4. Âncora duplicada com ID distinto na mesma superfície
    mut_dup_anchor = json.loads(json.dumps(base_manifest))
    duplicated = dict(mut_dup_anchor["boundaries"][0])
    duplicated["id"] = "SB-999"
    mut_dup_anchor["boundaries"].append(duplicated)
    soc_codes, stride_codes = _run_mutated_manifest(mut_dup_anchor)
    assert soc.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID in soc_codes, (
        f"Auditor SOC deve rejeitar âncora duplicada com ID distinto, obtido: {soc_codes}"
    )
    assert stride.SECURITY_BOUNDARIES_MANIFEST_SCHEMA_INVALID in stride_codes


def test_alertmanager_inhibit_rules_never_suppress_soc_alerts() -> None:
    """Garante que inhibit_rules em alertmanager.yml nunca suprimam alertas SOC (fail-closed)."""
    am_cfg = yaml.safe_load((PROMETHEUS / "alertmanager.yml").read_text(encoding="utf-8"))
    inhibit_rules = am_cfg.get("inhibit_rules") or []
    assert inhibit_rules, "ops/prometheus/alertmanager.yml deve declarar `inhibit_rules` para SLO."

    first_rule = inhibit_rules[0]
    src_matchers = {soc._normalize_matcher(m) for m in (first_rule.get("source_matchers") or [])}
    tgt_matchers = {soc._normalize_matcher(m) for m in (first_rule.get("target_matchers") or [])}
    for required in ('soc!="true"', 'slo=~".+"', 'service_name=~".+"'):
        assert required in src_matchers, (
            f"inhibit_rules[0].source_matchers deve exigir `{required}`, obtido: {src_matchers}"
        )
        assert required in tgt_matchers, (
            f"inhibit_rules[0].target_matchers deve exigir `{required}`, obtido: {tgt_matchers}"
        )
    assert first_rule.get("equal") == ["service_name", "slo"]

    runbooks = ROOT / "ops/runbooks"
    assert (
        soc.audit_falco_and_prometheus_soc(
            PROMETHEUS,
            base=ROOT,
            runbooks_dir=runbooks,
        )
        == []
    )

    def _audit_mutated_inhibit_rules(mutated_rules: list[dict[str, object]]) -> list[soc.Finding]:
        with tempfile.TemporaryDirectory(prefix="arkhe-am-inhibit-") as tmp:
            ops_tmp = Path(tmp) / "ops"
            prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
            runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
            am_path = prom_copy / "alertmanager.yml"
            mut_am = yaml.safe_load(am_path.read_text(encoding="utf-8"))
            mut_am["inhibit_rules"] = mutated_rules
            am_path.write_text(yaml.safe_dump(mut_am), encoding="utf-8")
            return soc.audit_falco_and_prometheus_soc(
                prom_copy,
                base=Path(tmp),
                runbooks_dir=runbooks_copy,
            )

    # Negativo 1: regra aberta original (sem soc!="true" e sem slo=~".+" / service_name=~".+")
    # suprime alertas warning do SOC porque labels ausentes satisfazem "" == "" no Alertmanager.
    findings_open = _audit_mutated_inhibit_rules(
        [
            {
                "source_matchers": ['severity="critical"'],
                "target_matchers": ['severity="warning"'],
                "equal": ["service_name", "slo"],
            }
        ]
    )
    assert soc.AM_SOC_INHIBIT_SUPPRESSION in {f.code for f in findings_open}, (
        f"Regra aberta sem soc!='true'/slo=~'.+' deveria falhar com "
        f"{soc.AM_SOC_INHIBIT_SUPPRESSION}, obtido: {findings_open}"
    )

    # Negativo 2: omitir soc!="true" mantendo slo=~".+" e service_name=~".+" ainda permite
    # suprimir alertas SOC enriquecidos com labels de métrica em runtime.
    findings_no_soc_guard = _audit_mutated_inhibit_rules(
        [
            {
                "source_matchers": ['severity="critical"', 'slo=~".+"', 'service_name=~".+"'],
                "target_matchers": ['severity="warning"', 'slo=~".+"', 'service_name=~".+"'],
                "equal": ["service_name", "slo"],
            }
        ]
    )
    assert soc.AM_SOC_INHIBIT_SUPPRESSION in {f.code for f in findings_no_soc_guard}, (
        f"Omitir soc!='true' em inhibit_rules deveria falhar com "
        f"{soc.AM_SOC_INHIBIT_SUPPRESSION}, obtido: {findings_no_soc_guard}"
    )

    # Negativo 3: omitir soc!="true" apenas em target_matchers permite que um alerta crítico
    # não-SOC suprima um alerta warning do SOC.
    findings_target_unprotected = _audit_mutated_inhibit_rules(
        [
            {
                "source_matchers": [
                    'severity="critical"',
                    'soc!="true"',
                    'slo=~".+"',
                    'service_name=~".+"',
                ],
                "target_matchers": ['severity="warning"', 'slo=~".+"', 'service_name=~".+"'],
                "equal": ["service_name", "slo"],
            }
        ]
    )
    assert soc.AM_SOC_INHIBIT_SUPPRESSION in {f.code for f in findings_target_unprotected}, (
        f"Omitir soc!='true' em target_matchers deveria falhar com "
        f"{soc.AM_SOC_INHIBIT_SUPPRESSION}, obtido: {findings_target_unprotected}"
    )

    # Negativo 4: sintaxe legada source_match/target_match sem exclusão SOC também é bloqueada.
    findings_legacy = _audit_mutated_inhibit_rules(
        [
            {
                "source_match": {"severity": "critical"},
                "target_match": {"severity": "warning"},
                "equal": ["service_name", "slo"],
            }
        ]
    )
    assert soc.AM_SOC_INHIBIT_SUPPRESSION in {f.code for f in findings_legacy}, (
        f"Regra legada source_match/target_match suprimindo SOC deveria falhar com "
        f"{soc.AM_SOC_INHIBIT_SUPPRESSION}, obtido: {findings_legacy}"
    )


def test_soc_interpolated_labels_and_rag_chaff_producer_parity() -> None:
    """Garante paridade fail-closed entre `$labels.tenant_id`/`$labels.instance`, fixtures promtool e produtor Rust."""
    assert soc.audit_soc_producer_label_parity(ROOT, base=ROOT) == []

    soc_doc = yaml.safe_load((PROMETHEUS / "soc-security-rules.yml").read_text(encoding="utf-8"))
    chaff_rule = next(
        rule
        for grp in (soc_doc.get("groups") or [])
        if isinstance(grp, dict)
        for rule in (grp.get("rules") or [])
        if isinstance(rule, dict) and rule.get("alert") == "ArkheSocRagChaffPoisoningSpike"
    )
    interpolated = soc._extract_interpolated_labels(chaff_rule.get("annotations"))
    assert {"tenant_id", "instance"}.issubset(interpolated), (
        "Anotações de `ArkheSocRagChaffPoisoningSpike` devem interpolar tanto `tenant_id` "
        f"quanto `instance`, obtido: {sorted(interpolated)}"
    )

    runbooks = ROOT / "ops/runbooks"

    # Negativo 1: remover `tenant_id` da série de `arkhe_rag_chaff_rejections_total` em
    # soc-security-rules.test.yml deve falhar fail-closed com PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT.
    with tempfile.TemporaryDirectory() as tmp:
        ops_tmp = Path(tmp) / "ops"
        prom_copy = _copy_tree(PROMETHEUS, ops_tmp / "prometheus")
        runbooks_copy = _copy_tree(runbooks, ops_tmp / "runbooks")
        test_path = prom_copy / "soc-security-rules.test.yml"
        mut_test = test_path.read_text(encoding="utf-8").replace(
            'arkhe_rag_chaff_rejections_total{tenant_id="tenant-abuse",instance="arkhe-ask:3000"}',
            'arkhe_rag_chaff_rejections_total{instance="arkhe-ask:3000"}',
        )
        mut_doc = yaml.safe_load(mut_test)
        for block in mut_doc.get("tests") or []:
            for case in block.get("alert_rule_test") or []:
                if case.get("alertname") == "ArkheSocRagChaffPoisoningSpike":
                    for exp in case.get("exp_alerts") or []:
                        if isinstance(exp, dict) and isinstance(exp.get("exp_labels"), dict):
                            exp["exp_labels"].pop("tenant_id", None)
        test_path.write_text(yaml.safe_dump(mut_doc), encoding="utf-8")

        findings = soc.audit_falco_and_prometheus_soc(
            prom_copy,
            base=Path(tmp),
            runbooks_dir=runbooks_copy,
        )
        codes = {f.code for f in findings}
        assert soc.PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT in codes, (
            "Remover `tenant_id` do fixture de `ArkheSocRagChaffPoisoningSpike` deveria falhar com "
            f"{soc.PROM_SOC_INTERPOLATED_LABEL_TEST_DRIFT}, obtido: {findings}"
        )

    # Negativo 2: reverter apps/arkhe-ask/src/telemetry.rs para emissão sem label `tenant_id`
    # deve falhar fail-closed com PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "ops/prometheus").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            PROMETHEUS / "soc-security-rules.yml",
            tmp_root / "ops/prometheus/soc-security-rules.yml",
        )
        (tmp_root / "apps/arkhe-ask/src").mkdir(parents=True, exist_ok=True)
        (tmp_root / "apps/arkhe-ask/src/telemetry.rs").write_text(
            "pub fn sync_rag_chaff_rejections_metric() -> u64 {\n"
            "    let total = arkhe_rag::rag_chaff_rejections_total();\n"
            "    metrics::counter!(arkhe_rag::METRIC_RAG_CHAFF_REJECTIONS_TOTAL).absolute(total);\n"
            "    total\n"
            "}\n",
            encoding="utf-8",
        )
        (tmp_root / "cognition/arkhe-rag/src").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            ROOT / "cognition/arkhe-rag/src/retrieval.rs",
            tmp_root / "cognition/arkhe-rag/src/retrieval.rs",
        )

        findings = soc.audit_soc_producer_label_parity(tmp_root, base=tmp_root)
        codes = {f.code for f in findings}
        assert soc.PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT in codes, (
            "Emitir `arkhe_rag_chaff_rejections_total` sem label `tenant_id` deveria falhar com "
            f"{soc.PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT}, obtido: {findings}"
        )

    # Negativo 3: remover `$labels.tenant_id` das anotações de `ArkheSocRagChaffPoisoningSpike`
    # deve falhar fail-closed com PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "ops/prometheus").mkdir(parents=True, exist_ok=True)
        mut_rules_doc = yaml.safe_load(
            (PROMETHEUS / "soc-security-rules.yml").read_text(encoding="utf-8")
        )
        for grp in mut_rules_doc.get("groups") or []:
            if not isinstance(grp, dict):
                continue
            for rule in grp.get("rules") or []:
                if isinstance(rule, dict) and rule.get("alert") == "ArkheSocRagChaffPoisoningSpike":
                    anns = rule.get("annotations") or {}
                    anns["summary"] = (
                        "Pico de rejeições anti-chaff / RAG Poisoning ({{ $labels.instance }})"
                    )
                    anns["description"] = (
                        "O contador arkhe_rag_chaff_rejections_total registrou >=10 rejeições "
                        "fail-closed de chaff/duplicação em 5 minutos."
                    )
        (tmp_root / "ops/prometheus/soc-security-rules.yml").write_text(
            yaml.safe_dump(mut_rules_doc), encoding="utf-8"
        )
        (tmp_root / "apps/arkhe-ask/src").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            ROOT / "apps/arkhe-ask/src/telemetry.rs",
            tmp_root / "apps/arkhe-ask/src/telemetry.rs",
        )
        (tmp_root / "cognition/arkhe-rag/src").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            ROOT / "cognition/arkhe-rag/src/retrieval.rs",
            tmp_root / "cognition/arkhe-rag/src/retrieval.rs",
        )

        findings = soc.audit_soc_producer_label_parity(tmp_root, base=tmp_root)
        codes = {f.code for f in findings}
        assert soc.PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT in codes, (
            "Remover `$labels.tenant_id` das anotações de `ArkheSocRagChaffPoisoningSpike` "
            f"deveria falhar fail-closed com {soc.PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT}, "
            f"obtido: {findings}"
        )

    # Negativo 4: remover o limite de cardinalidade em cognition/arkhe-rag/src/retrieval.rs
    # deve falhar fail-closed com PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT.
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "ops/prometheus").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            PROMETHEUS / "soc-security-rules.yml",
            tmp_root / "ops/prometheus/soc-security-rules.yml",
        )
        (tmp_root / "apps/arkhe-ask/src").mkdir(parents=True, exist_ok=True)
        shutil.copy2(
            ROOT / "apps/arkhe-ask/src/telemetry.rs",
            tmp_root / "apps/arkhe-ask/src/telemetry.rs",
        )
        (tmp_root / "cognition/arkhe-rag/src").mkdir(parents=True, exist_ok=True)
        retrieval_mut = (
            (ROOT / "cognition/arkhe-rag/src/retrieval.rs")
            .read_text(encoding="utf-8")
            .replace("pub const MAX_TRACKED_CHAFF_TENANTS", "const REMOVED_LIMIT")
        )
        (tmp_root / "cognition/arkhe-rag/src/retrieval.rs").write_text(
            retrieval_mut, encoding="utf-8"
        )

        findings = soc.audit_soc_producer_label_parity(tmp_root, base=tmp_root)
        codes = {f.code for f in findings}
        assert soc.PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT in codes, (
            "Remover `MAX_TRACKED_CHAFF_TENANTS` de `retrieval.rs` deveria falhar com "
            f"{soc.PROM_SOC_PRODUCER_LABEL_PARITY_DRIFT}, obtido: {findings}"
        )


def test_check_cloud_security_soc_enforces_endpoint_isolation_coverage() -> None:
    """Valida auditoria do 15º controle SOC (Endpoint Isolation) em check_cloud_security_soc.py."""
    assert hasattr(soc, "audit_endpoint_isolation_coverage"), (
        "check_cloud_security_soc.py deve expor audit_endpoint_isolation_coverage()."
    )
    assert soc.audit_endpoint_isolation_coverage(ROOT, base=ROOT) == []

    ir_script_src = ROOT / "ops/multicloud/scripts/ir_quarantine_forensics.py"
    ir_playbook_src = ROOT / "ops/runbooks/ir-playbooks.md"

    # Negativo 1: remover um alerta SEV-1 de HOST_ISOLATION_ALERTNAMES deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "ops/multicloud/scripts").mkdir(parents=True, exist_ok=True)
        (tmp_root / "ops/runbooks").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ir_playbook_src, tmp_root / "ops/runbooks/ir-playbooks.md")
        mutated_script = ir_script_src.read_text(encoding="utf-8").replace(
            '"ArkheSocFalcoSystemBinaryWrite"',
            '"ArkheSocRemovedAlert"',
        )
        (tmp_root / "ops/multicloud/scripts/ir_quarantine_forensics.py").write_text(
            mutated_script, encoding="utf-8"
        )

        findings = soc.audit_endpoint_isolation_coverage(tmp_root, base=tmp_root)
        codes = {f.code for f in findings}
        assert soc.SOC_ENDPOINT_ISOLATION_ALERT_UNCOVERED in codes, (
            "Remover ArkheSocFalcoSystemBinaryWrite de HOST_ISOLATION_ALERTNAMES deveria falhar "
            f"com {soc.SOC_ENDPOINT_ISOLATION_ALERT_UNCOVERED}, obtido: {findings}"
        )

    # Negativo 2: remover primitivas executáveis de taint/cordon em ir_quarantine_forensics.py deve falhar
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "ops/multicloud/scripts").mkdir(parents=True, exist_ok=True)
        (tmp_root / "ops/runbooks").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ir_playbook_src, tmp_root / "ops/runbooks/ir-playbooks.md")
        mutated_script = ir_script_src.read_text(encoding="utf-8").replace(
            '"kubectl", "cordon"',
            '"echo", "noop-cordon"',
        )
        (tmp_root / "ops/multicloud/scripts/ir_quarantine_forensics.py").write_text(
            mutated_script, encoding="utf-8"
        )

        findings = soc.audit_endpoint_isolation_coverage(tmp_root, base=tmp_root)
        codes = {f.code for f in findings}
        assert soc.SOC_ENDPOINT_ISOLATION_CONTRACT_DRIFT in codes, (
            "Remover comando executável kubectl cordon deveria falhar com "
            f"{soc.SOC_ENDPOINT_ISOLATION_CONTRACT_DRIFT}, obtido: {findings}"
        )

    # Negativo 3: remover referência a cordon no playbook SEV-1 deve falhar fail-closed
    with tempfile.TemporaryDirectory() as tmp:
        tmp_root = Path(tmp)
        (tmp_root / "ops/multicloud/scripts").mkdir(parents=True, exist_ok=True)
        (tmp_root / "ops/runbooks").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ir_script_src, tmp_root / "ops/multicloud/scripts/ir_quarantine_forensics.py")
        mutated_playbook = ir_playbook_src.read_text(encoding="utf-8").replace("cordon", "ignorar")
        (tmp_root / "ops/runbooks/ir-playbooks.md").write_text(mutated_playbook, encoding="utf-8")

        findings = soc.audit_endpoint_isolation_coverage(tmp_root, base=tmp_root)
        codes = {f.code for f in findings}
        assert soc.SOC_ENDPOINT_ISOLATION_PLAYBOOK_MISSING in codes, (
            "Remover instrução de cordon nos playbooks SEV-1 deveria falhar com "
            f"{soc.SOC_ENDPOINT_ISOLATION_PLAYBOOK_MISSING}, obtido: {findings}"
        )


if __name__ == "__main__":
    unittest.main()
