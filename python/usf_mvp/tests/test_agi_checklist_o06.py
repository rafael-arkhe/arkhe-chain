"""Testes fail-first e de contrato para a Checklist AGI Verificável (48 itens / trava O-06).

Valida:
1. Teste negativo parametrizado nos 8 domínios (`F`, `E`, `V`, `R`, `S`, `G`, `P`, `O`):
   remover qualquer domínio faz o verificador falhar fechado imediatamente;
2. Bloqueio da trava `O-06`: qualquer cobertura `< 48/48` (como `30/48`) retorna
   `freeze_gate = "FREEZE_NOT_AUTHORIZED"` e rejeita qualquer tentativa de override para
   `"AUTHORIZED"`;
3. Contrato fechado (`additionalProperties: false`), digest determinístico RFC 8785 JCS
   e desserialização estrita F0.1 via `strict_json_loads`;
4. Auditoria executável nos 4 repositórios (`arkhe-chain`, `arkhe`, `arkhe-os`,
   `quadratic-agi`) registrando explicitamente as lacunas abertas (`F-03`, `E-01`, `P-06`,
   `O-05`) e integração com `cross_repo_parity` e CLI `mvp_runner`.
"""

from __future__ import annotations

import json

import pytest

from usf_mvp.agi_checklist_o06 import (
    AGI_CHECKLIST_48_CATALOG,
    AGI_CHECKLIST_DOMAIN_IDS,
    AGI_CHECKLIST_DOMAIN_NAMES,
    AGI_CHECKLIST_ITEMS_BY_DOMAIN,
    AGI_CHECKLIST_TOTAL_ITEMS,
    EXPLICIT_OPEN_GAP_ITEM_IDS,
    FREEZE_GATE_AUTHORIZED,
    FREEZE_GATE_NOT_AUTHORIZED,
    ChecklistErrorCode,
    ChecklistItemResult,
    DomainAuditResult,
    ItemEvidenceStatus,
    audit_workspace_agi_checklist_48,
    build_agi_checklist_48_report,
    canonical_jcs_digest,
    load_closed_report_from_json,
    strict_json_loads,
    validate_closed_report_dict,
)
from usf_mvp.contracts import ErrorCode, UsfError
from usf_mvp.cross_repo_parity import verify_workspace_cross_repo_parity
from usf_mvp.mvp_runner import main as mvp_runner_main


def _make_synthetic_domains(
    *,
    verified_count: int = 48,
    drop_domain: str | None = None,
) -> list[DomainAuditResult]:
    """Constrói resultados sintéticos controlados para testes de contrato e trava O-06."""
    domains: list[DomainAuditResult] = []
    remaining_verified = verified_count
    for domain_id in AGI_CHECKLIST_DOMAIN_IDS:
        if domain_id == drop_domain:
            continue
        item_results: list[ChecklistItemResult] = []
        for item_id in AGI_CHECKLIST_ITEMS_BY_DOMAIN[domain_id]:
            spec = next(s for s in AGI_CHECKLIST_48_CATALOG if s.item_id == item_id)
            if remaining_verified > 0:
                status = ItemEvidenceStatus.VERIFIED
                remaining_verified -= 1
                gap_reason = None
            elif item_id == "O-06":
                status = ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
                gap_reason = "Trava O-06 ativa enquanto cobertura < 48/48."
            else:
                status = ItemEvidenceStatus.OPEN_GAP
                gap_reason = f"Lacuna sintética aberta em {item_id}."
            item_results.append(
                ChecklistItemResult(
                    item_id=spec.item_id,
                    domain_id=spec.domain_id,
                    title=spec.title,
                    status=status,
                    evidence_repos=("rafael-arkhe/arkhe-chain",),
                    evidence_paths=("schemas/usf/registry.json",),
                    summary=f"Evidência sintética para {spec.item_id}.",
                    open_gap_reason=gap_reason,
                )
            )
        domains.append(
            DomainAuditResult(
                domain_id=domain_id,
                domain_name=AGI_CHECKLIST_DOMAIN_NAMES[domain_id],
                total_items=len(item_results),
                verified_items=sum(
                    1 for item in item_results if item.status == ItemEvidenceStatus.VERIFIED
                ),
                open_gap_items=sum(
                    1 for item in item_results if item.status == ItemEvidenceStatus.OPEN_GAP
                ),
                missing_items=0,
                blocked_items=sum(
                    1
                    for item in item_results
                    if item.status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED
                ),
                items=tuple(item_results),
            )
        )
    return domains


@pytest.mark.parametrize("removed_domain", AGI_CHECKLIST_DOMAIN_IDS)
def test_removing_any_of_8_domains_fails_closed_immediately(removed_domain: str) -> None:
    """Teste negativo obrigatório: remover qualquer um dos 8 domínios falha fechado."""
    incomplete_domains = _make_synthetic_domains(verified_count=42, drop_domain=removed_domain)

    with pytest.raises(UsfError) as exc_build:
        build_agi_checklist_48_report(
            incomplete_domains,
            checked_repos=("rafael-arkhe/arkhe-chain",),
        )
    assert exc_build.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_build.value.details.get("checklist_code") == ChecklistErrorCode.DOMAIN_MISSING.value
    assert removed_domain in exc_build.value.details.get("missing_domains", [])

    # Também valida rejeição na desserialização de relatório JSON com domínio removido
    full_report = build_agi_checklist_48_report(
        _make_synthetic_domains(verified_count=30),
        checked_repos=("rafael-arkhe/arkhe-chain",),
    )
    tampered = full_report.to_dict()
    tampered["domains"] = [d for d in tampered["domains"] if d["domain_id"] != removed_domain]
    with pytest.raises(UsfError) as exc_json:
        validate_closed_report_dict(tampered)
    assert exc_json.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_json.value.details.get("checklist_code") == ChecklistErrorCode.DOMAIN_MISSING.value


@pytest.mark.parametrize("verified_count", [0, 15, 30, 44, 47])
def test_o06_freeze_gate_blocks_under_48_and_rejects_authorized_override(
    verified_count: int,
) -> None:
    """Trava O-06: qualquer cobertura < 48/48 impõe FREEZE_NOT_AUTHORIZED e bloqueia override."""
    domains = _make_synthetic_domains(verified_count=verified_count)
    report = build_agi_checklist_48_report(
        domains,
        checked_repos=("rafael-arkhe/arkhe-chain",),
    )
    assert report.total_items == AGI_CHECKLIST_TOTAL_ITEMS
    assert report.verified_items == verified_count
    assert report.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED

    # Tentativa direta de override para AUTHORIZED na construção deve falhar fechado
    with pytest.raises(UsfError) as exc_override:
        build_agi_checklist_48_report(
            domains,
            checked_repos=("rafael-arkhe/arkhe-chain",),
            requested_freeze_gate=FREEZE_GATE_AUTHORIZED,
        )
    assert exc_override.value.code == ErrorCode.POLICY_DENIED
    assert exc_override.value.details.get("checklist_code") == (
        ChecklistErrorCode.FREEZE_OVERRIDE_FORBIDDEN.value
    )

    # Tentativa de adulterar JSON fechado para AUTHORIZED também deve falhar fechado
    tampered = report.to_dict()
    tampered["freeze_gate"] = FREEZE_GATE_AUTHORIZED
    with pytest.raises(UsfError) as exc_json_override:
        validate_closed_report_dict(tampered)
    assert exc_json_override.value.code == ErrorCode.POLICY_DENIED
    assert exc_json_override.value.details.get("checklist_code") == (
        ChecklistErrorCode.FREEZE_OVERRIDE_FORBIDDEN.value
    )


def test_o06_allows_authorized_only_at_exact_48_of_48() -> None:
    """Somente 48/48 itens VERIFIED em todos os 8 domínios libera AUTHORIZED."""
    domains_48 = _make_synthetic_domains(verified_count=48)
    report = build_agi_checklist_48_report(
        domains_48,
        checked_repos=("rafael-arkhe/arkhe-chain",),
    )
    assert report.verified_items == 48
    assert report.freeze_gate == FREEZE_GATE_AUTHORIZED
    reloaded = load_closed_report_from_json(json.dumps(report.to_dict(), ensure_ascii=False))
    assert reloaded.report_jcs_digest == report.report_jcs_digest


def test_closed_schema_additional_properties_false_jcs_and_strict_json() -> None:
    """Garante additionalProperties: false, determinismo RFC 8785 JCS e strict_json_loads."""
    assert canonical_jcs_digest({"b": 2, "a": 1}) == canonical_jcs_digest({"a": 1, "b": 2})

    report = build_agi_checklist_48_report(
        _make_synthetic_domains(verified_count=30),
        checked_repos=("rafael-arkhe/arkhe-chain",),
    )
    with_extra_top = report.to_dict()
    with_extra_top["campo_extra_proibido"] = True
    with pytest.raises(UsfError) as exc_top:
        validate_closed_report_dict(with_extra_top)
    assert exc_top.value.code == ErrorCode.CONTRACT_MISMATCH
    assert exc_top.value.details.get("checklist_code") == (
        ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value
    )

    with_extra_domain = report.to_dict()
    with_extra_domain["domains"][0]["extra_dom"] = 1
    with pytest.raises(UsfError) as exc_dom:
        validate_closed_report_dict(with_extra_domain)
    assert exc_dom.value.details.get("checklist_code") == (
        ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value
    )

    with_extra_item = report.to_dict()
    with_extra_item["domains"][0]["items"][0]["extra_item"] = "x"
    with pytest.raises(UsfError) as exc_item:
        validate_closed_report_dict(with_extra_item)
    assert exc_item.value.details.get("checklist_code") == (
        ChecklistErrorCode.CLOSED_SCHEMA_VIOLATION.value
    )

    # strict_json_loads rejeita NaN e chaves duplicadas
    with pytest.raises(UsfError):
        strict_json_loads('{"valor": NaN}')
    with pytest.raises(UsfError):
        strict_json_loads('{"k": 1, "k": 2}')


def test_workspace_audit_48_items_records_open_gaps_and_enforces_o06() -> None:
    """Audita evidências reais no workspace, registra lacunas abertas e mantém O-06 fechado."""
    report = audit_workspace_agi_checklist_48()
    assert report.total_items == 48
    assert len(report.domains) == 8
    assert tuple(d.domain_id for d in report.domains) == AGI_CHECKLIST_DOMAIN_IDS
    assert report.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED
    assert report.verified_items < 48
    assert report.report_jcs_digest.startswith("sha256:")

    # Lacunas abertas obrigatórias registradas explicitamente
    for gap_id in EXPLICIT_OPEN_GAP_ITEM_IDS:
        assert gap_id in report.open_gaps

    # Determinismo estrito entre duas execuções consecutivas
    report_second = audit_workspace_agi_checklist_48()
    assert report_second.report_jcs_digest == report.report_jcs_digest

    # O-06 deve estar BLOCKED_FAIL_CLOSED
    o_domain = next(d for d in report.domains if d.domain_id == "O")
    o06_item = next(i for i in o_domain.items if i.item_id == "O-06")
    assert o06_item.status == ItemEvidenceStatus.BLOCKED_FAIL_CLOSED


def test_cross_repo_parity_and_cli_consume_agi_checklist_o06(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Valida integração no consumidor cross_repo_parity e na CLI --verify-agi-checklist-o06."""
    parity_report = verify_workspace_cross_repo_parity()
    assert parity_report.passed is True
    assert parity_report.agi_checklist_o06 is not None
    assert parity_report.agi_checklist_o06["freeze_gate"] == FREEZE_GATE_NOT_AUTHORIZED
    assert parity_report.agi_checklist_o06["total_items"] == 48

    mvp_runner_main(["--verify-agi-checklist-o06"])
    cli_payload = strict_json_loads(capsys.readouterr().out)
    validated = validate_closed_report_dict(cli_payload)
    assert validated.freeze_gate == FREEZE_GATE_NOT_AUTHORIZED
    assert validated.total_items == 48
    for gap_id in EXPLICIT_OPEN_GAP_ITEM_IDS:
        assert gap_id in validated.open_gaps
