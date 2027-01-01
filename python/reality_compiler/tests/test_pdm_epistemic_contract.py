"""Testes consumidores fail-closed do contrato epistêmico PdM Indústria 4.0 (Arez et al. 2026)."""

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from reality_compiler.ir_contracts import DataOrigin, EpistemicLaunderingError
from reality_compiler.pdm_epistemic_contract import (
    AREZ_2026_REFERENCE,
    MIN_LONGITUDINAL_FIELD_DAYS,
    PDM_CONTRACT_VERSION,
    PdmClaimScope,
    PdmDatasetContext,
    PdmEpistemicAssessment,
    PdmEpistemicBoundaryProtocol,
    PdmEpistemicOverclaimError,
    PdmFieldValidationEvidence,
    PdmMetricReport,
    PdmSchemaValidationError,
    PdmTaskOutput,
    PdmXaiDisclosure,
    enforce_pdm_epistemic_boundary,
)


def _valid_xai_disclosure() -> PdmXaiDisclosure:
    return PdmXaiDisclosure(
        method="SHAP",
        auditable_artifact_uri="sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        human_operator_reviewed=True,
        feature_attribution_summary=(
            "vibration_rms_hz",
            "shaft_bearing_temp_c",
            "lube_pressure_bar",
        ),
    )


def _valid_operational_metrics() -> PdmMetricReport:
    return PdmMetricReport(
        accuracy=0.94,
        recall=0.91,
        precision=0.92,
        f1=0.915,
        rmse=6.4,
        mttr_hours=2.5,
        operational_efficiency_delta=0.14,
    )


def test_cmapss_lab_benchmark_cannot_claim_critical_maritime_deployment_without_longitudinal_field_kpis_and_xai() -> (
    None
):
    """Teste consumidor obrigatório: C-MAPSS/lab não pode reivindicar deploy marítimo crítico sem campo longitudinal, KPIs e XAI."""
    assert issubclass(PdmEpistemicOverclaimError, EpistemicLaunderingError)
    assert isinstance(enforce_pdm_epistemic_boundary, PdmEpistemicBoundaryProtocol)

    lab_only_metrics = PdmMetricReport(
        accuracy=0.97,
        recall=0.96,
        precision=0.95,
        f1=0.955,
        rmse=11.2,
    )

    # 1) C-MAPSS com apenas métricas laboratoriais tentando reivindicar deploy crítico
    with pytest.raises(
        PdmEpistemicOverclaimError, match="GENERIC_BENCHMARK_CMAPSS|generic_benchmark_cmapss"
    ):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="cmapss-lstm-rul-v1",
            dataset_context=PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=lab_only_metrics,
        )

    # 2) Mesmo informando dias longitudinais, KPIs operacionais e XAI, C-MAPSS continua bloqueado para deploy crítico/operacional
    with pytest.raises(PdmEpistemicOverclaimError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="cmapss-lstm-rul-v2",
            dataset_context=PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=180,
            xai_disclosure=_valid_xai_disclosure(),
        )

    # 3) Domínio marítimo crítico sem validação longitudinal suficiente (< 30 dias) é bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="validação longitudinal"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="maritime-propulsion-rul-v1",
            dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=MIN_LONGITUDINAL_FIELD_DAYS - 1,
            xai_disclosure=_valid_xai_disclosure(),
        )

    # 4) Domínio marítimo crítico com campo longitudinal mas apenas métricas laboratoriais (sem KPIs operacionais) é bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="KPIs operacionais"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="maritime-propulsion-rul-v2",
            dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=lab_only_metrics,
            longitudinal_field_days=90,
            xai_disclosure=_valid_xai_disclosure(),
        )

    # 5) Domínio marítimo crítico com campo longitudinal e KPIs operacionais mas sem XAI auditável é bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="XAI"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="maritime-propulsion-rul-v3",
            dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=90,
            xai_disclosure=None,
        )

    # 6) Somente com contexto marítimo longitudinal + KPIs operacionais + XAI auditável a promoção é permitida
    assessment = enforce_pdm_epistemic_boundary(
        model_or_report_id="maritime-propulsion-rul-v4",
        dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
        task_output=PdmTaskOutput.RUL_ESTIMATION,
        claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
        metrics=_valid_operational_metrics(),
        longitudinal_field_days=90,
        xai_disclosure=_valid_xai_disclosure(),
    )
    assert isinstance(assessment, PdmEpistemicAssessment)
    assert assessment.allowed is True
    assert assessment.data_origin is DataOrigin.SENSOR
    assert assessment.claimed_scope is PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT
    assert assessment.reference_standard == AREZ_2026_REFERENCE


@pytest.mark.parametrize(
    ("dataset_context", "expected_origin"),
    [
        (PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS, DataOrigin.SIMULATION),
        (PdmDatasetContext.MANUFACTURING_LAB, DataOrigin.EXPERIMENT),
    ],
)
@pytest.mark.parametrize(
    "blocked_scope",
    [
        PdmClaimScope.OPERATIONAL_FIELD_READY,
        PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
    ],
)
def test_lab_and_cmapss_allowed_only_in_lab_scope_and_blocked_from_operational_scopes(
    dataset_context: PdmDatasetContext,
    expected_origin: DataOrigin,
    blocked_scope: PdmClaimScope,
) -> None:
    """Benchmarks C-MAPSS e bancos laboratoriais só podem reivindicar LAB_BENCHMARK_ONLY."""
    lab_metrics = PdmMetricReport(accuracy=0.93, recall=0.90, precision=0.91, f1=0.905)

    allowed_result = enforce_pdm_epistemic_boundary(
        model_or_report_id="lab-bench-eval",
        dataset_context=dataset_context,
        task_output=PdmTaskOutput.FAULT_DETECTION,
        claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
        metrics=lab_metrics,
    )
    assert allowed_result.allowed is True
    assert allowed_result.data_origin is expected_origin
    assert allowed_result.claimed_scope is PdmClaimScope.LAB_BENCHMARK_ONLY

    with pytest.raises(PdmEpistemicOverclaimError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="lab-bench-overclaim",
            dataset_context=dataset_context,
            task_output=PdmTaskOutput.FAILURE_PREDICTION,
            claimed_scope=blocked_scope,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=120,
            xai_disclosure=_valid_xai_disclosure(),
        )


def test_operational_promotion_requires_both_mttr_hours_and_operational_efficiency_delta() -> None:
    """Promoção operacional exige ambos os KPIs de negócio separados das métricas laboratoriais."""
    # Apenas mttr_hours sem operational_efficiency_delta -> bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="operational_efficiency_delta"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-missing-eff",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.FAILURE_PREDICTION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=PdmMetricReport(accuracy=0.95, f1=0.94, mttr_hours=1.8),
            longitudinal_field_days=60,
        )

    # Apenas operational_efficiency_delta sem mttr_hours -> bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="mttr_hours"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-missing-mttr",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.FAILURE_PREDICTION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=PdmMetricReport(accuracy=0.95, f1=0.94, operational_efficiency_delta=0.12),
            longitudinal_field_days=60,
        )

    # Ambos presentes em campo longitudinal >= 30 dias -> permitido
    ok = enforce_pdm_epistemic_boundary(
        model_or_report_id="field-valid-op",
        dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
        task_output=PdmTaskOutput.FAILURE_PREDICTION,
        claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
        metrics=PdmMetricReport(
            accuracy=0.95,
            f1=0.94,
            mttr_hours=1.8,
            operational_efficiency_delta=0.12,
        ),
        longitudinal_field_days=60,
    )
    assert ok.allowed is True
    assert ok.metrics.operational_kpis_present == ("mttr_hours", "operational_efficiency_delta")


@pytest.mark.parametrize(
    "bad_xai",
    [
        PdmXaiDisclosure(
            method="black_box",
            auditable_artifact_uri="sha256:abc",
            human_operator_reviewed=True,
            feature_attribution_summary=("vib",),
        ),
        PdmXaiDisclosure(
            method="   ",
            auditable_artifact_uri="sha256:abc",
            human_operator_reviewed=True,
            feature_attribution_summary=("vib",),
        ),
        PdmXaiDisclosure(
            method="SHAP",
            auditable_artifact_uri=" ",
            human_operator_reviewed=True,
            feature_attribution_summary=("vib",),
        ),
        PdmXaiDisclosure(
            method="SHAP",
            auditable_artifact_uri="sha256:abc",
            human_operator_reviewed=False,
            feature_attribution_summary=("vib",),
        ),
        PdmXaiDisclosure(
            method="SHAP",
            auditable_artifact_uri="sha256:abc",
            human_operator_reviewed=True,
            feature_attribution_summary=(),
        ),
    ],
)
def test_critical_domain_rejects_unauditable_xai_disclosure(bad_xai: PdmXaiDisclosure) -> None:
    """Domínios críticos rejeitam XAI opaco, não revisado por operador humano ou sem atribuições."""
    with pytest.raises(PdmEpistemicOverclaimError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="maritime-bad-xai",
            dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=45,
            xai_disclosure=bad_xai,
        )


def test_data_origin_anti_laundering_blocks_synthetic_and_simulated_origins() -> None:
    """Rejeita lavagem epistêmica de DataOrigin (C-MAPSS como SENSOR ou sintético em campo)."""
    with pytest.raises(PdmEpistemicOverclaimError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="cmapss-disguised-as-sensor",
            dataset_context=PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(rmse=10.5),
            data_origin=DataOrigin.SENSOR,
        )

    for forbidden_origin in (
        DataOrigin.SIMULATION,
        DataOrigin.SYNTHETIC,
        DataOrigin.THEORETICAL,
        DataOrigin.DERIVED,
        DataOrigin.UNKNOWN,
    ):
        with pytest.raises(PdmEpistemicOverclaimError):
            enforce_pdm_epistemic_boundary(
                model_or_report_id=f"field-origin-{forbidden_origin.value}",
                dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
                task_output=PdmTaskOutput.FAILURE_PREDICTION,
                claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
                metrics=_valid_operational_metrics(),
                data_origin=forbidden_origin,
                longitudinal_field_days=60,
            )


def test_fail_closed_schema_validation_immutability_and_zero_prod_asserts() -> None:
    """Valida rejeição de NaN/Inf/bool/faixa inválida, imutabilidade e zero `assert` em produção."""
    with pytest.raises(PdmSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="nan-metric",
            dataset_context=PdmDatasetContext.MANUFACTURING_LAB,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(accuracy=float("nan")),
        )

    with pytest.raises(PdmSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="bool-metric",
            dataset_context=PdmDatasetContext.MANUFACTURING_LAB,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(accuracy=True),  # type: ignore[arg-type]
        )

    with pytest.raises(PdmSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="empty-metrics",
            dataset_context=PdmDatasetContext.MANUFACTURING_LAB,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(),
        )

    with pytest.raises(PdmSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="out-of-range-accuracy",
            dataset_context=PdmDatasetContext.MANUFACTURING_LAB,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(accuracy=1.05),
        )

    with pytest.raises(PdmSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="negative-days",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(rmse=3.1),
            longitudinal_field_days=-5,
        )

    # Imutabilidade (dataclass(frozen=True))
    report = PdmMetricReport(accuracy=0.9)
    with pytest.raises(FrozenInstanceError):
        report.accuracy = 0.5  # type: ignore[misc]

    xai = _valid_xai_disclosure()
    with pytest.raises(FrozenInstanceError):
        xai.human_operator_reviewed = False  # type: ignore[misc]

    # Zero `assert` em código de produção (seguro sob `python -O`)
    module_path = Path(__file__).resolve().parent.parent / "pdm_epistemic_contract.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []


def test_unified_xai_causal_scope_and_structured_field_validation_digest() -> None:
    """Valida escopo causal XAI, inconsistência de dias em PdmFieldValidationEvidence e digest RFC 8785 JCS."""
    digest_hex = "b" * 64
    field_ev = PdmFieldValidationEvidence(
        asset_cohort_size=3,
        longitudinal_duration_days=90,
        observed_failure_cycles=4,
        field_evidence_digest_sha256=digest_hex,
        independent_maintenance_log_verified=True,
    )

    # Inconsistência entre longitudinal_field_days explícito e field_validation.longitudinal_duration_days falha
    with pytest.raises(PdmSchemaValidationError, match="Inconsistência"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-days-mismatch",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=45,
            field_validation=field_ev,
        )

    # XAI causal verificado em campo longitudinal é aceito com digest determinístico de 64 hex chars
    causal_xai = PdmXaiDisclosure(
        method="CausalDAG-FieldVerified",
        auditable_artifact_uri=f"sha256:{digest_hex}",
        human_operator_reviewed=True,
        feature_attribution_summary=("vibration_rms_hz", "lube_pressure_bar"),
        causal_field_verified=True,
    )
    assessment = enforce_pdm_epistemic_boundary(
        model_or_report_id="field-causal-xai-ok",
        dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
        task_output=PdmTaskOutput.FAULT_DETECTION,
        claimed_scope=PdmClaimScope.XAI_CAUSAL_ROOT_CAUSE,
        metrics=_valid_operational_metrics(),
        xai_disclosure=causal_xai,
        field_validation=field_ev,
    )
    assert assessment.allowed is True
    assert assessment.contract_version == PDM_CONTRACT_VERSION
    assert assessment.longitudinal_field_days == 90
    assert assessment.field_validation == field_ev
    assert len(assessment.assessment_digest_sha256) == 64
