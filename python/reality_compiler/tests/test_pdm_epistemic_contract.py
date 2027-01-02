"""Testes consumidores fail-closed do contrato epistêmico PdM Indústria 4.0 (Arez et al. 2026)."""

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from reality_compiler.ir_contracts import DataOrigin, EpistemicLaunderingError
from reality_compiler.pdm_epistemic_contract import (
    AREZ_2026_REFERENCE,
    CRITICAL_MIN_ASSET_COHORT,
    CRITICAL_MIN_LONGITUDINAL_FIELD_DAYS,
    CRITICAL_MIN_OBSERVED_FAILURE_CYCLES,
    MIN_LONGITUDINAL_FIELD_DAYS,
    MIN_OBSERVED_FAILURE_CYCLES,
    OPERATIONAL_KPI_NAMES,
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


def _valid_xai_disclosure(*, causal_field_verified: bool = False) -> PdmXaiDisclosure:
    return PdmXaiDisclosure(
        method="SHAP",
        auditable_artifact_uri="sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        human_operator_reviewed=True,
        feature_attribution_summary=(
            "vibration_rms_hz",
            "shaft_bearing_temp_c",
            "lube_pressure_bar",
        ),
        causal_field_verified=causal_field_verified,
    )


def _valid_operational_metrics() -> PdmMetricReport:
    return PdmMetricReport(
        accuracy=0.94,
        recall=0.91,
        precision=0.92,
        f1=0.915,
        rmse=6.4,
        mttr_hours=2.5,
        mtbf=480.0,
        oee=0.88,
        operational_efficiency_delta=0.14,
        false_alarm_rate=0.03,
    )


def test_cmapss_lab_benchmark_cannot_claim_critical_maritime_deployment_without_longitudinal_field_kpis_and_xai() -> (
    None
):
    """Teste consumidor obrigatório: C-MAPSS/lab não pode reivindicar deploy marítimo crítico sem campo longitudinal, KPIs e XAI."""
    assert issubclass(PdmEpistemicOverclaimError, EpistemicLaunderingError)
    assert isinstance(enforce_pdm_epistemic_boundary, PdmEpistemicBoundaryProtocol)
    assert MIN_LONGITUDINAL_FIELD_DAYS == 90
    assert MIN_OBSERVED_FAILURE_CYCLES == 1
    assert CRITICAL_MIN_LONGITUDINAL_FIELD_DAYS == 180
    assert CRITICAL_MIN_OBSERVED_FAILURE_CYCLES == 3
    assert CRITICAL_MIN_ASSET_COHORT == 2
    assert OPERATIONAL_KPI_NAMES == frozenset(
        {"mttr_hours", "mtbf", "oee", "operational_efficiency_delta", "false_alarm_rate"}
    )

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

    # 2) Mesmo informando dias longitudinais, ciclos, coorte, KPIs operacionais e XAI, C-MAPSS continua bloqueado
    with pytest.raises(PdmEpistemicOverclaimError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="cmapss-lstm-rul-v2",
            dataset_context=PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=240,
            observed_failure_cycles=5,
            asset_cohort_size=4,
            xai_disclosure=_valid_xai_disclosure(),
        )

    # 3) Domínio marítimo crítico sem validação longitudinal suficiente (< 180 dias) é bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="validação longitudinal"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="maritime-propulsion-rul-v1",
            dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=CRITICAL_MIN_LONGITUDINAL_FIELD_DAYS - 1,
            observed_failure_cycles=CRITICAL_MIN_OBSERVED_FAILURE_CYCLES,
            asset_cohort_size=CRITICAL_MIN_ASSET_COHORT,
            xai_disclosure=_valid_xai_disclosure(),
        )

    # 3b) Domínio marítimo crítico com ciclos de falha < 3 é bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="ciclos de falha"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="maritime-propulsion-rul-low-cycles",
            dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=CRITICAL_MIN_LONGITUDINAL_FIELD_DAYS,
            observed_failure_cycles=CRITICAL_MIN_OBSERVED_FAILURE_CYCLES - 1,
            asset_cohort_size=CRITICAL_MIN_ASSET_COHORT,
            xai_disclosure=_valid_xai_disclosure(),
        )

    # 3c) Domínio marítimo crítico com coorte < 2 ativos é bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="coorte de ativos"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="maritime-propulsion-rul-low-cohort",
            dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=CRITICAL_MIN_LONGITUDINAL_FIELD_DAYS,
            observed_failure_cycles=CRITICAL_MIN_OBSERVED_FAILURE_CYCLES,
            asset_cohort_size=CRITICAL_MIN_ASSET_COHORT - 1,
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
            longitudinal_field_days=180,
            observed_failure_cycles=3,
            asset_cohort_size=2,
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
            longitudinal_field_days=180,
            observed_failure_cycles=3,
            asset_cohort_size=2,
            xai_disclosure=None,
        )

    # 6) Somente com contexto marítimo longitudinal (>=180d, >=3 ciclos, coorte>=2) + KPIs operacionais + XAI auditável a promoção é permitida
    assessment = enforce_pdm_epistemic_boundary(
        model_or_report_id="maritime-propulsion-rul-v4",
        dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_MARITIME,
        task_output=PdmTaskOutput.RUL_ESTIMATION,
        claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
        metrics=_valid_operational_metrics(),
        longitudinal_field_days=180,
        observed_failure_cycles=3,
        asset_cohort_size=2,
        xai_disclosure=_valid_xai_disclosure(),
    )
    assert isinstance(assessment, PdmEpistemicAssessment)
    assert assessment.allowed is True
    assert assessment.data_origin is DataOrigin.SENSOR
    assert assessment.claimed_scope is PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT
    assert assessment.longitudinal_field_days == 180
    assert assessment.observed_failure_cycles == 3
    assert assessment.asset_cohort_size == 2
    assert assessment.contract_version == PDM_CONTRACT_VERSION
    assert assessment.reference_standard == AREZ_2026_REFERENCE


@pytest.mark.parametrize(
    ("dataset_context", "expected_origin"),
    [
        (PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS, DataOrigin.SIMULATION),
        (PdmDatasetContext.MANUFACTURING_LAB, DataOrigin.EXPERIMENT),
        (PdmDatasetContext.SHORT_TERM_PILOT, DataOrigin.DERIVED),
    ],
)
@pytest.mark.parametrize(
    "blocked_scope",
    [
        PdmClaimScope.OPERATIONAL_FIELD_READY,
        PdmClaimScope.CRITICAL_DOMAIN_DEPLOYMENT,
        PdmClaimScope.XAI_CAUSAL_ROOT_CAUSE,
    ],
)
def test_lab_and_cmapss_allowed_only_in_lab_scope_and_blocked_from_operational_scopes(
    dataset_context: PdmDatasetContext,
    expected_origin: DataOrigin,
    blocked_scope: PdmClaimScope,
) -> None:
    """Benchmarks C-MAPSS, bancos laboratoriais e pilotos curtos não podem reivindicar escopos operacionais/críticos/causais."""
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
            longitudinal_field_days=200,
            observed_failure_cycles=4,
            asset_cohort_size=3,
            xai_disclosure=_valid_xai_disclosure(),
        )


def test_operational_promotion_requires_90_days_1_cycle_and_operational_kpis() -> None:
    """Promoção operacional padrão exige >= 90 dias, >= 1 ciclo de falha e KPIs de negócio separados das métricas laboratoriais."""
    # < 90 dias -> bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="validação longitudinal"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-89-days",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.FAILURE_PREDICTION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=MIN_LONGITUDINAL_FIELD_DAYS - 1,
            observed_failure_cycles=1,
        )

    # 0 ciclos de falha -> bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="ciclos de falha"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-0-cycles",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.FAILURE_PREDICTION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=MIN_LONGITUDINAL_FIELD_DAYS,
            observed_failure_cycles=0,
        )

    # Apenas mttr_hours sem operational_efficiency_delta -> bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="operational_efficiency_delta"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-missing-eff",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.FAILURE_PREDICTION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=PdmMetricReport(accuracy=0.95, f1=0.94, mttr_hours=1.8),
            longitudinal_field_days=90,
            observed_failure_cycles=1,
        )

    # Apenas operational_efficiency_delta sem mttr_hours -> bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="mttr_hours"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-missing-mttr",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.FAILURE_PREDICTION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=PdmMetricReport(accuracy=0.95, f1=0.94, operational_efficiency_delta=0.12),
            longitudinal_field_days=90,
            observed_failure_cycles=1,
        )

    # Todos os KPIs presentes em campo longitudinal >= 90 dias e >= 1 ciclo -> permitido
    ok = enforce_pdm_epistemic_boundary(
        model_or_report_id="field-valid-op",
        dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
        task_output=PdmTaskOutput.FAILURE_PREDICTION,
        claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
        metrics=PdmMetricReport(
            accuracy=0.95,
            f1=0.94,
            mttr_hours=1.8,
            mtbf=620.0,
            oee=0.91,
            operational_efficiency_delta=0.12,
            false_alarm_rate=0.02,
        ),
        longitudinal_field_days=90,
        observed_failure_cycles=1,
    )
    assert ok.allowed is True
    assert ok.metrics.operational_kpis_present == (
        "mttr_hours",
        "mtbf",
        "oee",
        "operational_efficiency_delta",
        "false_alarm_rate",
    )


def test_xai_correlational_vs_causal_root_cause_and_critical_infrastructure() -> None:
    """Separa XAI correlacional post-hoc de causa raiz causal verificada em campo e valida domínio de infraestrutura crítica."""
    lab_metrics = PdmMetricReport(accuracy=0.92, f1=0.90)

    # XAI correlacional auditável em benchmark -> permitido
    corr = enforce_pdm_epistemic_boundary(
        model_or_report_id="xai-corr-lab-ok",
        dataset_context=PdmDatasetContext.MANUFACTURING_LAB,
        task_output=PdmTaskOutput.FAULT_DETECTION,
        claimed_scope=PdmClaimScope.XAI_CORRELATIONAL_EXPLANATION,
        metrics=lab_metrics,
        xai_disclosure=_valid_xai_disclosure(causal_field_verified=False),
    )
    assert corr.allowed is True

    # XAI post-hoc (causal_field_verified=False) tentando reivindicar causa raiz causal -> bloqueado
    with pytest.raises(PdmEpistemicOverclaimError, match="causal_field_verified=True"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="xai-posthoc-causal-overclaim",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.XAI_CAUSAL_ROOT_CAUSE,
            metrics=_valid_operational_metrics(),
            longitudinal_field_days=120,
            observed_failure_cycles=2,
            xai_disclosure=_valid_xai_disclosure(causal_field_verified=False),
        )

    # Infraestrutura crítica com >= 180d, >= 3 ciclos, coorte >= 2 e XAI causal verificado em campo -> permitido
    causal_ok = enforce_pdm_epistemic_boundary(
        model_or_report_id="infra-causal-ok",
        dataset_context=PdmDatasetContext.CRITICAL_DOMAIN_INFRASTRUCTURE,
        task_output=PdmTaskOutput.FAULT_DETECTION,
        claimed_scope=PdmClaimScope.XAI_CAUSAL_ROOT_CAUSE,
        metrics=_valid_operational_metrics(),
        longitudinal_field_days=180,
        observed_failure_cycles=3,
        asset_cohort_size=2,
        xai_disclosure=_valid_xai_disclosure(causal_field_verified=True),
    )
    assert causal_ok.allowed is True
    assert causal_ok.dataset_context is PdmDatasetContext.CRITICAL_DOMAIN_INFRASTRUCTURE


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
            longitudinal_field_days=180,
            observed_failure_cycles=3,
            asset_cohort_size=2,
            xai_disclosure=bad_xai,
        )


def test_data_origin_anti_laundering_blocks_synthetic_and_simulated_origins() -> None:
    """Rejeita lavagem epistêmica de DataOrigin (C-MAPSS/piloto curto como SENSOR ou sintético em campo)."""
    with pytest.raises(PdmEpistemicOverclaimError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="cmapss-disguised-as-sensor",
            dataset_context=PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(rmse=10.5),
            data_origin=DataOrigin.SENSOR,
        )

    with pytest.raises(PdmEpistemicOverclaimError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pilot-disguised-as-sensor",
            dataset_context=PdmDatasetContext.SHORT_TERM_PILOT,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(rmse=8.5),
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
                longitudinal_field_days=120,
                observed_failure_cycles=2,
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
            model_or_report_id="out-of-range-oee",
            dataset_context=PdmDatasetContext.MANUFACTURING_LAB,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(oee=1.2),
        )

    with pytest.raises(PdmSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="out-of-range-false-alarm",
            dataset_context=PdmDatasetContext.MANUFACTURING_LAB,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(false_alarm_rate=-0.01),
        )

    with pytest.raises(PdmSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="negative-mtbf",
            dataset_context=PdmDatasetContext.MANUFACTURING_LAB,
            task_output=PdmTaskOutput.FAULT_DETECTION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(mtbf=-10.0),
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

    with pytest.raises(PdmSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="zero-cohort",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(rmse=3.1),
            asset_cohort_size=0,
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
    """Valida PdmFieldValidationEvidence fail-closed (inconsistências, log, digest) e digest RFC 8785 JCS."""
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

    # Inconsistência entre observed_failure_cycles explícito e field_validation falha
    with pytest.raises(PdmSchemaValidationError, match="Inconsistência"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-cycles-mismatch",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=_valid_operational_metrics(),
            observed_failure_cycles=2,
            field_validation=field_ev,
        )

    # Inconsistência entre asset_cohort_size explícito e field_validation falha
    with pytest.raises(PdmSchemaValidationError, match="Inconsistência"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="field-cohort-mismatch",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=_valid_operational_metrics(),
            asset_cohort_size=5,
            field_validation=field_ev,
        )

    # Anexar evidência de campo em contexto laboratorial falha fail-closed
    with pytest.raises(PdmEpistemicOverclaimError, match="FAIL_CLOSED"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="lab-with-field-evidence",
            dataset_context=PdmDatasetContext.GENERIC_BENCHMARK_CMAPSS,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_ONLY,
            metrics=PdmMetricReport(rmse=8.2),
            field_validation=field_ev,
        )

    # Registro independente de manutenção não verificado falha fail-closed
    unverified_ev = PdmFieldValidationEvidence(
        asset_cohort_size=3,
        longitudinal_duration_days=90,
        observed_failure_cycles=4,
        field_evidence_digest_sha256=digest_hex,
        independent_maintenance_log_verified=False,
    )
    with pytest.raises(PdmEpistemicOverclaimError, match="independent_maintenance_log_verified"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="unverified-log",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=_valid_operational_metrics(),
            field_validation=unverified_ev,
        )

    # Digest inválido (não SHA-256 hex minúsculo de 64 chars) falha com erro de schema
    bad_digest_ev = PdmFieldValidationEvidence(
        asset_cohort_size=3,
        longitudinal_duration_days=90,
        observed_failure_cycles=4,
        field_evidence_digest_sha256="NOT-A-VALID-SHA256",
        independent_maintenance_log_verified=True,
    )
    with pytest.raises(PdmSchemaValidationError, match="SHA-256"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="bad-digest",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=_valid_operational_metrics(),
            field_validation=bad_digest_ev,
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
    assert assessment.observed_failure_cycles == 4
    assert assessment.asset_cohort_size == 3
    assert assessment.field_validation == field_ev
    assert len(assessment.assessment_digest_sha256) == 64


@pytest.mark.parametrize(
    "bad_digest",
    [
        "0" * 64,
        " " + "a" * 64 + "\n",
        " " + "a" * 64,
        "a" * 64 + "\n",
        "A" * 64,
        "0x" + "a" * 64,
    ],
)
def test_pdm_rejects_zero_and_whitespace_sha256_digest(bad_digest: str) -> None:
    """F0.1: enforce_pdm_epistemic_boundary rejeita digest all-zeros, whitespace, maiúsculas e 0x sob python -O."""
    from reality_compiler import pdm_epistemic_contract as pdm_module

    assert not hasattr(pdm_module, "_require_sha256_hex")

    bad_ev = PdmFieldValidationEvidence(
        asset_cohort_size=3,
        longitudinal_duration_days=90,
        observed_failure_cycles=4,
        field_evidence_digest_sha256=bad_digest,
        independent_maintenance_log_verified=True,
    )
    with pytest.raises(PdmSchemaValidationError, match="SHA-256"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-non-canonical-digest",
            dataset_context=PdmDatasetContext.LONGITUDINAL_FIELD,
            task_output=PdmTaskOutput.RUL_ESTIMATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_FIELD_READY,
            metrics=_valid_operational_metrics(),
            field_validation=bad_ev,
        )
