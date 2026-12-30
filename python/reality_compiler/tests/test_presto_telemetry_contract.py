"""Testes consumidores fail-closed para o contrato de telemetria SDLC PRESTO.

Cobre os guardrails obrigatórios:
- Taxonomia PRESTO com exatamente 164 métricas únicas em 8 fases SDLC;
- Trava epistêmica anti-overclaim impedindo promoção de proxy/sintético
  (`TRAVIS_TORRENT`, `PERFHERDER`, `GHALOGS`, `SQUAD`, `SYNTHETIC_GAUSSIAN_COPULA`)
  para `PRODUCTION_UPTIME_CAUSAL` (`PrestoClaimBoundaryError` <: `EpistemicLaunderingError`);
- Validação de schema fechado para os 4 adaptadores de proxy reais;
- Ponte somente leitura para `dora-report.v1` sem duplicação de `scripts/dora_metrics.py`.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.ir_contracts import (  # noqa: E402
    DataOrigin,
    EpistemicLaunderingError,
)
from reality_compiler.presto_telemetry_contract import (  # noqa: E402
    DORA_TO_PRESTO_METRIC_ID,
    EXPECTED_PRESTO_METRIC_COUNT,
    EXPECTED_SDLC_PHASE_COUNT,
    PRESTO_METRIC_CATALOG,
    PRESTO_METRICS_BY_ID,
    PROXY_ADAPTERS,
    REAL_PROXY_DATASETS,
    ClaimScope,
    PrestoClaimBoundaryError,
    PrestoSchemaValidationError,
    ProxyDatasetAdapterProtocol,
    ProxyDatasetKind,
    SdlcPhase,
    enforce_presto_claim_boundary,
    get_metrics_by_phase,
    get_presto_metric_spec,
    project_dora_v1_report_readonly,
    validate_presto_taxonomy_catalog,
    validate_proxy_record,
    validate_report_epistemic_claims,
)

# ---------------------------------------------------------------------------
# 1. Taxonomia PRESTO: 164 métricas únicas em 8 fases SDLC
# ---------------------------------------------------------------------------


def test_taxonomy_has_164_metrics_across_8_sdlc_phases() -> None:
    """Valida que o catálogo PRESTO possui exatamente 8 fases SDLC e 164 métricas únicas sem duplicatas."""
    assert len(SdlcPhase) == EXPECTED_SDLC_PHASE_COUNT == 8
    assert len(PRESTO_METRIC_CATALOG) == EXPECTED_PRESTO_METRIC_COUNT == 164
    assert len(PRESTO_METRICS_BY_ID) == 164

    counts = validate_presto_taxonomy_catalog(PRESTO_METRIC_CATALOG)
    assert set(counts.keys()) == set(SdlcPhase)
    assert sum(counts.values()) == 164
    assert all(phase_count > 0 for phase_count in counts.values())

    for phase in SdlcPhase:
        phase_specs = get_metrics_by_phase(phase)
        assert len(phase_specs) == counts[phase]
        for spec in phase_specs:
            assert spec.phase is phase
            assert spec.metric_id.startswith(f"presto.{phase.value}.")
            assert get_presto_metric_spec(spec.metric_id) == spec

    # As 4 métricas DORA canônicas estão mapeadas no catálogo PRESTO sem duplicação
    assert set(DORA_TO_PRESTO_METRIC_ID.keys()) == {
        "deployment_frequency",
        "lead_time",
        "change_failure_rate",
        "mttr",
    }

    with pytest.raises(PrestoSchemaValidationError):
        get_presto_metric_spec("presto.planning.metrica_inexistente")


# ---------------------------------------------------------------------------
# 2. Trava epistêmica anti-overclaim (proxy/sintético != uptime causal)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "dataset_kind",
    [
        ProxyDatasetKind.TRAVIS_TORRENT,
        ProxyDatasetKind.PERFHERDER,
        ProxyDatasetKind.GHALOGS,
        ProxyDatasetKind.SQUAD,
        ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA,
    ],
)
def test_proxy_or_synthetic_dataset_cannot_claim_production_uptime_causality(
    dataset_kind: ProxyDatasetKind,
) -> None:
    """Qualquer tentativa de rotular proxy real ou sintético como PRODUCTION_UPTIME_CAUSAL lança PrestoClaimBoundaryError."""
    assert issubclass(PrestoClaimBoundaryError, EpistemicLaunderingError)

    with pytest.raises(PrestoClaimBoundaryError):
        enforce_presto_claim_boundary(
            model_or_report_id=f"report-overclaim-{dataset_kind.value}",
            dataset_kind=dataset_kind,
            claimed_scope=ClaimScope.PRODUCTION_UPTIME_CAUSAL,
            metric_ids=("presto.operations_maintenance.service_availability_ratio",),
        )

    # Também bloqueia validação em lote de relatórios/modelos
    with pytest.raises(PrestoClaimBoundaryError):
        validate_report_epistemic_claims(
            report_id=f"batch-overclaim-{dataset_kind.value}",
            claims=[
                {
                    "dataset_kind": dataset_kind,
                    "claimed_scope": ClaimScope.PRODUCTION_UPTIME_CAUSAL,
                    "metric_ids": ("presto.build_ci.build_failure_rate",),
                }
            ],
        )


def test_allowed_non_causal_scopes_and_origin_anti_spoofing() -> None:
    """Escopos descritivos/diagnósticos legítimos são aceitos; spoofing de DataOrigin é bloqueado fail-closed."""
    ok_proxy = enforce_presto_claim_boundary(
        model_or_report_id="diag-travistorrent-01",
        dataset_kind=ProxyDatasetKind.TRAVIS_TORRENT,
        claimed_scope=ClaimScope.DESCRIPTIVE_PROXY_CORRELATION,
        data_origin=DataOrigin.DERIVED,
        metric_ids=("presto.build_ci.build_duration_seconds",),
    )
    assert ok_proxy.allowed is True
    assert ok_proxy.data_origin is DataOrigin.DERIVED

    ok_synth = enforce_presto_claim_boundary(
        model_or_report_id="stress-copula-01",
        dataset_kind=ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA,
        claimed_scope=ClaimScope.SYNTHETIC_STRESS_TEST,
        data_origin=DataOrigin.SYNTHETIC,
        metric_ids=("presto.build_ci.build_failure_rate",),
    )
    assert ok_synth.allowed is True
    assert ok_synth.data_origin is DataOrigin.SYNTHETIC

    # Bloqueia tentativa de disfarçar dado sintético como sensor/experimento
    with pytest.raises(PrestoClaimBoundaryError):
        enforce_presto_claim_boundary(
            model_or_report_id="spoof-synthetic-as-sensor",
            dataset_kind=ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA,
            claimed_scope=ClaimScope.BENCHMARK_DIAGNOSTIC,
            data_origin=DataOrigin.SENSOR,
            metric_ids=("presto.build_ci.build_failure_rate",),
        )

    # Bloqueia tentativa de disfarçar proxy real como sensor direto de produção
    with pytest.raises(PrestoClaimBoundaryError):
        enforce_presto_claim_boundary(
            model_or_report_id="spoof-proxy-as-sensor",
            dataset_kind=ProxyDatasetKind.GHALOGS,
            claimed_scope=ClaimScope.CI_OBSERVATIONAL_TELEMETRY,
            data_origin=DataOrigin.SENSOR,
            metric_ids=("presto.build_ci.build_duration_seconds",),
        )

    # Bloqueia uso de métrica fora do catálogo fechado de 164 métricas
    with pytest.raises(PrestoSchemaValidationError):
        enforce_presto_claim_boundary(
            model_or_report_id="unknown-metric-01",
            dataset_kind=ProxyDatasetKind.PERFHERDER,
            claimed_scope=ClaimScope.BENCHMARK_DIAGNOSTIC,
            metric_ids=("presto.testing_qa.nao_existe",),
        )


# ---------------------------------------------------------------------------
# 3. Quatro adaptadores de proxy reais com validação de schema fechado
# ---------------------------------------------------------------------------


def _valid_proxy_payloads() -> dict[ProxyDatasetKind, dict[str, Any]]:
    return {
        ProxyDatasetKind.TRAVIS_TORRENT: {
            "tr_build_id": 421009,
            "gh_project_name": "rafael-arkhe/arkhe-chain",
            "tr_status": "passed",
            "tr_duration": 184.5,
            "gh_build_started_at": "2026-12-20T10:15:00Z",
            "gh_is_pr": True,
            "tr_tests_run": 120,
            "tr_tests_failed": 0,
        },
        ProxyDatasetKind.PERFHERDER: {
            "signature_id": 99812,
            "framework_id": 13,
            "suite": "browsertime-tp6",
            "value": 312.4,
            "push_timestamp": "2026-12-20T11:00:00Z",
            "platform": "linux1804-64-shippable",
            "lower_is_better": True,
            "alert_status": "investigating",
            "pct_change": 4.25,
        },
        ProxyDatasetKind.GHALOGS: {
            "run_id": 8832145,
            "repository": "rafael-arkhe/arkhe-chain",
            "workflow_name": "Python Monorepo CI",
            "conclusion": "success",
            "duration_seconds": 95.2,
            "completed_at": "2026-12-20T12:30:00Z",
            "head_branch": "main",
            "jobs_count": 4,
            "failed_steps_count": 0,
            "queue_wait_seconds": 6.5,
        },
        ProxyDatasetKind.SQUAD: {
            "build_version": "v2026.12.20-rc1",
            "project_slug": "arkhe/kernel-qa",
            "environment": "qemu-x86_64",
            "tests_pass": 495,
            "tests_fail": 2,
            "created_at": "2026-12-20T13:45:00Z",
            "tests_skip": 3,
            "pass_rate": 0.996,
        },
    }


def test_four_real_proxy_adapters_validate_closed_schemas() -> None:
    """Os 4 adaptadores reais validam payloads conformes e rejeitam chaves extras, ausentes ou inválidas."""
    assert set(PROXY_ADAPTERS.keys()) == REAL_PROXY_DATASETS
    assert len(PROXY_ADAPTERS) == 4
    for adapter in PROXY_ADAPTERS.values():
        assert isinstance(adapter, ProxyDatasetAdapterProtocol)

    payloads = _valid_proxy_payloads()
    for dataset_kind, valid_payload in payloads.items():
        record = validate_proxy_record(dataset_kind, valid_payload)
        assert record.dataset_kind is dataset_kind
        assert record.data_origin is DataOrigin.DERIVED
        assert len(record.raw_digest_sha256) == 64
        assert record.observed_at_utc.endswith("Z")

        # Chave extra desconhecida deve ser rejeitada (schema fechado)
        with_extra = dict(valid_payload)
        with_extra["unexpected_field"] = "forbidden"
        with pytest.raises(PrestoSchemaValidationError):
            validate_proxy_record(dataset_kind, with_extra)

        # Chave obrigatória ausente deve ser rejeitada
        adapter = PROXY_ADAPTERS[dataset_kind]
        first_required = sorted(adapter.required_keys)[0]
        missing_required = dict(valid_payload)
        del missing_required[first_required]
        with pytest.raises(PrestoSchemaValidationError):
            validate_proxy_record(dataset_kind, missing_required)

    # Booleanos e valores não-finitos (NaN/Inf) devem ser rejeitados fail-closed
    bad_bool = dict(payloads[ProxyDatasetKind.TRAVIS_TORRENT])
    bad_bool["tr_build_id"] = True
    with pytest.raises(PrestoSchemaValidationError):
        validate_proxy_record(ProxyDatasetKind.TRAVIS_TORRENT, bad_bool)

    bad_nan = dict(payloads[ProxyDatasetKind.PERFHERDER])
    bad_nan["value"] = float("nan")
    with pytest.raises(PrestoSchemaValidationError):
        validate_proxy_record(ProxyDatasetKind.PERFHERDER, bad_nan)

    # Dataset sintético não pode passar pelo despachante de adaptadores reais
    with pytest.raises(PrestoClaimBoundaryError):
        validate_proxy_record(ProxyDatasetKind.SYNTHETIC_GAUSSIAN_COPULA, {"synthetic": True})


# ---------------------------------------------------------------------------
# 4. Ponte somente leitura para dora-report.v1
# ---------------------------------------------------------------------------


def _sample_dora_v1_report() -> dict[str, Any]:
    return {
        "schema_version": "dora-report.v1",
        "generated_at": "2026-12-20T15:00:00Z",
        "windows_days": [7, 30],
        "repositories": [
            {
                "repository": "rafael-arkhe/arkhe-chain",
                "default_branch": "main",
                "windows": {
                    "7d": {
                        "window_days": 7,
                        "window_start": "2026-12-13T15:00:00Z",
                        "window_end": "2026-12-20T15:00:00Z",
                        "deployment_frequency": {
                            "releases_count": 2,
                            "green_main_merges_count": 5,
                            "deployments_count": 7,
                            "deployments_per_day": 1.0,
                        },
                        "lead_time": {
                            "sample_size": 5,
                            "median_minutes": 42.5,
                            "p95_minutes": 110.0,
                            "max_minutes": 120.0,
                        },
                        "change_failure_rate": {
                            "total_runs": 10,
                            "success_runs": 9,
                            "code_regression_runs": 1,
                            "infra_failure_runs": 0,
                            "cancelled_runs": 0,
                            "other_runs": 0,
                            "effective_runs": 10,
                            "rate": 0.1,
                            "raw_failure_rate": 0.1,
                        },
                        "mttr": {
                            "incidents_count": 1,
                            "recovered_incidents_count": 1,
                            "unrecovered_incidents_count": 0,
                            "median_minutes": 18.0,
                            "p95_minutes": 18.0,
                            "mean_minutes": 18.0,
                            "unrecovered_workflows": [],
                        },
                    }
                },
                "classified_runs": [],
            }
        ],
        "summary": {"repositories_count": 1, "windows": {}},
    }


def test_dora_v1_readonly_bridge_projects_metrics_without_mutation() -> None:
    """Ponte somente leitura projeta dora-report.v1 para IDs PRESTO sem mutar o payload original."""
    payload = _sample_dora_v1_report()
    snapshot_before = copy.deepcopy(payload)

    projection = project_dora_v1_report_readonly(payload)
    assert payload == snapshot_before
    assert projection.schema_version == "dora-report.v1"
    assert projection.repositories_count == 1
    assert len(projection.source_digest_sha256) == 64
    assert len(projection.projected_metrics) == 4

    by_dora = {item.dora_metric: item for item in projection.projected_metrics}
    assert by_dora["deployment_frequency"].presto_metric_id == (
        "presto.release_deployment.deployment_frequency_per_day"
    )
    assert by_dora["deployment_frequency"].value == 1.0
    assert by_dora["lead_time"].presto_metric_id == "presto.code_review.pr_lead_time_minutes"
    assert by_dora["lead_time"].value == 42.5
    assert by_dora["change_failure_rate"].presto_metric_id == "presto.build_ci.change_failure_rate"
    assert by_dora["change_failure_rate"].value == 0.1
    assert by_dora["mttr"].presto_metric_id == "presto.operations_maintenance.mttr_minutes"
    assert by_dora["mttr"].value == 18.0
    for item in projection.projected_metrics:
        assert item.data_origin is DataOrigin.DERIVED
        assert item.claim_scope is ClaimScope.CI_OBSERVATIONAL_TELEMETRY

    # Schema version inválido ou chave extra na raiz falha fail-closed
    bad_version = copy.deepcopy(payload)
    bad_version["schema_version"] = "dora-report.v2"
    with pytest.raises(PrestoSchemaValidationError):
        project_dora_v1_report_readonly(bad_version)

    extra_root = copy.deepcopy(payload)
    extra_root["unexpected_key"] = 123
    with pytest.raises(PrestoSchemaValidationError):
        project_dora_v1_report_readonly(extra_root)
