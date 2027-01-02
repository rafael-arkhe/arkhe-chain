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

import ast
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
    ARKHE_TO_RC_PHASE_ALIAS,
    CANONICAL_SDLC_PHASES,
    DORA_TO_PRESTO_METRIC_ID,
    DORA_TO_PRESTO_PHASE_MAP,
    EXPECTED_PRESTO_METRIC_COUNT,
    EXPECTED_SDLC_PHASE_COUNT,
    PRESTO_MAPPING_SCHEMA_VERSION,
    PRESTO_METRIC_CATALOG,
    PRESTO_METRICS_BY_ID,
    PRESTO_PHASE_METRIC_COUNTS,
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
    translate_arkhe_phase_to_rc,
    validate_presto_taxonomy_catalog,
    validate_proxy_record,
    validate_report_epistemic_claims,
    validate_sdlc_presto_phase_mapping,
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
    assert dict(PRESTO_PHASE_METRIC_COUNTS) == {
        SdlcPhase.PLANNING: 18,
        SdlcPhase.DESIGN: 18,
        SdlcPhase.IMPLEMENTATION: 24,
        SdlcPhase.CODE_REVIEW: 20,
        SdlcPhase.BUILD_CI: 22,
        SdlcPhase.TESTING_QA: 22,
        SdlcPhase.RELEASE_DEPLOYMENT: 20,
        SdlcPhase.OPERATIONS_MAINTENANCE: 20,
    }
    assert dict(DORA_TO_PRESTO_PHASE_MAP) == {
        "lead_time": SdlcPhase.CODE_REVIEW,
        "change_failure_rate": SdlcPhase.BUILD_CI,
        "deployment_frequency": SdlcPhase.RELEASE_DEPLOYMENT,
        "mttr": SdlcPhase.OPERATIONS_MAINTENANCE,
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
    assert projection.presto_phase_mapping_validated is False


def _sample_sdlc_presto_phase_mapping() -> dict[str, Any]:
    """Constrói bloco `sdlc_presto_phase_mapping` conforme emitido por `dora_metrics.py --include-presto-mapping`."""
    metrics_by_phase: dict[SdlcPhase, list[str]] = {phase: [] for phase in CANONICAL_SDLC_PHASES}
    for dora_metric, phase in DORA_TO_PRESTO_PHASE_MAP.items():
        metrics_by_phase[phase].append(dora_metric)

    return {
        "schema_version": PRESTO_MAPPING_SCHEMA_VERSION,
        "taxonomy_total_metrics": 164,
        "taxonomy_phases_count": 8,
        "registered_proxy_adapters": ["GHALogs", "Perfherder", "SQuaD", "TravisTorrent"],
        "active_proxy_adapters": ["GHALogs"],
        "evidence_origin": "fixture",
        "epistemic_guard": {
            "anti_overclaim_enforced": True,
            "production_uptime_supported": False,
            "production_uptime_claim_status": "forbidden_proxy_only",
            "scope_boundary": "ci_delivery_proxy_only",
            "reality_compiler_invariants": ["RC-I01", "RC-I15"],
            "forbids_origins_for_production_uptime": [
                "external_proxy",
                "fixture",
                "github_proxy",
                "synthetic",
            ],
        },
        "phases": [
            {
                "phase": phase.value,
                "catalog_metric_count": PRESTO_PHASE_METRIC_COUNTS[phase],
                "mapped_dora_metrics": metrics_by_phase[phase],
                "coverage_status": "proxy_mapped"
                if metrics_by_phase[phase]
                else "unmapped_in_dora",
                "proxy_adapter": "GHALogs" if metrics_by_phase[phase] else None,
                "production_uptime_claim_allowed": False,
            }
            for phase in CANONICAL_SDLC_PHASES
        ],
        "dora_metric_bindings": [
            {
                "dora_metric": dora_metric,
                "presto_phase": DORA_TO_PRESTO_PHASE_MAP[dora_metric].value,
                "proxy_adapter": "GHALogs",
                "evidence_origin": "fixture",
                "is_proxy": True,
                "allows_production_uptime_claim": False,
                "repositories_observed": 1,
                "windows_observed": ["7d", "30d"],
            }
            for dora_metric in (
                "lead_time",
                "change_failure_rate",
                "deployment_frequency",
                "mttr",
            )
        ],
    }


def test_dora_v1_readonly_bridge_accepts_and_validates_presto_phase_mapping_block() -> None:
    """Consumidor valida `dora-report.v1` com bloco `sdlc_presto_phase_mapping` e bloqueia overclaim/chaves desconhecidas."""
    payload = _sample_dora_v1_report()
    payload["sdlc_presto_phase_mapping"] = _sample_sdlc_presto_phase_mapping()
    snapshot_before = copy.deepcopy(payload)

    projection = project_dora_v1_report_readonly(payload)
    assert payload == snapshot_before
    assert projection.presto_phase_mapping_validated is True
    assert projection.repositories_count == 1
    assert len(projection.projected_metrics) == 4

    # 1) Bloqueia overclaim epistêmico (PrestoClaimBoundaryError)
    overclaim_uptime = copy.deepcopy(payload)
    overclaim_uptime["sdlc_presto_phase_mapping"]["epistemic_guard"][
        "production_uptime_supported"
    ] = True
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_uptime)

    overclaim_status = copy.deepcopy(payload)
    overclaim_status["sdlc_presto_phase_mapping"]["epistemic_guard"][
        "production_uptime_claim_status"
    ] = "production_uptime_claimed"
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_status)

    overclaim_phase = copy.deepcopy(payload)
    overclaim_phase["sdlc_presto_phase_mapping"]["phases"][-1][
        "production_uptime_claim_allowed"
    ] = True
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_phase)

    overclaim_binding = copy.deepcopy(payload)
    overclaim_binding["sdlc_presto_phase_mapping"]["dora_metric_bindings"][0][
        "allows_production_uptime_claim"
    ] = True
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_binding)

    overclaim_launder = copy.deepcopy(payload)
    overclaim_launder["sdlc_presto_phase_mapping"]["evidence_origin"] = "production_telemetry"
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_launder)

    # 2) Bloqueia chaves desconhecidas em qualquer nível do bloco (PrestoSchemaValidationError)
    extra_block_key = copy.deepcopy(payload)
    extra_block_key["sdlc_presto_phase_mapping"]["unexpected_mapping_key"] = True
    with pytest.raises(PrestoSchemaValidationError):
        project_dora_v1_report_readonly(extra_block_key)

    extra_guard_key = copy.deepcopy(payload)
    extra_guard_key["sdlc_presto_phase_mapping"]["epistemic_guard"]["unexpected_guard_key"] = "x"
    with pytest.raises(PrestoSchemaValidationError):
        project_dora_v1_report_readonly(extra_guard_key)

    # 3) Bloqueia divergência de taxonomia SDLC (ex.: fase legada 'requirements' ou mapa DORA divergente)
    legacy_phase_name = copy.deepcopy(payload)
    legacy_phase_name["sdlc_presto_phase_mapping"]["phases"][0]["phase"] = "requirements"
    with pytest.raises(PrestoSchemaValidationError):
        project_dora_v1_report_readonly(legacy_phase_name)

    wrong_dora_phase = copy.deepcopy(payload)
    wrong_dora_phase["sdlc_presto_phase_mapping"]["dora_metric_bindings"][0]["presto_phase"] = (
        "implementation"
    )
    with pytest.raises(PrestoSchemaValidationError):
        project_dora_v1_report_readonly(wrong_dora_phase)


def _sample_arkhe_presto_phase_mapping() -> dict[str, Any]:
    """Payload equivalente ao bloco `sdlc_presto_phase_mapping` emitido por `arkhe/scripts/dora_metrics.py --include-presto-mapping`."""
    return {
        "schema_version": PRESTO_MAPPING_SCHEMA_VERSION,
        "taxonomy_total_metrics": 164,
        "taxonomy_phases_count": 8,
        "registered_proxy_adapters": ["GHALogs", "Perfherder", "SQuaD", "TravisTorrent"],
        "active_proxy_adapters": ["GHALogs"],
        "evidence_origin": "github_proxy",
        "epistemic_guard": {
            "anti_overclaim_enforced": True,
            "production_uptime_supported": False,
            "production_uptime_claim_status": "forbidden_proxy_only",
            "scope_boundary": "ci_delivery_proxy_only",
            "reality_compiler_invariants": ["RC-I01", "RC-I15"],
            "forbids_origins_for_production_uptime": [
                "external_proxy",
                "fixture",
                "github_proxy",
                "synthetic",
            ],
        },
        "phases": [
            {
                "phase": "requirements",
                "catalog_metric_count": 18,
                "mapped_dora_metrics": [],
                "coverage_status": "unmapped_in_dora",
                "proxy_adapter": None,
                "production_uptime_claim_allowed": False,
            },
            {
                "phase": "design",
                "catalog_metric_count": 16,
                "mapped_dora_metrics": [],
                "coverage_status": "unmapped_in_dora",
                "proxy_adapter": None,
                "production_uptime_claim_allowed": False,
            },
            {
                "phase": "implementation",
                "catalog_metric_count": 24,
                "mapped_dora_metrics": ["lead_time"],
                "coverage_status": "proxy_mapped",
                "proxy_adapter": "GHALogs",
                "production_uptime_claim_allowed": False,
            },
            {
                "phase": "build",
                "catalog_metric_count": 22,
                "mapped_dora_metrics": [],
                "coverage_status": "unmapped_in_dora",
                "proxy_adapter": None,
                "production_uptime_claim_allowed": False,
            },
            {
                "phase": "testing",
                "catalog_metric_count": 26,
                "mapped_dora_metrics": ["change_failure_rate"],
                "coverage_status": "proxy_mapped",
                "proxy_adapter": "GHALogs",
                "production_uptime_claim_allowed": False,
            },
            {
                "phase": "release",
                "catalog_metric_count": 18,
                "mapped_dora_metrics": [],
                "coverage_status": "unmapped_in_dora",
                "proxy_adapter": None,
                "production_uptime_claim_allowed": False,
            },
            {
                "phase": "deployment",
                "catalog_metric_count": 18,
                "mapped_dora_metrics": ["deployment_frequency"],
                "coverage_status": "proxy_mapped",
                "proxy_adapter": "GHALogs",
                "production_uptime_claim_allowed": False,
            },
            {
                "phase": "operations",
                "catalog_metric_count": 22,
                "mapped_dora_metrics": ["mttr"],
                "coverage_status": "proxy_mapped",
                "proxy_adapter": "GHALogs",
                "production_uptime_claim_allowed": False,
            },
        ],
        "dora_metric_bindings": [
            {
                "dora_metric": "lead_time",
                "presto_phase": "implementation",
                "proxy_adapter": "GHALogs",
                "evidence_origin": "github_proxy",
                "is_proxy": True,
                "allows_production_uptime_claim": False,
                "repositories_observed": 1,
                "windows_observed": ["7d", "30d"],
            },
            {
                "dora_metric": "change_failure_rate",
                "presto_phase": "testing",
                "proxy_adapter": "GHALogs",
                "evidence_origin": "github_proxy",
                "is_proxy": True,
                "allows_production_uptime_claim": False,
                "repositories_observed": 1,
                "windows_observed": ["7d", "30d"],
            },
            {
                "dora_metric": "deployment_frequency",
                "presto_phase": "deployment",
                "proxy_adapter": "GHALogs",
                "evidence_origin": "github_proxy",
                "is_proxy": True,
                "allows_production_uptime_claim": False,
                "repositories_observed": 1,
                "windows_observed": ["7d", "30d"],
            },
            {
                "dora_metric": "mttr",
                "presto_phase": "operations",
                "proxy_adapter": "GHALogs",
                "evidence_origin": "github_proxy",
                "is_proxy": True,
                "allows_production_uptime_claim": False,
                "repositories_observed": 1,
                "windows_observed": ["7d", "30d"],
            },
        ],
    }


def test_dora_v1_readonly_bridge_translates_arkhe_presto_mapping() -> None:
    """Ponte somente leitura aceita `sdlc_presto_phase_mapping` do `arkhe`, traduz via `ARKHE_TO_RC_PHASE_ALIAS` e falha fechado em violações."""
    assert len(ARKHE_TO_RC_PHASE_ALIAS) == EXPECTED_SDLC_PHASE_COUNT == 8
    assert translate_arkhe_phase_to_rc("requirements") is SdlcPhase.PLANNING
    assert translate_arkhe_phase_to_rc("build") is SdlcPhase.BUILD_CI
    assert translate_arkhe_phase_to_rc("testing") is SdlcPhase.TESTING_QA
    assert translate_arkhe_phase_to_rc("release") is SdlcPhase.RELEASE_DEPLOYMENT
    assert translate_arkhe_phase_to_rc("deployment") is SdlcPhase.RELEASE_DEPLOYMENT
    assert translate_arkhe_phase_to_rc("operations") is SdlcPhase.OPERATIONS_MAINTENANCE

    with pytest.raises(PrestoSchemaValidationError):
        translate_arkhe_phase_to_rc("fase_inexistente")

    # 1) Retrocompatibilidade: sem o bloco opcional, translated_presto_mapping é None
    legacy_projection = project_dora_v1_report_readonly(_sample_dora_v1_report())
    assert legacy_projection.translated_presto_mapping is None
    assert legacy_projection.presto_phase_mapping_validated is False

    # 2) Payload com --include-presto-mapping é aceito e traduzido sem mutação
    payload = _sample_dora_v1_report()
    payload["sdlc_presto_phase_mapping"] = _sample_arkhe_presto_phase_mapping()
    snapshot_before = copy.deepcopy(payload)

    projection = project_dora_v1_report_readonly(payload)
    assert payload == snapshot_before
    assert projection.presto_phase_mapping_validated is True
    assert len(projection.projected_metrics) == 4
    translated = projection.translated_presto_mapping
    assert translated is not None
    assert translated.schema_version == PRESTO_MAPPING_SCHEMA_VERSION
    assert translated.taxonomy_total_metrics == 164
    assert translated.taxonomy_phases_count == 8
    assert translated.evidence_origin == "github_proxy"
    assert translated.active_proxy_adapters == ("GHALogs",)
    assert len(translated.phases) == 8
    assert sum(p.catalog_metric_count for p in translated.phases) == 164

    translated_by_arkhe = {p.arkhe_phase: p.rc_phase for p in translated.phases}
    assert translated_by_arkhe == dict(ARKHE_TO_RC_PHASE_ALIAS)
    assert dict(translated.dora_metric_rc_phases) == {
        "lead_time": SdlcPhase.IMPLEMENTATION,
        "change_failure_rate": SdlcPhase.TESTING_QA,
        "deployment_frequency": SdlcPhase.RELEASE_DEPLOYMENT,
        "mttr": SdlcPhase.OPERATIONS_MAINTENANCE,
    }

    # 3) Falha fechada de schema: fase desconhecida ou chave extra em sdlc_presto_phase_mapping
    bad_phase = copy.deepcopy(payload)
    bad_phase["sdlc_presto_phase_mapping"]["phases"][0]["phase"] = "unknown_phase"
    with pytest.raises(PrestoSchemaValidationError):
        project_dora_v1_report_readonly(bad_phase)

    bad_extra = copy.deepcopy(payload)
    bad_extra["sdlc_presto_phase_mapping"]["unexpected_field"] = True
    with pytest.raises(PrestoSchemaValidationError):
        project_dora_v1_report_readonly(bad_extra)

    # 4) Falha fechada anti-overclaim: promoção a uptime em produção ou lavagem de origem
    overclaim_guard = copy.deepcopy(payload)
    overclaim_guard["sdlc_presto_phase_mapping"]["epistemic_guard"][
        "production_uptime_supported"
    ] = True
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_guard)

    overclaim_status = copy.deepcopy(payload)
    overclaim_status["sdlc_presto_phase_mapping"]["epistemic_guard"][
        "production_uptime_claim_status"
    ] = "production_uptime_claimed"
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_status)

    overclaim_phase = copy.deepcopy(payload)
    overclaim_phase["sdlc_presto_phase_mapping"]["phases"][-1][
        "production_uptime_claim_allowed"
    ] = True
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_phase)

    overclaim_binding = copy.deepcopy(payload)
    overclaim_binding["sdlc_presto_phase_mapping"]["dora_metric_bindings"][0][
        "allows_production_uptime_claim"
    ] = True
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(overclaim_binding)

    launder_origin = copy.deepcopy(payload)
    launder_origin["sdlc_presto_phase_mapping"]["evidence_origin"] = "production_telemetry"
    for binding in launder_origin["sdlc_presto_phase_mapping"]["dora_metric_bindings"]:
        binding["evidence_origin"] = "production_telemetry"
    with pytest.raises(PrestoClaimBoundaryError):
        project_dora_v1_report_readonly(launder_origin)


# ---------------------------------------------------------------------------
# 5. Guardrail de SSOT único: ausência de duplicação PdM em presto_telemetry_contract
# ---------------------------------------------------------------------------


def test_presto_telemetry_contract_does_not_duplicate_pdm_epistemic_ssot() -> None:
    """Garante ausência de split-brain: PdM Indústria 4.0 vive exclusivamente em pdm_epistemic_contract.py."""
    import reality_compiler.presto_telemetry_contract as presto_mod

    forbidden_pdm_symbols = (
        "enforce_pdm_epistemic_boundary",
        "PDM_CONTRACT_VERSION",
        "PdmClaimScope",
        "PdmEpistemicAssessment",
        "PdmEpistemicBoundaryError",
        "PdmEpistemicClaimSpec",
        "PdmFieldValidationEvidence",
    )
    for symbol in forbidden_pdm_symbols:
        assert not hasattr(presto_mod, symbol), (
            f"presto_telemetry_contract.py não deve duplicar o símbolo PdM {symbol!r}."
        )
        assert symbol not in presto_mod.__all__, (
            f"__all__ de presto_telemetry_contract.py não deve exportar {symbol!r}."
        )

    leaked_pdm_exports = [
        name for name in presto_mod.__all__ if name.startswith(("PDM_", "Pdm", "enforce_pdm_"))
    ]
    assert leaked_pdm_exports == []


# ---------------------------------------------------------------------------
# 6. Guardrails contra bypass de trailing newline (`$`) em validadores PRESTO
# ---------------------------------------------------------------------------


def _has_unescaped_dollar_anchor(pattern: str) -> bool:
    """Retorna True se o padrão regex contém âncora `$` não escapada fora de classe `[...]`."""
    escaped = False
    in_char_class = False
    for ch in pattern:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if ch == "[" and not in_char_class:
            in_char_class = True
            continue
        if ch == "]" and in_char_class:
            in_char_class = False
            continue
        if ch == "$" and not in_char_class:
            return True
    return False


def _flags_include_multiline(flags_node: ast.AST | None) -> bool:
    """Retorna True se a expressão de flags da chamada `re.compile` inclui `re.MULTILINE`/`re.M`."""
    if flags_node is None:
        return False
    for subnode in ast.walk(flags_node):
        if (
            isinstance(subnode, ast.Attribute)
            and isinstance(subnode.value, ast.Name)
            and subnode.value.id == "re"
            and subnode.attr in {"MULTILINE", "M"}
        ):
            return True
        if isinstance(subnode, ast.Name) and subnode.id in {"MULTILINE", "M"}:
            return True
    return False


def _has_unicode_digit_or_word_class(pattern: str) -> bool:
    """Retorna True se o padrão regex contém classes Unicode `\\d` ou `\\w` não escapadas."""
    escaped = False
    for ch in pattern:
        if escaped:
            if ch in {"d", "w"}:
                return True
            escaped = False
            continue
        if ch == "\\":
            escaped = True
    return False


def _flags_include_ascii(flags_node: ast.AST | None) -> bool:
    """Retorna True se a expressão de flags da chamada `re.compile` inclui `re.ASCII`/`re.A`."""
    if flags_node is None:
        return False
    for subnode in ast.walk(flags_node):
        if (
            isinstance(subnode, ast.Attribute)
            and isinstance(subnode.value, ast.Name)
            and subnode.value.id == "re"
            and subnode.attr in {"ASCII", "A"}
        ):
            return True
        if isinstance(subnode, ast.Name) and subnode.id in {"ASCII", "A"}:
            return True
    return False


def _iter_presto_re_compile_calls(
    presto_modules: list[Path],
) -> list[tuple[Path, int, str, ast.AST | None]]:
    """Extrai chamadas literais `re.compile(pattern, flags)` dos módulos PRESTO informados."""
    calls: list[tuple[Path, int, str, ast.AST | None]] = []
    for module_path in presto_modules:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if not (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "re"
                and node.func.attr == "compile"
            ):
                continue

            pattern_node: ast.AST | None = node.args[0] if node.args else None
            flags_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
            for kw in node.keywords:
                if kw.arg == "pattern":
                    pattern_node = kw.value
                elif kw.arg == "flags":
                    flags_node = kw.value

            if not isinstance(pattern_node, ast.Constant):
                continue
            if isinstance(pattern_node.value, str):
                pattern_str = pattern_node.value
            elif isinstance(pattern_node.value, bytes):
                pattern_str = pattern_node.value.decode("latin-1")
            else:
                continue

            calls.append((module_path, node.lineno, pattern_str, flags_node))
    return calls


def test_dora_bridge_rejects_trailing_newline_in_window_key() -> None:
    """Bloqueia bypass de trailing newline (`'7d\\n'`) em `windows_observed` nos fluxos canônico e legado."""
    malformed_windows = ("7d\n", "30d\n", "7d\r\n", "\n7d")

    # 1) Caminho direto `validate_sdlc_presto_phase_mapping()` (taxonomia canônica)
    for bad_window in malformed_windows:
        canonical_mapping = _sample_sdlc_presto_phase_mapping()
        canonical_mapping["dora_metric_bindings"][0]["windows_observed"] = [bad_window, "30d"]
        with pytest.raises(PrestoSchemaValidationError):
            validate_sdlc_presto_phase_mapping(canonical_mapping)

    # 2) Ponte `project_dora_v1_report_readonly()` nos fluxos canônico e legado `arkhe`
    for mapping_factory in (_sample_sdlc_presto_phase_mapping, _sample_arkhe_presto_phase_mapping):
        base_payload = _sample_dora_v1_report()
        base_payload["sdlc_presto_phase_mapping"] = mapping_factory()

        # Controle positivo: janelas canônicas permanecem válidas
        ok_projection = project_dora_v1_report_readonly(base_payload)
        assert ok_projection.presto_phase_mapping_validated is True

        for bad_window in malformed_windows:
            mutated = copy.deepcopy(base_payload)
            mutated["sdlc_presto_phase_mapping"]["dora_metric_bindings"][0]["windows_observed"] = [
                bad_window,
                "30d",
            ]
            with pytest.raises(PrestoSchemaValidationError):
                project_dora_v1_report_readonly(mutated)


def test_dora_bridge_rejects_non_ascii_unicode_digits_in_window_key() -> None:
    """Bloqueia bypass de dígitos Unicode não-ASCII (`'1\\u0667d'`) em `windows_observed`."""
    unicode_digit_windows = ("1\u0667d", "1\uff10d", "3\u06f0d", "1\u0967d", "7\uff10d")

    # Validação direta em validate_sdlc_presto_phase_mapping()
    canonical_mapping = _sample_sdlc_presto_phase_mapping()
    validate_sdlc_presto_phase_mapping(canonical_mapping)
    for bad_window in unicode_digit_windows:
        mutated_mapping = copy.deepcopy(canonical_mapping)
        mutated_mapping["dora_metric_bindings"][0]["windows_observed"] = [bad_window, "30d"]
        with pytest.raises(PrestoSchemaValidationError):
            validate_sdlc_presto_phase_mapping(mutated_mapping)

    # Validação via ponte somente leitura nos fluxos canônico e legado
    for mapping_factory in (_sample_sdlc_presto_phase_mapping, _sample_arkhe_presto_phase_mapping):
        base_payload = _sample_dora_v1_report()
        base_payload["sdlc_presto_phase_mapping"] = mapping_factory()

        ok_projection = project_dora_v1_report_readonly(base_payload)
        assert ok_projection.presto_phase_mapping_validated is True

        for bad_window in unicode_digit_windows:
            mutated = copy.deepcopy(base_payload)
            mutated["sdlc_presto_phase_mapping"]["dora_metric_bindings"][0]["windows_observed"] = [
                bad_window,
                "30d",
            ]
            with pytest.raises(PrestoSchemaValidationError):
                project_dora_v1_report_readonly(mutated)


def test_presto_modules_forbid_dollar_anchor_regex_bypass() -> None:
    """Invariante AST: módulos PRESTO não podem usar `re.compile(...$)` sem `re.MULTILINE`."""
    presto_dir = Path(__file__).resolve().parents[1]
    presto_modules = sorted(presto_dir.glob("presto*.py"))
    assert any(path.name == "presto_telemetry_contract.py" for path in presto_modules), (
        "Módulo canônico presto_telemetry_contract.py não encontrado para auditoria AST."
    )

    violations: list[str] = []
    for module_path, lineno, pattern_str, flags_node in _iter_presto_re_compile_calls(
        presto_modules
    ):
        if _has_unescaped_dollar_anchor(pattern_str) and not _flags_include_multiline(flags_node):
            violations.append(
                f"{module_path.name}:{lineno}: re.compile({pattern_str!r}) usa '$' sem "
                "re.MULTILINE (use '\\A...\\Z' com fullmatch para evitar bypass de '\\n')."
            )

    assert violations == [], "Violações de âncora '$' detectadas em módulos PRESTO:\n" + "\n".join(
        violations
    )


def test_presto_regex_requires_ascii_flag_for_digit_classes() -> None:
    """Invariante AST: módulos PRESTO devem exigir `re.ASCII` quando `re.compile()` usa `\\d` ou `\\w`."""
    presto_dir = Path(__file__).resolve().parents[1]
    presto_modules = sorted(presto_dir.glob("presto*.py"))
    assert any(path.name == "presto_telemetry_contract.py" for path in presto_modules), (
        "Módulo canônico presto_telemetry_contract.py não encontrado para auditoria AST."
    )

    violations: list[str] = []
    for module_path, lineno, pattern_str, flags_node in _iter_presto_re_compile_calls(
        presto_modules
    ):
        if _has_unicode_digit_or_word_class(pattern_str) and not _flags_include_ascii(flags_node):
            violations.append(
                f"{module_path.name}:{lineno}: re.compile({pattern_str!r}) usa '\\d' ou '\\w' sem "
                "re.ASCII (use classes ASCII explícitas como '[0-9]' e/ou passe re.ASCII)."
            )

    assert violations == [], (
        "Violações de classe Unicode '\\d'/'\\w' sem re.ASCII detectadas em módulos PRESTO:\n"
        + "\n".join(violations)
    )
