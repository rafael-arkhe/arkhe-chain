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
    ARKHE_TO_RC_PHASE_ALIAS,
    CANONICAL_SDLC_PHASES,
    DORA_TO_PRESTO_METRIC_ID,
    DORA_TO_PRESTO_PHASE_MAP,
    EXPECTED_PRESTO_METRIC_COUNT,
    EXPECTED_SDLC_PHASE_COUNT,
    PDM_CONTRACT_VERSION,
    PRESTO_MAPPING_SCHEMA_VERSION,
    PRESTO_METRIC_CATALOG,
    PRESTO_METRICS_BY_ID,
    PRESTO_PHASE_METRIC_COUNTS,
    PROXY_ADAPTERS,
    REAL_PROXY_DATASETS,
    ClaimScope,
    PdmClaimScope,
    PdmDomainCriticality,
    PdmEpistemicBoundaryError,
    PdmEpistemicClaimSpec,
    PdmEvidenceSourceKind,
    PdmFieldValidationEvidence,
    PdmOperationalKpiKind,
    PdmXaiMethodKind,
    PrestoClaimBoundaryError,
    PrestoSchemaValidationError,
    ProxyDatasetAdapterProtocol,
    ProxyDatasetKind,
    SdlcPhase,
    enforce_pdm_epistemic_boundary,
    enforce_presto_claim_boundary,
    get_metrics_by_phase,
    get_presto_metric_spec,
    project_dora_v1_report_readonly,
    translate_arkhe_phase_to_rc,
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
# 5. Submódulo lógico PdM Indústria 4.0 / Arez 2026 (fronteira epistêmica)
# ---------------------------------------------------------------------------

_VALID_FIELD_DIGEST = "a" * 64


def _valid_longitudinal_field_evidence(
    *,
    asset_cohort_size: int = 4,
    longitudinal_duration_days: int = 210,
    observed_failure_cycles: int = 5,
    independent_maintenance_log_verified: bool = True,
) -> PdmFieldValidationEvidence:
    return PdmFieldValidationEvidence(
        asset_cohort_size=asset_cohort_size,
        longitudinal_duration_days=longitudinal_duration_days,
        observed_failure_cycles=observed_failure_cycles,
        field_evidence_digest_sha256=_VALID_FIELD_DIGEST,
        independent_maintenance_log_verified=independent_maintenance_log_verified,
    )


def test_pdm_benchmark_blocks_critical_domain_overclaim() -> None:
    """Teste consumidor obrigatório: benchmark laboratorial não pode reivindicar domínio industrial crítico."""
    assert issubclass(PdmEpistemicBoundaryError, PrestoClaimBoundaryError)
    assert issubclass(PdmEpistemicBoundaryError, EpistemicLaunderingError)

    # 1. Benchmark laboratorial (ex.: NASA C-MAPSS / CWRU) bloqueado em domínio crítico
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-cmapss-rul-v1",
            evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_PRODUCTION_DEPLOYMENT,
            domain_criticality=PdmDomainCriticality.CRITICAL_INFRASTRUCTURE,
            benchmark_name="NASA-C-MAPSS-FD001",
        )

    # 2. Mesmo declarando escopo diagnóstico, benchmark em domínio CRITICAL_INFRASTRUCTURE é bloqueado
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            PdmEpistemicClaimSpec(
                model_or_report_id="pdm-cwru-bearing-critical",
                evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
                claimed_scope=PdmClaimScope.LAB_BENCHMARK_DIAGNOSTIC,
                domain_criticality=PdmDomainCriticality.CRITICAL_INFRASTRUCTURE,
                benchmark_name="CWRU-Bearing",
            )
        )

    # 3. Simulação sintética e piloto curto também não podem reivindicar domínio crítico
    for source in (
        PdmEvidenceSourceKind.SYNTHETIC_SIMULATION,
        PdmEvidenceSourceKind.SHORT_TERM_PILOT,
    ):
        with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
            enforce_pdm_epistemic_boundary(
                model_or_report_id=f"pdm-overclaim-{source.value}",
                evidence_source=source,
                claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_PRODUCTION_DEPLOYMENT,
                domain_criticality=PdmDomainCriticality.CRITICAL_INFRASTRUCTURE,
            )


def test_pdm_separates_lab_benchmarks_from_operational_kpis_and_xai_causality() -> None:
    """Benchmarks, simulações e XAI post-hoc não podem reivindicar KPIs operacionais nem causa raiz causal."""
    # Benchmark laboratorial tentando alegar ganho de OEE/MTBF/parada não planejada falha fail-closed
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-femto-kpi-overclaim",
            evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
            claimed_scope=PdmClaimScope.OPERATIONAL_KPI_IMPACT,
            operational_kpis=(
                PdmOperationalKpiKind.OEE,
                PdmOperationalKpiKind.UNPLANNED_DOWNTIME_RATE,
            ),
            benchmark_name="FEMTO-PRONOSTIA",
        )

    # Anexar KPI operacional a um diagnóstico de benchmark também falha fail-closed
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-lab-hidden-kpi",
            evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_DIAGNOSTIC,
            operational_kpis=(PdmOperationalKpiKind.MTBF,),
        )

    # XAI post-hoc (SHAP/LIME) não pode reivindicar causa raiz causal nem com validação em campo
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-shap-causal-overclaim",
            evidence_source=PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION,
            claimed_scope=PdmClaimScope.XAI_CAUSAL_ROOT_CAUSE,
            domain_criticality=PdmDomainCriticality.STANDARD_INDUSTRIAL,
            xai_method=PdmXaiMethodKind.POST_HOC_ATTRIBUTION,
            field_validation=_valid_longitudinal_field_evidence(),
        )

    # XAI correlacional sem método declarado falha fail-closed
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-xai-missing-method",
            evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
            claimed_scope=PdmClaimScope.XAI_CORRELATIONAL_EXPLANATION,
            xai_method=PdmXaiMethodKind.NONE,
        )

    # CAUSAL_FIELD_VERIFIED incompatível com fonte laboratorial/sintética
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-lab-causal-xai-spoof",
            evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
            claimed_scope=PdmClaimScope.XAI_CORRELATIONAL_EXPLANATION,
            xai_method=PdmXaiMethodKind.CAUSAL_FIELD_VERIFIED,
        )


def test_pdm_origin_anti_spoofing_and_longitudinal_field_thresholds() -> None:
    """Anti-spoofing de DataOrigin e critérios mínimos de validação longitudinal em campo."""
    # Benchmark disfarçado de SENSOR é bloqueado
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-spoof-lab-sensor",
            evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_DIAGNOSTIC,
            data_origin=DataOrigin.SENSOR,
        )

    # Simulação sintética disfarçada de benchmark real ou sensor é bloqueada
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-spoof-synth-lab",
            evidence_source=PdmEvidenceSourceKind.SYNTHETIC_SIMULATION,
            claimed_scope=PdmClaimScope.LAB_BENCHMARK_DIAGNOSTIC,
            data_origin=DataOrigin.SIMULATION,
        )

    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-spoof-synth-sensor",
            evidence_source=PdmEvidenceSourceKind.SYNTHETIC_SIMULATION,
            claimed_scope=PdmClaimScope.SYNTHETIC_FAULT_STRESS_TEST,
            data_origin=DataOrigin.SENSOR,
        )

    # Validação longitudinal sem metadados, sem log verificado ou com janela insuficiente falha
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-field-missing-evidence",
            evidence_source=PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_KPI_IMPACT,
            operational_kpis=(PdmOperationalKpiKind.MTTR,),
        )

    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-field-unverified-log",
            evidence_source=PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_KPI_IMPACT,
            operational_kpis=(PdmOperationalKpiKind.MTTR,),
            field_validation=_valid_longitudinal_field_evidence(
                independent_maintenance_log_verified=False
            ),
        )

    # Domínio crítico exige >= 180 dias, >= 3 ciclos de falha e coorte >= 2
    with pytest.raises(PdmEpistemicBoundaryError, match="FAIL_CLOSED:"):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-critical-short-window",
            evidence_source=PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_PRODUCTION_DEPLOYMENT,
            domain_criticality=PdmDomainCriticality.CRITICAL_INFRASTRUCTURE,
            field_validation=_valid_longitudinal_field_evidence(
                asset_cohort_size=1,
                longitudinal_duration_days=120,
                observed_failure_cycles=2,
            ),
        )

    # Digest SHA-256 inválido ou mistura ambígua de `claim` + kwargs falha como schema error
    with pytest.raises(PrestoSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            model_or_report_id="pdm-bad-digest",
            evidence_source=PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION,
            claimed_scope=PdmClaimScope.OPERATIONAL_KPI_IMPACT,
            operational_kpis=(PdmOperationalKpiKind.OEE,),
            field_validation=PdmFieldValidationEvidence(
                asset_cohort_size=2,
                longitudinal_duration_days=120,
                observed_failure_cycles=2,
                field_evidence_digest_sha256="not-a-sha256",
                independent_maintenance_log_verified=True,
            ),
        )

    with pytest.raises(PrestoSchemaValidationError):
        enforce_pdm_epistemic_boundary(
            PdmEpistemicClaimSpec(
                model_or_report_id="pdm-ambiguous",
                evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
                claimed_scope=PdmClaimScope.LAB_BENCHMARK_DIAGNOSTIC,
            ),
            benchmark_name="NASA-C-MAPSS",
        )


def test_pdm_allows_scoped_lab_xai_and_verified_longitudinal_field_claims() -> None:
    """Escopos bem delimitados em laboratório, XAI correlacional e campo longitudinal são aceitos."""
    lab_diag = enforce_pdm_epistemic_boundary(
        model_or_report_id="pdm-cmapss-diag-ok",
        evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
        claimed_scope=PdmClaimScope.LAB_BENCHMARK_DIAGNOSTIC,
        benchmark_name="NASA-C-MAPSS-FD001",
    )
    assert lab_diag.contract_version == PDM_CONTRACT_VERSION
    assert lab_diag.allowed is True
    assert lab_diag.longitudinal_field_verified is False
    assert lab_diag.data_origin is DataOrigin.DERIVED
    assert len(lab_diag.assessment_digest_sha256) == 64

    xai_corr = enforce_pdm_epistemic_boundary(
        model_or_report_id="pdm-shap-corr-ok",
        evidence_source=PdmEvidenceSourceKind.LAB_BENCHMARK,
        claimed_scope=PdmClaimScope.XAI_CORRELATIONAL_EXPLANATION,
        xai_method=PdmXaiMethodKind.POST_HOC_ATTRIBUTION,
        benchmark_name="CWRU-Bearing",
    )
    assert xai_corr.allowed is True
    assert xai_corr.xai_method is PdmXaiMethodKind.POST_HOC_ATTRIBUTION

    field_kpi = enforce_pdm_epistemic_boundary(
        model_or_report_id="pdm-plant-a-kpi-ok",
        evidence_source=PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION,
        claimed_scope=PdmClaimScope.OPERATIONAL_KPI_IMPACT,
        domain_criticality=PdmDomainCriticality.STANDARD_INDUSTRIAL,
        operational_kpis=(
            PdmOperationalKpiKind.MTBF,
            PdmOperationalKpiKind.OEE,
            PdmOperationalKpiKind.MTBF,
        ),
        field_validation=_valid_longitudinal_field_evidence(
            asset_cohort_size=3,
            longitudinal_duration_days=120,
            observed_failure_cycles=2,
        ),
    )
    assert field_kpi.allowed is True
    assert field_kpi.longitudinal_field_verified is True
    assert field_kpi.operational_kpis == (PdmOperationalKpiKind.MTBF, PdmOperationalKpiKind.OEE)

    field_critical = enforce_pdm_epistemic_boundary(
        PdmEpistemicClaimSpec(
            model_or_report_id="pdm-turbine-critical-ok",
            evidence_source=PdmEvidenceSourceKind.LONGITUDINAL_FIELD_VALIDATION,
            claimed_scope=PdmClaimScope.CRITICAL_DOMAIN_PRODUCTION_DEPLOYMENT,
            domain_criticality=PdmDomainCriticality.CRITICAL_INFRASTRUCTURE,
            operational_kpis=(
                PdmOperationalKpiKind.UNPLANNED_DOWNTIME_RATE,
                PdmOperationalKpiKind.FALSE_ALARM_RATE,
            ),
            xai_method=PdmXaiMethodKind.CAUSAL_FIELD_VERIFIED,
            field_validation=_valid_longitudinal_field_evidence(
                asset_cohort_size=6,
                longitudinal_duration_days=365,
                observed_failure_cycles=7,
            ),
        )
    )
    assert field_critical.allowed is True
    assert field_critical.longitudinal_field_verified is True
    assert field_critical.data_origin is DataOrigin.SENSOR
    assert field_critical.xai_method is PdmXaiMethodKind.CAUSAL_FIELD_VERIFIED
