"""Testes consumidores fail-closed do Eixo 4 (Protocolo Anti-Inflação de Métrica & Comparabilidade Justa)."""

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest
from reality_compiler.ir_contracts import EpistemicLaunderingError, RealityCompilerError
from reality_compiler.metric_comparability_contract import (
    AXIS_4_REFERENCE,
    METRIC_COMPARABILITY_CONTRACT_VERSION,
    AlarmReliabilitySpec,
    BenchmarkComparabilityError,
    BenchmarkRuntimeSpec,
    ComparabilityAuditReceipt,
    ComparabilityControlId,
    ComputeReportingMode,
    DomainBarrierSplitSpec,
    DomainGeneralizationClaim,
    EvaluationGranularity,
    GranularityHoldoutSpec,
    GroundTruthReferenceType,
    MetricComparabilityAuditor,
    MetricComparabilityAuditorProtocol,
    MetricInflationError,
    SubgroupConfusionSpec,
    SyncSubsetGroundTruthSpec,
    audit_metric_comparability_suite,
    parse_alarm_reliability_spec,
    parse_benchmark_runtime_spec,
    parse_domain_barrier_split_spec,
    parse_granularity_holdout_spec,
    parse_subgroup_confusion_spec,
    parse_sync_subset_ground_truth_spec,
)


def _valid_granularity_spec() -> GranularityHoldoutSpec:
    return GranularityHoldoutSpec(
        evaluation_id="eval-7718-ok",
        baseline_granularity=EvaluationGranularity.WHOLE_FRAMES,
        candidate_granularity=EvaluationGranularity.WHOLE_FRAMES,
        spatial_parity_verified=True,
        same_location_temporal_holdout=True,
        baseline_score=0.81,
        candidate_score=0.86,
    )


def _valid_domain_split_spec() -> DomainBarrierSplitSpec:
    return DomainBarrierSplitSpec(
        evaluation_id="eval-7733-7734-ok",
        generalization_claim=DomainGeneralizationClaim.COMPOSITE_DOMAIN_TRANSFER,
        domain_barriers=("sensor_vendor_shift", "seasonal_weather_shift"),
        composite_domain_barrier=True,
        purged_block_split=True,
        identifier_leakage_checked=True,
        purge_gap_samples=64,
    )


def _valid_alarm_spec() -> AlarmReliabilitySpec:
    return AlarmReliabilitySpec(
        evaluation_id="eval-7729-ok",
        f1_score=0.91,
        false_alarms_per_hour=0.25,
        gating_enabled=True,
        baseline_false_alarms_per_hour=0.40,
        max_false_alarms_per_hour=0.50,
    )


def _valid_sync_gt_spec(
    *,
    reference_type: GroundTruthReferenceType = GroundTruthReferenceType.INDEPENDENT_GROUND_TRUTH,
    claims_independent_ground_truth: bool = True,
) -> SyncSubsetGroundTruthSpec:
    return SyncSubsetGroundTruthSpec(
        evaluation_id="eval-7444-ok",
        baseline_evaluated_subset_hash="sha256:4a7f2b9c8d1e0f3a",
        candidate_evaluated_subset_hash="sha256:4a7f2b9c8d1e0f3a",
        baseline_sync_drop_rate=0.015,
        candidate_sync_drop_rate=0.015,
        ground_truth_reference_type=reference_type,
        claims_independent_ground_truth=claims_independent_ground_truth,
        direct_ranking_claimed=True,
    )


def _valid_benchmark_runtime_spec() -> BenchmarkRuntimeSpec:
    return BenchmarkRuntimeSpec(
        evaluation_id="eval-app16042024-ok",
        baseline_epochs=100,
        candidate_epochs=100,
        baseline_augmentations=("random_crop", "color_jitter"),
        candidate_augmentations=("color_jitter", "random_crop"),
        baseline_distillation="none",
        candidate_distillation="none",
        baseline_hardware_profile="nvidia-a100-80gb-fp16",
        candidate_hardware_profile="nvidia-a100-80gb-fp16",
        compute_reporting_mode=ComputeReportingMode.WALL_CLOCK_PROFILE,
        wall_clock_latency_ms=12.4,
        throughput_items_per_sec=320.0,
        peak_memory_mb=4096.0,
        direct_table_ranking_claimed=True,
    )


def _valid_subgroup_confusion_spec() -> SubgroupConfusionSpec:
    return SubgroupConfusionSpec(
        evaluation_id="eval-s25123762-ok",
        subgroup_metrics={
            "age_18_39": {"recall": 0.89, "precision": 0.86},
            "age_65_plus": {"recall": 0.84, "precision": 0.82},
        },
        minority_class_name="rare_arrhythmia",
        minority_class_confusion_matrix={"tp": 42, "fp": 5, "tn": 930, "fn": 8},
    )


def test_metric_comparability_blocks_all_six_inflation_vectors() -> None:
    """Teste consumidor obrigatório: bloqueia os 6 vetores de inflação do Eixo 4 e aprova pacote válido."""
    assert issubclass(MetricInflationError, EpistemicLaunderingError)
    assert issubclass(BenchmarkComparabilityError, RealityCompilerError)

    auditor = MetricComparabilityAuditor()
    assert isinstance(auditor, MetricComparabilityAuditorProtocol)

    # Vetor 1 (7718): tiles vs. whole_frames sem paridade espacial e ausência de holdout temporal
    with pytest.raises(MetricInflationError, match="spatial_parity_verified"):
        auditor.audit_granularity_holdout(
            GranularityHoldoutSpec(
                evaluation_id="v1-tiles-vs-frames",
                baseline_granularity=EvaluationGranularity.WHOLE_FRAMES,
                candidate_granularity=EvaluationGranularity.TILES,
                spatial_parity_verified=False,
                same_location_temporal_holdout=True,
                baseline_score=0.78,
                candidate_score=0.94,
            )
        )
    with pytest.raises(MetricInflationError, match="same_location_temporal_holdout"):
        auditor.audit_granularity_holdout(
            GranularityHoldoutSpec(
                evaluation_id="v1-no-temporal-holdout",
                baseline_granularity=EvaluationGranularity.TILES,
                candidate_granularity=EvaluationGranularity.TILES,
                spatial_parity_verified=True,
                same_location_temporal_holdout=False,
                baseline_score=0.80,
                candidate_score=0.85,
            )
        )

    # Vetor 2 (7733/7734): zero_shot sob barreiras compostas + split sem purga / sem checagem de vazamento
    with pytest.raises(MetricInflationError, match="zero_shot"):
        auditor.audit_domain_barrier_split(
            DomainBarrierSplitSpec(
                evaluation_id="v2-zero-shot-composite",
                generalization_claim=DomainGeneralizationClaim.ZERO_SHOT,
                domain_barriers=("camera_optics_shift", "night_rain_shift"),
                composite_domain_barrier=True,
                purged_block_split=True,
                identifier_leakage_checked=True,
            )
        )
    with pytest.raises(MetricInflationError, match="purged_block_split"):
        auditor.audit_domain_barrier_split(
            DomainBarrierSplitSpec(
                evaluation_id="v2-unpurged-split",
                generalization_claim=DomainGeneralizationClaim.DOMAIN_ADAPTED,
                domain_barriers=("sensor_shift",),
                composite_domain_barrier=False,
                purged_block_split=False,
                identifier_leakage_checked=True,
            )
        )
    with pytest.raises(MetricInflationError, match="identifier_leakage_checked"):
        auditor.audit_domain_barrier_split(
            DomainBarrierSplitSpec(
                evaluation_id="v2-unchecked-id-leakage",
                generalization_claim=DomainGeneralizationClaim.DOMAIN_ADAPTED,
                domain_barriers=("sensor_shift",),
                composite_domain_barrier=False,
                purged_block_split=True,
                identifier_leakage_checked=False,
            )
        )

    # Vetor 3 (7729): F1 sem false_alarms_per_hour e remoção de gating inflando falsos alarmes
    with pytest.raises(MetricInflationError, match="false_alarms_per_hour"):
        auditor.audit_alarm_reliability(
            AlarmReliabilitySpec(
                evaluation_id="v3-f1-only",
                f1_score=0.95,
                false_alarms_per_hour=None,
                gating_enabled=True,
            )
        )
    with pytest.raises(MetricInflationError, match="gating"):
        auditor.audit_alarm_reliability(
            AlarmReliabilitySpec(
                evaluation_id="v3-gating-removed-inflation",
                f1_score=0.96,
                false_alarms_per_hour=2.4,
                gating_enabled=False,
                baseline_false_alarms_per_hour=0.3,
            )
        )

    # Vetor 4 (7444 §5.3.1/§5.2): subset hash / sync_drop_rate divergentes e SHARED_MAP_ODOMETRY_AGREEMENT
    with pytest.raises(BenchmarkComparabilityError, match="evaluated_subset_hash"):
        auditor.audit_sync_subset_ground_truth(
            SyncSubsetGroundTruthSpec(
                evaluation_id="v4-subset-mismatch",
                baseline_evaluated_subset_hash="sha256:aaaa",
                candidate_evaluated_subset_hash="sha256:bbbb",
                baseline_sync_drop_rate=0.02,
                candidate_sync_drop_rate=0.02,
                ground_truth_reference_type=GroundTruthReferenceType.INDEPENDENT_GROUND_TRUTH,
            )
        )
    with pytest.raises(BenchmarkComparabilityError, match="sync_drop_rate"):
        auditor.audit_sync_subset_ground_truth(
            SyncSubsetGroundTruthSpec(
                evaluation_id="v4-sync-drop-mismatch",
                baseline_evaluated_subset_hash="sha256:aaaa",
                candidate_evaluated_subset_hash="sha256:aaaa",
                baseline_sync_drop_rate=0.02,
                candidate_sync_drop_rate=0.18,
                ground_truth_reference_type=GroundTruthReferenceType.INDEPENDENT_GROUND_TRUTH,
            )
        )
    with pytest.raises(MetricInflationError, match="SHARED_MAP_ODOMETRY_AGREEMENT"):
        auditor.audit_sync_subset_ground_truth(
            SyncSubsetGroundTruthSpec(
                evaluation_id="v4-shared-map-laundering",
                baseline_evaluated_subset_hash="sha256:aaaa",
                candidate_evaluated_subset_hash="sha256:aaaa",
                baseline_sync_drop_rate=0.02,
                candidate_sync_drop_rate=0.02,
                ground_truth_reference_type=GroundTruthReferenceType.SHARED_MAP_ODOMETRY_AGREEMENT,
                claims_independent_ground_truth=True,
            )
        )

    # Vetor 5 (app16042024): ranking entre tabelas sem paridade + flops_only sem wall-clock real
    with pytest.raises(BenchmarkComparabilityError, match="epochs"):
        auditor.audit_benchmark_runtime(
            BenchmarkRuntimeSpec(
                evaluation_id="v5-table-parity-mismatch",
                baseline_epochs=100,
                candidate_epochs=300,
                baseline_augmentations=("random_crop",),
                candidate_augmentations=("random_crop",),
                baseline_distillation="none",
                candidate_distillation="none",
                baseline_hardware_profile="a100-80gb",
                candidate_hardware_profile="a100-80gb",
                compute_reporting_mode=ComputeReportingMode.WALL_CLOCK_PROFILE,
                wall_clock_latency_ms=10.0,
                throughput_items_per_sec=400.0,
                peak_memory_mb=3000.0,
            )
        )
    with pytest.raises(MetricInflationError, match="flops_only"):
        auditor.audit_benchmark_runtime(
            BenchmarkRuntimeSpec(
                evaluation_id="v5-flops-only",
                baseline_epochs=100,
                candidate_epochs=100,
                baseline_augmentations=("random_crop",),
                candidate_augmentations=("random_crop",),
                baseline_distillation="none",
                candidate_distillation="none",
                baseline_hardware_profile="a100-80gb",
                candidate_hardware_profile="a100-80gb",
                compute_reporting_mode=ComputeReportingMode.FLOPS_ONLY,
                wall_clock_latency_ms=None,
                throughput_items_per_sec=None,
                peak_memory_mb=None,
            )
        )

    # Vetor 6 (s25123762): subgroup_metrics vazio e matriz de confusão de classe minoritária não auditável
    with pytest.raises(MetricInflationError, match="subgroup_metrics"):
        auditor.audit_subgroup_confusion(
            SubgroupConfusionSpec(
                evaluation_id="v6-empty-subgroups",
                subgroup_metrics={},
                minority_class_name="rare_defect",
                minority_class_confusion_matrix={"tp": 10, "fp": 1, "tn": 100, "fn": 2},
            )
        )
    with pytest.raises(MetricInflationError, match="matriz de confusão"):
        auditor.audit_subgroup_confusion(
            SubgroupConfusionSpec(
                evaluation_id="v6-incomplete-confusion",
                subgroup_metrics={"group_a": {"recall": 0.9}},
                minority_class_name="rare_defect",
                minority_class_confusion_matrix={"tp": 10, "fp": 1},
            )
        )
    with pytest.raises(MetricInflationError, match="suporte positivo"):
        auditor.audit_subgroup_confusion(
            SubgroupConfusionSpec(
                evaluation_id="v6-zero-minority-support",
                subgroup_metrics={"group_a": {"recall": 0.9}},
                minority_class_name="rare_defect",
                minority_class_confusion_matrix={"tp": 0, "fp": 0, "tn": 500, "fn": 0},
            )
        )

    # Caminho feliz completo: os 6 controles aprovados com recibos imutáveis
    receipts = audit_metric_comparability_suite(
        granularity=_valid_granularity_spec(),
        domain_split=_valid_domain_split_spec(),
        alarm_reliability=_valid_alarm_spec(),
        sync_ground_truth=_valid_sync_gt_spec(),
        benchmark_runtime=_valid_benchmark_runtime_spec(),
        subgroup_confusion=_valid_subgroup_confusion_spec(),
        auditor=auditor,
    )
    assert len(receipts) == 6
    assert all(isinstance(r, ComparabilityAuditReceipt) and r.allowed is True for r in receipts)
    assert [r.control_id for r in receipts] == [
        ComparabilityControlId.GRANULARITY_HOLDOUT_7718,
        ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734,
        ComparabilityControlId.ALARM_RELIABILITY_7729,
        ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444,
        ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024,
        ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
    ]
    assert all(r.contract_version == METRIC_COMPARABILITY_CONTRACT_VERSION for r in receipts)
    assert all(r.reference_standard == AXIS_4_REFERENCE for r in receipts)


def test_no_production_asserts_in_metric_comparability_contract() -> None:
    """Inspeção AST confirma zero nós `ast.Assert` no módulo de produção (seguro sob `python -O`)."""
    module_path = Path(__file__).resolve().parent.parent / "metric_comparability_contract.py"
    tree = ast.parse(module_path.read_text(encoding="utf-8"))
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == []


def test_sync_ground_truth_distinguishes_shared_map_from_independent_ground_truth() -> None:
    """SHARED_MAP_ODOMETRY_AGREEMENT é permitido apenas quando rotulado honestamente, nunca como verdade independente."""
    auditor = MetricComparabilityAuditor()
    shared_receipt = auditor.audit_sync_subset_ground_truth(
        _valid_sync_gt_spec(
            reference_type=GroundTruthReferenceType.SHARED_MAP_ODOMETRY_AGREEMENT,
            claims_independent_ground_truth=False,
        )
    )
    assert shared_receipt.allowed is True
    assert (
        shared_receipt.ground_truth_reference_type
        is GroundTruthReferenceType.SHARED_MAP_ODOMETRY_AGREEMENT
    )

    independent_receipt = auditor.audit_sync_subset_ground_truth(
        _valid_sync_gt_spec(
            reference_type=GroundTruthReferenceType.INDEPENDENT_GROUND_TRUTH,
            claims_independent_ground_truth=True,
        )
    )
    assert independent_receipt.allowed is True
    assert (
        independent_receipt.ground_truth_reference_type
        is GroundTruthReferenceType.INDEPENDENT_GROUND_TRUTH
    )


@pytest.mark.parametrize(
    ("overrides", "expected_field"),
    [
        ({"candidate_augmentations": ("random_crop", "mixup")}, "augmentations"),
        ({"candidate_distillation": "teacher_vit_large"}, "distillation"),
        ({"candidate_hardware_profile": "nvidia-h100-80gb-fp8"}, "hardware_profile"),
    ],
)
def test_benchmark_runtime_blocks_each_table_parity_mismatch(
    overrides: dict[str, object],
    expected_field: str,
) -> None:
    """Controle 5 bloqueia divergência em augmentations, distillation ou hardware_profile."""
    base = _valid_benchmark_runtime_spec()
    payload = {
        "evaluation_id": base.evaluation_id,
        "baseline_epochs": base.baseline_epochs,
        "candidate_epochs": base.candidate_epochs,
        "baseline_augmentations": base.baseline_augmentations,
        "candidate_augmentations": base.candidate_augmentations,
        "baseline_distillation": base.baseline_distillation,
        "candidate_distillation": base.candidate_distillation,
        "baseline_hardware_profile": base.baseline_hardware_profile,
        "candidate_hardware_profile": base.candidate_hardware_profile,
        "compute_reporting_mode": base.compute_reporting_mode,
        "wall_clock_latency_ms": base.wall_clock_latency_ms,
        "throughput_items_per_sec": base.throughput_items_per_sec,
        "peak_memory_mb": base.peak_memory_mb,
        "direct_table_ranking_claimed": True,
    }
    payload.update(overrides)
    spec = parse_benchmark_runtime_spec(payload)
    auditor = MetricComparabilityAuditor()
    with pytest.raises(BenchmarkComparabilityError, match=expected_field):
        auditor.audit_benchmark_runtime(spec)


@pytest.mark.parametrize("bad_number", [float("nan"), float("inf"), float("-inf"), True, False])
def test_rejects_nan_inf_and_bool_disguised_as_number_or_int(bad_number: object) -> None:
    """Rejeita NaN, Infinity, -Infinity e bool disfarçado de int/float em todos os controles."""
    auditor = MetricComparabilityAuditor()

    with pytest.raises(BenchmarkComparabilityError):
        auditor.audit_granularity_holdout(
            GranularityHoldoutSpec(
                evaluation_id="bad-num-1",
                baseline_granularity=EvaluationGranularity.TILES,
                candidate_granularity=EvaluationGranularity.TILES,
                spatial_parity_verified=True,
                same_location_temporal_holdout=True,
                baseline_score=bad_number,  # type: ignore[arg-type]
                candidate_score=0.8,
            )
        )

    with pytest.raises(BenchmarkComparabilityError):
        auditor.audit_alarm_reliability(
            AlarmReliabilitySpec(
                evaluation_id="bad-num-3",
                f1_score=0.9,
                false_alarms_per_hour=bad_number,  # type: ignore[arg-type]
                gating_enabled=True,
            )
        )

    with pytest.raises(BenchmarkComparabilityError):
        auditor.audit_benchmark_runtime(
            BenchmarkRuntimeSpec(
                evaluation_id="bad-num-5",
                baseline_epochs=True,  # type: ignore[arg-type]
                candidate_epochs=100,
                baseline_augmentations=("crop",),
                candidate_augmentations=("crop",),
                baseline_distillation="none",
                candidate_distillation="none",
                baseline_hardware_profile="a100",
                candidate_hardware_profile="a100",
                compute_reporting_mode=ComputeReportingMode.WALL_CLOCK_PROFILE,
                wall_clock_latency_ms=10.0,
                throughput_items_per_sec=100.0,
                peak_memory_mb=1024.0,
            )
        )

    with pytest.raises(BenchmarkComparabilityError):
        auditor.audit_subgroup_confusion(
            SubgroupConfusionSpec(
                evaluation_id="bad-num-6",
                subgroup_metrics={"g1": {"recall": 0.85}},
                minority_class_name="rare",
                minority_class_confusion_matrix={
                    "tp": True,  # type: ignore[dict-item]
                    "fp": 1,
                    "tn": 10,
                    "fn": 1,
                },
            )
        )


def test_strict_parsers_reject_extra_keys_and_dataclasses_are_frozen() -> None:
    """Parsers rejeitam chaves extras (`additionalProperties: false`) e dataclasses são imutáveis."""
    with pytest.raises(BenchmarkComparabilityError, match="chaves extras"):
        parse_granularity_holdout_spec(
            {
                "evaluation_id": "extra-1",
                "baseline_granularity": "tiles",
                "candidate_granularity": "tiles",
                "spatial_parity_verified": True,
                "same_location_temporal_holdout": True,
                "baseline_score": 0.8,
                "candidate_score": 0.85,
                "unexpected_key": 123,
            }
        )

    with pytest.raises(BenchmarkComparabilityError, match="chaves extras"):
        parse_domain_barrier_split_spec(
            {
                "evaluation_id": "extra-2",
                "generalization_claim": "domain_adapted",
                "domain_barriers": ["sensor"],
                "composite_domain_barrier": False,
                "purged_block_split": True,
                "identifier_leakage_checked": True,
                "rogue_flag": True,
            }
        )

    with pytest.raises(BenchmarkComparabilityError, match="chaves extras"):
        parse_alarm_reliability_spec(
            {
                "evaluation_id": "extra-3",
                "f1_score": 0.9,
                "false_alarms_per_hour": 0.1,
                "gating_enabled": True,
                "extra": "nope",
            }
        )

    with pytest.raises(BenchmarkComparabilityError, match="chaves extras"):
        parse_sync_subset_ground_truth_spec(
            {
                "evaluation_id": "extra-4",
                "baseline_evaluated_subset_hash": "sha256:1",
                "candidate_evaluated_subset_hash": "sha256:1",
                "baseline_sync_drop_rate": 0.0,
                "candidate_sync_drop_rate": 0.0,
                "ground_truth_reference_type": "INDEPENDENT_GROUND_TRUTH",
                "extra_metric": 0.5,
            }
        )

    with pytest.raises(BenchmarkComparabilityError, match="chaves extras"):
        parse_benchmark_runtime_spec(
            {
                "evaluation_id": "extra-5",
                "baseline_epochs": 10,
                "candidate_epochs": 10,
                "baseline_augmentations": [],
                "candidate_augmentations": [],
                "baseline_distillation": "none",
                "candidate_distillation": "none",
                "baseline_hardware_profile": "gpu",
                "candidate_hardware_profile": "gpu",
                "compute_reporting_mode": "wall_clock_profile",
                "wall_clock_latency_ms": 5.0,
                "throughput_items_per_sec": 200.0,
                "peak_memory_mb": 512.0,
                "hidden_extra": "blocked",
            }
        )

    with pytest.raises(BenchmarkComparabilityError, match="chaves extras"):
        parse_subgroup_confusion_spec(
            {
                "evaluation_id": "extra-6",
                "subgroup_metrics": {"g1": {"recall": 0.9}},
                "minority_class_name": "rare",
                "minority_class_confusion_matrix": {
                    "tp": 5,
                    "fp": 1,
                    "tn": 50,
                    "fn": 1,
                    "extra_cell": 0,
                },
            }
        )

    spec = _valid_granularity_spec()
    with pytest.raises(FrozenInstanceError):
        spec.same_location_temporal_holdout = False  # type: ignore[misc]
