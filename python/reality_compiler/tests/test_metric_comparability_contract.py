"""Testes consumidores fail-closed do Eixo 4 (Protocolo Anti-Inflação de Métrica & Comparabilidade Justa)."""

from __future__ import annotations

import ast
from dataclasses import FrozenInstanceError, replace
from pathlib import Path

import pytest
import reality_compiler.metric_comparability_contract as mcc_module
from reality_compiler.ir_contracts import EpistemicLaunderingError, RealityCompilerError
from reality_compiler.metric_comparability_contract import (
    AXIS4_CONTROL_COUNT,
    CANONICAL_AXIS4_CONTROLS,
    GRANULAR_TO_CANONICAL_CONTROL_MAP,
    METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION,
    REASON_C1_FLOPS_ONLY,
    REASON_C1_WALL_CLOCK_REGRESSION,
    REASON_C2_EFFECTIVE_BATCH_MISMATCH,
    REASON_C2_SYNC_DROP,
    REASON_C2_SYNC_REGIME_MISMATCH,
    REASON_C3_GEOMETRY_MISMATCH,
    REASON_C3_HARDWARE_MISMATCH,
    REASON_C3_PRECISION_MISMATCH,
    REASON_C4_AGGREGATION_MISMATCH,
    REASON_C4_DATASET_OR_SPLIT_MISMATCH,
    REASON_C4_HARNESS_MISMATCH,
    REASON_C4_METRIC_NAME_MISMATCH,
    REASON_C4_THRESHOLD_MISMATCH,
    REASON_C5_INSUFFICIENT_SAMPLES,
    REASON_C5_INSUFFICIENT_SEEDS,
    REASON_C5_INVALID_UNCERTAINTY,
    REASON_C5_UNMATCHED_SEEDS,
    REASON_C6_DISPARITY_GAP_EXCEEDED,
    REASON_C6_INSUFFICIENT_SUPPORT,
    REASON_C6_MINORITY_REGRESSION,
    REASON_C6_MISSING_STRATIFICATION,
    REASON_C6_UNMATCHED_STRATA,
    REASON_C6_WORST_GROUP_FLOOR,
    REASON_LIT_ALARM_RELIABILITY_7729,
    REASON_LIT_BENCHMARK_RUNTIME_APP16042024,
    REASON_LIT_DOMAIN_BARRIER_SPLIT_7733_7734,
    REASON_LIT_GRANULARITY_HOLDOUT_7718,
    REASON_LIT_SUBGROUP_CONFUSION_S25123762,
    REASON_LIT_SYNC_SUBSET_GROUND_TRUTH_7444,
    RUN_COMPARABILITY_CONTRACT_VERSION,
    AlarmReliabilitySpec,
    BenchmarkComparabilityError,
    BenchmarkRuntimeSpec,
    ComparabilityControlId,
    ComparabilityPolicy,
    ComputeReportingMode,
    ComputeTelemetryProfile,
    DefaultMetricComparabilityAuditor,
    DomainBarrierSplitSpec,
    DomainGeneralizationClaim,
    EvaluationGranularity,
    EvaluationProtocolProfile,
    GranularityHoldoutSpec,
    GroundTruthReferenceType,
    LiteratureControlsBundle,
    MetricAggregationMode,
    MetricComparabilityAuditor,
    MetricComparabilityAuditorProtocol,
    MetricComparabilityError,
    MetricComparabilityReceipt,
    MetricComparabilityReceiptProtocol,
    MetricIncomparabilityOverclaimError,
    MetricInflationError,
    RunComparabilityAuditorProtocol,
    RunComparabilityProfile,
    SubgroupConfusionSpec,
    SubgroupStratumMetric,
    SyncRegime,
    SyncSubsetGroundTruthSpec,
    audit_metric_comparability,
    audit_metric_comparability_payload,
    audit_metric_comparability_suite,
    enforce_metric_comparability,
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

    # Caminho feliz completo: os 6 adaptadores granulares emitem o recibo SSOT MetricComparabilityReceipt (JCS)
    assert not hasattr(mcc_module, "ComparabilityAuditReceipt")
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
    expected_control_ids = (
        ComparabilityControlId.GRANULARITY_HOLDOUT_7718,
        ComparabilityControlId.DOMAIN_BARRIER_SPLIT_7733_7734,
        ComparabilityControlId.ALARM_RELIABILITY_7729,
        ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444,
        ComparabilityControlId.BENCHMARK_RUNTIME_APP16042024,
        ComparabilityControlId.SUBGROUP_CONFUSION_S25123762,
    )
    for receipt, expected_ctrl in zip(receipts, expected_control_ids, strict=True):
        assert isinstance(receipt, MetricComparabilityReceipt)
        assert isinstance(receipt, MetricComparabilityReceiptProtocol)
        assert receipt.passed is True
        assert receipt.reasons == ()
        assert receipt.schema_version == METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION
        assert receipt.controls_evaluated == CANONICAL_AXIS4_CONTROLS
        assert len(receipt.receipt_digest) == 64
        assert receipt.receipt_digest == receipt.compute_receipt_digest()
        assert receipt.verify_fail_closed() is receipt
        mapped_ctrl = GRANULAR_TO_CANONICAL_CONTROL_MAP[expected_ctrl]
        finding_by_ctrl = {f.control_id: f for f in receipt.findings}
        assert f"[{expected_ctrl.value}]" in finding_by_ctrl[mapped_ctrl].detail

    # Adulteração de digest em recibo emitido por adaptador granular falha fechado
    tampered_granular = replace(receipts[0], receipt_digest="0" * 64)
    with pytest.raises(MetricComparabilityError):
        tampered_granular.verify_fail_closed()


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
    assert isinstance(shared_receipt, MetricComparabilityReceipt)
    assert shared_receipt.passed is True
    assert shared_receipt.schema_version == METRIC_COMPARABILITY_RECEIPT_SCHEMA_VERSION
    shared_c2 = next(
        f
        for f in shared_receipt.findings
        if f.control_id
        is GRANULAR_TO_CANONICAL_CONTROL_MAP[ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444]
    )
    assert GroundTruthReferenceType.SHARED_MAP_ODOMETRY_AGREEMENT.value in shared_c2.detail

    independent_receipt = auditor.audit_sync_subset_ground_truth(
        _valid_sync_gt_spec(
            reference_type=GroundTruthReferenceType.INDEPENDENT_GROUND_TRUTH,
            claims_independent_ground_truth=True,
        )
    )
    assert isinstance(independent_receipt, MetricComparabilityReceipt)
    assert independent_receipt.passed is True
    independent_c2 = next(
        f
        for f in independent_receipt.findings
        if f.control_id
        is GRANULAR_TO_CANONICAL_CONTROL_MAP[ComparabilityControlId.SYNC_SUBSET_GROUND_TRUTH_7444]
    )
    assert GroundTruthReferenceType.INDEPENDENT_GROUND_TRUTH.value in independent_c2.detail
    assert shared_receipt.receipt_digest != independent_receipt.receipt_digest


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


# ---------------------------------------------------------------------------
# Testes consumidores Run-vs-Run & Recibo SHA-256 JCS (Eixo 4 — C1..C6)
# ---------------------------------------------------------------------------


def _hex64(ch: str) -> str:
    return ch * 64


def _baseline_profile() -> RunComparabilityProfile:
    return RunComparabilityProfile(
        run_id="baseline-sync-v1",
        compute=ComputeTelemetryProfile(
            theoretical_flops=1.0e15,
            wall_clock_seconds=120.0,
            hardware_profile="A100-80GB-SXM4",
            precision_dtype="bf16",
            batch_size=32,
            sequence_length=2048,
            sync_regime=SyncRegime.SYNCHRONOUS,
            sync_barrier_dropped=False,
            sync_interval_steps=1,
            effective_batch_size=32,
            max_staleness_steps=0,
        ),
        protocol=EvaluationProtocolProfile(
            metric_name="macro_f1",
            aggregation_mode=MetricAggregationMode.MACRO,
            dataset_split="heldout_test",
            dataset_digest_sha256=_hex64("a"),
            harness_digest_sha256=_hex64("b"),
            decision_threshold=0.5,
            seeds=(11, 22, 33),
            eval_sample_count=500,
            point_estimate=0.88,
            ci_lower=0.86,
            ci_upper=0.90,
            higher_is_better=True,
        ),
        subgroup_strata=(
            SubgroupStratumMetric(
                stratum_id="majority_group",
                score=0.90,
                support=350,
                is_minority_or_protected=False,
            ),
            SubgroupStratumMetric(
                stratum_id="minority_class_a",
                score=0.84,
                support=80,
                is_minority_or_protected=True,
            ),
            SubgroupStratumMetric(
                stratum_id="demographic_group_b",
                score=0.83,
                support=70,
                is_minority_or_protected=True,
            ),
        ),
    )


def _valid_candidate_profile() -> RunComparabilityProfile:
    base = _baseline_profile()
    return RunComparabilityProfile(
        run_id="candidate-sync-v2",
        compute=replace(
            base.compute,
            theoretical_flops=9.0e14,
            wall_clock_seconds=108.0,
        ),
        protocol=replace(
            base.protocol,
            point_estimate=0.90,
            ci_lower=0.88,
            ci_upper=0.92,
        ),
        subgroup_strata=(
            SubgroupStratumMetric(
                stratum_id="majority_group",
                score=0.91,
                support=350,
                is_minority_or_protected=False,
            ),
            SubgroupStratumMetric(
                stratum_id="minority_class_a",
                score=0.86,
                support=80,
                is_minority_or_protected=True,
            ),
            SubgroupStratumMetric(
                stratum_id="demographic_group_b",
                score=0.85,
                support=70,
                is_minority_or_protected=True,
            ),
        ),
    )


def test_valid_comparison_passes_all_six_axis4_controls_and_conforms_to_protocols() -> None:
    """Comparação válida satisfaz os 6 controles do Eixo 4 e conformidade de protocolos."""
    auditor = DefaultMetricComparabilityAuditor()
    assert isinstance(auditor, RunComparabilityAuditorProtocol)
    assert issubclass(MetricComparabilityError, RealityCompilerError)
    assert issubclass(MetricIncomparabilityOverclaimError, EpistemicLaunderingError)
    assert RUN_COMPARABILITY_CONTRACT_VERSION == "arkhe.rc.metric-comparability-contract.v1"
    assert len(CANONICAL_AXIS4_CONTROLS) == AXIS4_CONTROL_COUNT == 6

    receipt = enforce_metric_comparability(_baseline_profile(), _valid_candidate_profile())
    assert isinstance(receipt, MetricComparabilityReceiptProtocol)
    with pytest.raises(FrozenInstanceError):
        receipt.passed = False  # type: ignore[misc]
    assert receipt.passed is True
    assert receipt.reasons == ()
    assert len(receipt.findings) == 6
    assert all(f.passed for f in receipt.findings)
    assert len(receipt.receipt_digest) == 64
    assert receipt.receipt_digest == receipt.compute_receipt_digest()

    # Determinismo de digest JCS
    receipt_again = audit_metric_comparability(_baseline_profile(), _valid_candidate_profile())
    assert receipt_again.receipt_digest == receipt.receipt_digest


def test_c1_blocks_flops_only_and_wall_clock_regression_masked_by_flops() -> None:
    """Controle 1 (7718 / wall-clock vs FLOPs 2024): bloqueia FLOPs-only e regressão de wall-clock."""
    base = _baseline_profile()
    cand_flops_only = replace(
        _valid_candidate_profile(),
        compute=replace(_valid_candidate_profile().compute, wall_clock_seconds=None),
    )
    receipt = audit_metric_comparability(base, cand_flops_only)
    assert receipt.passed is False
    assert REASON_C1_FLOPS_ONLY in receipt.reasons

    with pytest.raises(MetricIncomparabilityOverclaimError) as exc_info:
        enforce_metric_comparability(base, cand_flops_only)
    assert REASON_C1_FLOPS_ONLY in exc_info.value.reasons

    # FLOPs teóricos menores, mas wall-clock real piorou (+15%) -> bloqueado fail-closed
    cand_slower_wc = replace(
        _valid_candidate_profile(),
        compute=replace(
            _valid_candidate_profile().compute,
            theoretical_flops=5.0e14,
            wall_clock_seconds=138.0,
        ),
    )
    receipt_wc = audit_metric_comparability(base, cand_slower_wc)
    assert receipt_wc.passed is False
    assert REASON_C1_WALL_CLOCK_REGRESSION in receipt_wc.reasons


def test_c2_blocks_sync_drop_async_mismatch_and_effective_batch_divergence() -> None:
    """Controle 2 (7733 / sync-drop): bloqueia remoção de barreira, async desalinhado e batch efetivo divergente."""
    base = _baseline_profile()

    # 1) Remoção explícita de barreira de sincronização (sync_drop)
    cand_sync_drop = replace(
        _valid_candidate_profile(),
        compute=replace(
            _valid_candidate_profile().compute,
            sync_regime=SyncRegime.SYNC_DROPPED,
            sync_barrier_dropped=True,
        ),
    )
    r_drop = audit_metric_comparability(base, cand_sync_drop)
    assert r_drop.passed is False
    assert REASON_C2_SYNC_DROP in r_drop.reasons

    # 2) Regime assíncrono sem alinhamento de qualidade alvo
    cand_async = replace(
        _valid_candidate_profile(),
        compute=replace(
            _valid_candidate_profile().compute,
            sync_regime=SyncRegime.ASYNC_STALE,
            max_staleness_steps=2,
        ),
    )
    r_async = audit_metric_comparability(base, cand_async)
    assert r_async.passed is False
    assert REASON_C2_SYNC_REGIME_MISMATCH in r_async.reasons

    # Com política explícita + alinhamento de qualidade alvo + staleness limitado -> aprovado
    relaxed_policy = ComparabilityPolicy(
        allow_aligned_async_if_target_matched=True,
        max_allowed_staleness_steps=2,
    )
    r_async_ok = audit_metric_comparability(
        base,
        cand_async,
        policy=relaxed_policy,
        aligned_on_target_quality=True,
    )
    assert r_async_ok.passed is True

    # 3) Divergência de effective_batch_size
    cand_eff_batch = replace(
        _valid_candidate_profile(),
        compute=replace(_valid_candidate_profile().compute, effective_batch_size=128),
    )
    r_batch = audit_metric_comparability(base, cand_eff_batch)
    assert r_batch.passed is False
    assert REASON_C2_EFFECTIVE_BATCH_MISMATCH in r_batch.reasons


def test_c3_blocks_hardware_precision_and_geometry_mismatch() -> None:
    """Controle 3 (7734): bloqueia troca silenciosa de hardware, precisão ou geometria."""
    base = _baseline_profile()

    cand_hw = replace(
        _valid_candidate_profile(),
        compute=replace(_valid_candidate_profile().compute, hardware_profile="H100-80GB-SXM5"),
    )
    assert REASON_C3_HARDWARE_MISMATCH in audit_metric_comparability(base, cand_hw).reasons

    cand_fp8 = replace(
        _valid_candidate_profile(),
        compute=replace(_valid_candidate_profile().compute, precision_dtype="fp8"),
    )
    assert REASON_C3_PRECISION_MISMATCH in audit_metric_comparability(base, cand_fp8).reasons

    # Mudança de precisão só passa se política permitir e for explicitamente divulgada
    ok_fp8 = audit_metric_comparability(
        base,
        cand_fp8,
        policy=ComparabilityPolicy(allow_disclosed_precision_change=True),
        precision_change_disclosed=True,
    )
    assert ok_fp8.passed is True

    cand_geom = replace(
        _valid_candidate_profile(),
        compute=replace(_valid_candidate_profile().compute, sequence_length=4096),
    )
    assert REASON_C3_GEOMETRY_MISMATCH in audit_metric_comparability(base, cand_geom).reasons


def test_c4_blocks_metric_aggregation_threshold_dataset_and_harness_mismatch() -> None:
    """Controle 4 (7729): bloqueia divergência de métrica, agregação, limiar, dataset ou harness."""
    base = _baseline_profile()
    cand = _valid_candidate_profile()

    assert (
        REASON_C4_METRIC_NAME_MISMATCH
        in audit_metric_comparability(
            base, replace(cand, protocol=replace(cand.protocol, metric_name="accuracy"))
        ).reasons
    )
    assert (
        REASON_C4_AGGREGATION_MISMATCH
        in audit_metric_comparability(
            base,
            replace(
                cand, protocol=replace(cand.protocol, aggregation_mode=MetricAggregationMode.MICRO)
            ),
        ).reasons
    )
    assert (
        REASON_C4_THRESHOLD_MISMATCH
        in audit_metric_comparability(
            base, replace(cand, protocol=replace(cand.protocol, decision_threshold=0.65))
        ).reasons
    )
    assert (
        REASON_C4_DATASET_OR_SPLIT_MISMATCH
        in audit_metric_comparability(
            base,
            replace(cand, protocol=replace(cand.protocol, dataset_digest_sha256=_hex64("c"))),
        ).reasons
    )
    assert (
        REASON_C4_HARNESS_MISMATCH
        in audit_metric_comparability(
            base,
            replace(cand, protocol=replace(cand.protocol, harness_digest_sha256=_hex64("d"))),
        ).reasons
    )


def test_c5_blocks_single_seed_unmatched_seeds_low_n_and_invalid_ci() -> None:
    """Controle 5 (7444): bloqueia single-seed, sementes não pareadas, amostra baixa e IC inválido."""
    base = _baseline_profile()
    cand = _valid_candidate_profile()

    assert (
        REASON_C5_INSUFFICIENT_SEEDS
        in audit_metric_comparability(
            base, replace(cand, protocol=replace(cand.protocol, seeds=(42,)))
        ).reasons
    )
    assert (
        REASON_C5_UNMATCHED_SEEDS
        in audit_metric_comparability(
            base, replace(cand, protocol=replace(cand.protocol, seeds=(11, 22, 99)))
        ).reasons
    )
    assert (
        REASON_C5_INSUFFICIENT_SAMPLES
        in audit_metric_comparability(
            base, replace(cand, protocol=replace(cand.protocol, eval_sample_count=12))
        ).reasons
    )
    assert (
        REASON_C5_INVALID_UNCERTAINTY
        in audit_metric_comparability(
            base, replace(cand, protocol=replace(cand.protocol, ci_lower=0.95, ci_upper=0.92))
        ).reasons
    )


def test_c6_blocks_missing_stratification_minority_regression_and_disparity_gap() -> None:
    """Controle 6 (3762): bloqueia ausência de estratificação, regressão em minorias e disparidade."""
    base = _baseline_profile()
    cand = _valid_candidate_profile()

    # 1) Ausência de estratificação demográfica/minoritária
    assert (
        REASON_C6_MISSING_STRATIFICATION
        in audit_metric_comparability(base, replace(cand, subgroup_strata=())).reasons
    )

    # 2) Estratos divergentes
    assert (
        REASON_C6_UNMATCHED_STRATA
        in audit_metric_comparability(
            base, replace(cand, subgroup_strata=cand.subgroup_strata[:2])
        ).reasons
    )

    # 3) Suporte insuficiente em estrato minoritário
    low_support_strata = (
        cand.subgroup_strata[0],
        replace(cand.subgroup_strata[1], support=3),
        cand.subgroup_strata[2],
    )
    assert (
        REASON_C6_INSUFFICIENT_SUPPORT
        in audit_metric_comparability(
            base, replace(cand, subgroup_strata=low_support_strata)
        ).reasons
    )

    # 4) Ganho agregado mascarando regressão em classe minoritária + piso + disparidade
    regressed_minority_strata = (
        SubgroupStratumMetric("majority_group", 0.96, 350, False),
        SubgroupStratumMetric("minority_class_a", 0.72, 80, True),
        SubgroupStratumMetric("demographic_group_b", 0.85, 70, True),
    )
    receipt = audit_metric_comparability(
        base,
        replace(cand, subgroup_strata=regressed_minority_strata),
        policy=ComparabilityPolicy(
            min_worst_group_score=0.75,
            max_subgroup_disparity_gap=0.15,
        ),
    )
    assert receipt.passed is False
    assert REASON_C6_MINORITY_REGRESSION in receipt.reasons
    assert REASON_C6_WORST_GROUP_FLOOR in receipt.reasons
    assert REASON_C6_DISPARITY_GAP_EXCEEDED in receipt.reasons


def test_receipt_tampering_and_payload_schema_rejection_fail_closed() -> None:
    """Adulteração de recibo e payloads malformados (bool-como-int, NaN, chaves desconhecidas) falham fechados."""
    receipt = audit_metric_comparability(_baseline_profile(), _valid_candidate_profile())
    tampered = replace(receipt, receipt_digest=_hex64("f"))
    with pytest.raises(MetricComparabilityError) as exc_tamper:
        tampered.verify_fail_closed()
    assert exc_tamper.value.reason == "comparability_audit_receipt_digest_mismatch"

    with pytest.raises(MetricComparabilityError):
        audit_metric_comparability_payload({"baseline": {}, "candidate": {}, "extra_key": 1})

    bad_bool_batch = replace(
        _baseline_profile(),
        compute=replace(_baseline_profile().compute, batch_size=True),  # type: ignore[arg-type]
    )
    with pytest.raises(MetricComparabilityError):
        audit_metric_comparability(bad_bool_batch, _valid_candidate_profile())

    bad_nan_wc = replace(
        _baseline_profile(),
        compute=replace(_baseline_profile().compute, wall_clock_seconds=float("nan")),
    )
    with pytest.raises(MetricComparabilityError):
        audit_metric_comparability(bad_nan_wc, _valid_candidate_profile())


def test_zero_production_asserts_and_no_direct_json_loads() -> None:
    """Módulo de produção não pode conter `assert` (seguro sob `python -O`), `json.loads` direto nem helpers duplicados."""
    contract_path = Path(__file__).resolve().parents[1] / "metric_comparability_contract.py"
    tree = ast.parse(contract_path.read_text(encoding="utf-8"))
    asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert asserts == [], f"assert proibido em produção: linhas {[n.lineno for n in asserts]}"
    defined_funcs = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    forbidden_duplicates = {
        "_require_run_non_empty_str",
        "_require_run_strict_int",
        "_require_bool",
        "_require_finite_float",
        "_reject_unknown_keys",
    }
    assert defined_funcs.isdisjoint(forbidden_duplicates), (
        f"Helpers duplicados ainda presentes: {sorted(defined_funcs & forbidden_duplicates)}"
    )
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "loads":
            if isinstance(node.value, ast.Name) and node.value.id == "json":
                pytest.fail(f"json.loads direto proibido em {contract_path}:{node.lineno}")


def test_unified_payload_audits_all_six_literature_controls_and_has_no_duplicate_helpers() -> None:
    """Contrato SSOT unificado valida 7718/7733/7734/7729/7444/app16042024/s25123762 sem helpers duplicados."""
    import reality_compiler.metric_comparability_contract as mcc

    # Zero helpers duplicados (Bloco A vs Bloco B)
    for forbidden_dup in (
        "_require_run_non_empty_str",
        "_require_run_strict_int",
        "_require_finite_float",
        "_require_bool",
        "_reject_unknown_keys",
    ):
        assert not hasattr(mcc, forbidden_dup), f"Helper duplicado ainda presente: {forbidden_dup}"

    base = _baseline_profile()
    cand = _valid_candidate_profile()

    # Política com require_literature_controls=True bloqueia ausência de controles da literatura
    missing_lit = audit_metric_comparability(
        base,
        cand,
        policy=ComparabilityPolicy(require_literature_controls=True),
    )
    assert missing_lit.passed is False
    assert mcc.REASON_7718_TEMPORAL_HOLDOUT_MISSING in missing_lit.reasons
    assert mcc.REASON_7734_UNPURGED_SPLIT in missing_lit.reasons
    assert mcc.REASON_7729_MISSING_FALSE_ALARMS_PER_HOUR in missing_lit.reasons
    assert mcc.REASON_7444_SUBSET_HASH_MISMATCH in missing_lit.reasons

    # Todos os 6 controles da literatura válidos via EvaluationInflationSpec -> PASS
    full_inflation = mcc.EvaluationInflationSpec(
        granularity_holdout=_valid_granularity_spec(),
        domain_barrier_split=_valid_domain_split_spec(),
        alarm_reliability=_valid_alarm_spec(),
        sync_subset_ground_truth=_valid_sync_gt_spec(),
        benchmark_runtime=_valid_benchmark_runtime_spec(),
        subgroup_confusion=_valid_subgroup_confusion_spec(),
    )
    ok_receipt = audit_metric_comparability(
        base,
        replace(cand, evaluation_inflation=full_inflation),
        policy=ComparabilityPolicy(require_literature_controls=True),
    )
    assert ok_receipt.passed is True
    assert ok_receipt.reasons == ()
    assert ok_receipt.verify_fail_closed().receipt_digest == ok_receipt.compute_receipt_digest()

    # Violação em cada controle da literatura (7718/7733/7729/7444/app16042024/s25123762) falha no recibo unificado
    bad_inflation = mcc.EvaluationInflationSpec(
        granularity_holdout=replace(
            _valid_granularity_spec(),
            candidate_granularity=EvaluationGranularity.TILES,
            spatial_parity_verified=False,
        ),
        domain_barrier_split=replace(
            _valid_domain_split_spec(),
            generalization_claim=DomainGeneralizationClaim.ZERO_SHOT,
        ),
        alarm_reliability=replace(_valid_alarm_spec(), false_alarms_per_hour=None),
        sync_subset_ground_truth=replace(
            _valid_sync_gt_spec(),
            ground_truth_reference_type=GroundTruthReferenceType.SHARED_MAP_ODOMETRY_AGREEMENT,
            claims_independent_ground_truth=True,
        ),
        benchmark_runtime=replace(_valid_benchmark_runtime_spec(), candidate_epochs=300),
        subgroup_confusion=replace(_valid_subgroup_confusion_spec(), subgroup_metrics={}),
    )
    bad_receipt = audit_metric_comparability(base, cand, evaluation_inflation=bad_inflation)
    assert bad_receipt.passed is False
    assert mcc.REASON_7718_GRANULARITY_PARITY_MISSING in bad_receipt.reasons
    assert mcc.REASON_7733_ZERO_SHOT_COMPOSITE_BARRIER in bad_receipt.reasons
    assert mcc.REASON_7729_MISSING_FALSE_ALARMS_PER_HOUR in bad_receipt.reasons
    assert mcc.REASON_7444_SHARED_MAP_GROUND_TRUTH_LAUNDERING in bad_receipt.reasons
    assert mcc.REASON_APP16042024_TABLE_PARITY_MISMATCH in bad_receipt.reasons
    assert mcc.REASON_S25123762_SUBGROUP_METRICS_MISSING in bad_receipt.reasons
    assert bad_receipt.verify_fail_closed().receipt_digest == bad_receipt.compute_receipt_digest()


def _valid_run_payload_dict() -> dict[str, object]:
    return {
        "baseline": {
            "run_id": "baseline-sync-v1",
            "compute": {
                "theoretical_flops": 1.0e15,
                "wall_clock_seconds": 120.0,
                "hardware_profile": "A100-80GB-SXM4",
                "precision_dtype": "bf16",
                "batch_size": 32,
                "sequence_length": 2048,
                "sync_regime": "synchronous",
                "sync_barrier_dropped": False,
                "sync_interval_steps": 1,
                "effective_batch_size": 32,
                "max_staleness_steps": 0,
            },
            "protocol": {
                "metric_name": "macro_f1",
                "aggregation_mode": "macro",
                "dataset_split": "heldout_test",
                "dataset_digest_sha256": _hex64("a"),
                "harness_digest_sha256": _hex64("b"),
                "decision_threshold": 0.5,
                "seeds": [11, 22, 33],
                "eval_sample_count": 500,
                "point_estimate": 0.88,
                "ci_lower": 0.86,
                "ci_upper": 0.90,
                "higher_is_better": True,
            },
            "subgroup_strata": [
                {
                    "stratum_id": "majority_group",
                    "score": 0.90,
                    "support": 350,
                    "is_minority_or_protected": False,
                },
                {
                    "stratum_id": "minority_class_a",
                    "score": 0.84,
                    "support": 80,
                    "is_minority_or_protected": True,
                },
            ],
        },
        "candidate": {
            "run_id": "candidate-sync-v2",
            "compute": {
                "theoretical_flops": 9.0e14,
                "wall_clock_seconds": 108.0,
                "hardware_profile": "A100-80GB-SXM4",
                "precision_dtype": "bf16",
                "batch_size": 32,
                "sequence_length": 2048,
                "sync_regime": "synchronous",
                "sync_barrier_dropped": False,
                "sync_interval_steps": 1,
                "effective_batch_size": 32,
                "max_staleness_steps": 0,
            },
            "protocol": {
                "metric_name": "macro_f1",
                "aggregation_mode": "macro",
                "dataset_split": "heldout_test",
                "dataset_digest_sha256": _hex64("a"),
                "harness_digest_sha256": _hex64("b"),
                "decision_threshold": 0.5,
                "seeds": [11, 22, 33],
                "eval_sample_count": 500,
                "point_estimate": 0.90,
                "ci_lower": 0.88,
                "ci_upper": 0.92,
                "higher_is_better": True,
            },
            "subgroup_strata": [
                {
                    "stratum_id": "majority_group",
                    "score": 0.91,
                    "support": 350,
                    "is_minority_or_protected": False,
                },
                {
                    "stratum_id": "minority_class_a",
                    "score": 0.86,
                    "support": 80,
                    "is_minority_or_protected": True,
                },
            ],
        },
    }


def _valid_literature_controls_dict() -> dict[str, dict[str, object]]:
    return {
        "granularity": {
            "evaluation_id": "lit-7718-ok",
            "baseline_granularity": "whole_frames",
            "candidate_granularity": "whole_frames",
            "spatial_parity_verified": True,
            "same_location_temporal_holdout": True,
            "baseline_score": 0.81,
            "candidate_score": 0.86,
        },
        "domain_split": {
            "evaluation_id": "lit-7733-7734-ok",
            "generalization_claim": "composite_domain_transfer",
            "domain_barriers": ["sensor_vendor_shift", "seasonal_weather_shift"],
            "composite_domain_barrier": True,
            "purged_block_split": True,
            "identifier_leakage_checked": True,
            "purge_gap_samples": 64,
        },
        "alarm_reliability": {
            "evaluation_id": "lit-7729-ok",
            "f1_score": 0.91,
            "false_alarms_per_hour": 0.25,
            "gating_enabled": True,
            "baseline_false_alarms_per_hour": 0.40,
            "max_false_alarms_per_hour": 0.50,
        },
        "sync_ground_truth": {
            "evaluation_id": "lit-7444-ok",
            "baseline_evaluated_subset_hash": "sha256:4a7f2b9c8d1e0f3a",
            "candidate_evaluated_subset_hash": "sha256:4a7f2b9c8d1e0f3a",
            "baseline_sync_drop_rate": 0.015,
            "candidate_sync_drop_rate": 0.015,
            "ground_truth_reference_type": "INDEPENDENT_GROUND_TRUTH",
            "claims_independent_ground_truth": True,
            "direct_ranking_claimed": True,
        },
        "benchmark_runtime": {
            "evaluation_id": "lit-app16042024-ok",
            "baseline_epochs": 100,
            "candidate_epochs": 100,
            "baseline_augmentations": ["random_crop", "color_jitter"],
            "candidate_augmentations": ["color_jitter", "random_crop"],
            "baseline_distillation": "none",
            "candidate_distillation": "none",
            "baseline_hardware_profile": "nvidia-a100-80gb-fp16",
            "candidate_hardware_profile": "nvidia-a100-80gb-fp16",
            "compute_reporting_mode": "wall_clock_profile",
            "wall_clock_latency_ms": 12.4,
            "throughput_items_per_sec": 320.0,
            "peak_memory_mb": 4096.0,
            "direct_table_ranking_claimed": True,
        },
        "subgroup_confusion": {
            "evaluation_id": "lit-s25123762-ok",
            "subgroup_metrics": {
                "age_18_39": {"recall": 0.89, "precision": 0.86},
                "age_65_plus": {"recall": 0.84, "precision": 0.82},
            },
            "minority_class_name": "rare_arrhythmia",
            "minority_class_confusion_matrix": {"tp": 42, "fp": 5, "tn": 930, "fn": 8},
        },
    }


def test_payload_literature_controls_delegates_all_six_block_a_auditors() -> None:
    """Payload com `literature_controls` delega aos 6 auditores do Bloco A e vincula recibos no digest JCS."""
    payload = _valid_run_payload_dict()
    payload["literature_controls"] = _valid_literature_controls_dict()

    receipt = audit_metric_comparability_payload(payload)
    assert receipt.passed is True
    assert receipt.reasons == ()
    assert receipt.literature_rejection_reasons == ()
    assert len(receipt.literature_controls_evaluated) == 6
    assert len(receipt.literature_receipts) == 6
    assert all(
        isinstance(r, MetricComparabilityReceipt) and r.passed is True
        for r in receipt.literature_receipts
    )
    assert receipt.receipt_digest == receipt.compute_receipt_digest()

    # Determinismo e divergência criptográfica em relação ao payload sem literature_controls
    legacy_receipt = audit_metric_comparability_payload(_valid_run_payload_dict())
    assert legacy_receipt.passed is True
    assert legacy_receipt.literature_controls_evaluated == ()
    assert legacy_receipt.receipt_digest != receipt.receipt_digest
    assert audit_metric_comparability_payload(payload).receipt_digest == receipt.receipt_digest


@pytest.mark.parametrize(
    ("control_key", "mutation", "expected_reason"),
    [
        (
            "granularity",
            {"candidate_granularity": "tiles", "spatial_parity_verified": False},
            REASON_LIT_GRANULARITY_HOLDOUT_7718,
        ),
        (
            "domain_split",
            {"generalization_claim": "zero_shot"},
            REASON_LIT_DOMAIN_BARRIER_SPLIT_7733_7734,
        ),
        (
            "alarm_reliability",
            {"false_alarms_per_hour": None},
            REASON_LIT_ALARM_RELIABILITY_7729,
        ),
        (
            "sync_ground_truth",
            {
                "ground_truth_reference_type": "SHARED_MAP_ODOMETRY_AGREEMENT",
                "claims_independent_ground_truth": True,
            },
            REASON_LIT_SYNC_SUBSET_GROUND_TRUTH_7444,
        ),
        (
            "benchmark_runtime",
            {"compute_reporting_mode": "flops_only"},
            REASON_LIT_BENCHMARK_RUNTIME_APP16042024,
        ),
        (
            "subgroup_confusion",
            {"subgroup_metrics": {}},
            REASON_LIT_SUBGROUP_CONFUSION_S25123762,
        ),
    ],
)
def test_payload_literature_controls_exposes_metric_inflation_rejection_reasons(
    control_key: str,
    mutation: dict[str, object],
    expected_reason: str,
) -> None:
    """Violação em qualquer dos 6 auditores do Bloco A falha fechado no MetricComparabilityReceipt."""
    payload = _valid_run_payload_dict()
    lit = _valid_literature_controls_dict()
    lit[control_key] = {**lit[control_key], **mutation}
    payload["literature_controls"] = lit

    receipt = audit_metric_comparability_payload(payload)
    assert receipt.passed is False
    assert expected_reason in receipt.literature_rejection_reasons
    assert expected_reason in receipt.reasons
    assert len(receipt.literature_receipts) == 5
    assert receipt.receipt_digest == receipt.compute_receipt_digest()


def test_payload_literature_controls_closed_schema_and_enforce_fail_closed() -> None:
    """Schema fechado rejeita chaves desconhecidas, objeto vazio e schema interno inválido em `literature_controls`."""
    payload_unknown = _valid_run_payload_dict()
    payload_unknown["literature_controls"] = {"unknown_control": {}}
    with pytest.raises(MetricComparabilityError) as exc_unknown:
        audit_metric_comparability_payload(payload_unknown)
    assert exc_unknown.value.reason == "unknown_literature_controls_fields"

    payload_empty = _valid_run_payload_dict()
    payload_empty["literature_controls"] = {}
    with pytest.raises(MetricComparabilityError) as exc_empty:
        audit_metric_comparability_payload(payload_empty)
    assert exc_empty.value.reason == "empty_literature_controls"

    payload_bad_nested = _valid_run_payload_dict()
    lit_bad = _valid_literature_controls_dict()
    lit_bad["granularity"]["rogue_key"] = True
    payload_bad_nested["literature_controls"] = {"granularity": lit_bad["granularity"]}
    with pytest.raises(MetricComparabilityError) as exc_nested:
        audit_metric_comparability_payload(payload_bad_nested)
    assert exc_nested.value.reason == "invalid_literature_controls_granularity"

    # enforce_metric_comparability com LiteratureControlsBundle rejeitado lança MetricIncomparabilityOverclaimError
    bad_bundle = LiteratureControlsBundle(
        granularity=GranularityHoldoutSpec(
            evaluation_id="enforce-7718-fail",
            baseline_granularity=EvaluationGranularity.WHOLE_FRAMES,
            candidate_granularity=EvaluationGranularity.TILES,
            spatial_parity_verified=False,
            same_location_temporal_holdout=True,
            baseline_score=0.80,
            candidate_score=0.92,
        )
    )
    with pytest.raises(MetricIncomparabilityOverclaimError) as exc_enforce:
        enforce_metric_comparability(
            _baseline_profile(),
            _valid_candidate_profile(),
            literature_controls=bad_bundle,
        )
    assert REASON_LIT_GRANULARITY_HOLDOUT_7718 in exc_enforce.value.reasons


def test_require_literature_controls_accepts_bundle_and_rejects_dual_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SSOT: require_literature_controls=True aceita LiteratureControlsBundle (6/6), bloqueia faltantes e rejeita chaves duplas."""
    from reality_compiler.metric_comparability_contract import (
        REASON_APP16042024_RUNTIME_INCOMPLETE,
        REASON_CONFLICTING_LITERATURE_SPEC,
        REASON_S25123762_SUBGROUP_METRICS_MISSING,
        EvaluationInflationSpec,
    )

    assert not hasattr(mcc_module, "_evaluate_literature_controls")
    assert (
        REASON_CONFLICTING_LITERATURE_SPEC
        == "conflicting_literature_controls_and_evaluation_inflation"
    )

    base = _baseline_profile()
    cand = _valid_candidate_profile()
    full_bundle = LiteratureControlsBundle(
        granularity=_valid_granularity_spec(),
        domain_split=_valid_domain_split_spec(),
        alarm_reliability=_valid_alarm_spec(),
        sync_ground_truth=_valid_sync_gt_spec(),
        benchmark_runtime=_valid_benchmark_runtime_spec(),
        subgroup_confusion=_valid_subgroup_confusion_spec(),
    )
    strict_policy = ComparabilityPolicy(require_literature_controls=True)

    # 1. Caminho positivo via LiteratureControlsBundle + contagem de execução única (sem duplicação)
    call_counts = {"granularity": 0, "runtime": 0}
    orig_gran = mcc_module._evaluate_granularity_holdout
    orig_rt = mcc_module._evaluate_benchmark_runtime

    def _counted_gran(spec: GranularityHoldoutSpec):  # type: ignore[no-untyped-def]
        call_counts["granularity"] += 1
        return orig_gran(spec)

    def _counted_rt(spec):  # type: ignore[no-untyped-def]
        call_counts["runtime"] += 1
        return orig_rt(spec)

    monkeypatch.setattr(mcc_module, "_evaluate_granularity_holdout", _counted_gran)
    monkeypatch.setattr(mcc_module, "_evaluate_benchmark_runtime", _counted_rt)

    receipt = audit_metric_comparability(
        base,
        cand,
        policy=strict_policy,
        literature_controls=full_bundle,
    )
    assert receipt.passed is True
    assert receipt.reasons == ()
    assert receipt.literature_rejection_reasons == ()
    assert len(receipt.literature_controls_evaluated) == 6
    assert len(receipt.literature_receipts) == 6
    assert receipt.verify_fail_closed().receipt_digest == receipt.compute_receipt_digest()
    assert call_counts == {"granularity": 1, "runtime": 1}

    # 2. Caminho positivo via payload JSON com policy.require_literature_controls=True
    strict_payload = _valid_run_payload_dict()
    strict_payload["policy"] = {"require_literature_controls": True}
    strict_payload["literature_controls"] = _valid_literature_controls_dict()
    payload_receipt = audit_metric_comparability_payload(strict_payload)
    assert payload_receipt.passed is True
    assert payload_receipt.reasons == ()
    assert len(payload_receipt.literature_receipts) == 6

    # 3. Negativo: require_literature_controls=True exige também app16042024 e s25123762
    partial_bundle = LiteratureControlsBundle(
        granularity=_valid_granularity_spec(),
        domain_split=_valid_domain_split_spec(),
        alarm_reliability=_valid_alarm_spec(),
        sync_ground_truth=_valid_sync_gt_spec(),
    )
    partial_receipt = audit_metric_comparability(
        base,
        cand,
        policy=strict_policy,
        literature_controls=partial_bundle,
    )
    assert partial_receipt.passed is False
    assert REASON_APP16042024_RUNTIME_INCOMPLETE in partial_receipt.reasons
    assert REASON_S25123762_SUBGROUP_METRICS_MISSING in partial_receipt.reasons

    # 4. Negativo: exclusividade mútua fail-closed entre evaluation_inflation e literature_controls
    full_inflation = EvaluationInflationSpec(
        granularity_holdout=_valid_granularity_spec(),
        domain_barrier_split=_valid_domain_split_spec(),
        alarm_reliability=_valid_alarm_spec(),
        sync_subset_ground_truth=_valid_sync_gt_spec(),
        benchmark_runtime=_valid_benchmark_runtime_spec(),
        subgroup_confusion=_valid_subgroup_confusion_spec(),
    )
    for call_kwargs in (
        {"baseline": base, "candidate": cand, "evaluation_inflation": full_inflation},
        {"baseline": replace(base, evaluation_inflation=full_inflation), "candidate": cand},
        {"baseline": base, "candidate": replace(cand, evaluation_inflation=full_inflation)},
    ):
        with pytest.raises(MetricComparabilityError) as exc_conflict:
            audit_metric_comparability(
                call_kwargs["baseline"],
                call_kwargs["candidate"],
                policy=strict_policy,
                evaluation_inflation=call_kwargs.get("evaluation_inflation"),
                literature_controls=full_bundle,
            )
        assert exc_conflict.value.reason == REASON_CONFLICTING_LITERATURE_SPEC

    dual_payload = _valid_run_payload_dict()
    dual_payload["policy"] = {"require_literature_controls": True}
    dual_payload["literature_controls"] = _valid_literature_controls_dict()
    dual_payload["evaluation_inflation"] = {
        "granularity_holdout": _valid_literature_controls_dict()["granularity"]
    }
    with pytest.raises(MetricComparabilityError) as exc_payload_conflict:
        audit_metric_comparability_payload(dual_payload)
    assert exc_payload_conflict.value.reason == REASON_CONFLICTING_LITERATURE_SPEC
