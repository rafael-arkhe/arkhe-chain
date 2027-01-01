"""Testes consumidores fail-closed do contrato de comparabilidade de métricas (Eixo 4 — 6 controles).

Executa em ``python -O`` (stdlib-only) e valida os 6 controles normativos:
1. ``AXIS4_C1_WALL_CLOCK_VS_FLOPS`` (7718 / wall-clock vs FLOPs 2024);
2. ``AXIS4_C2_SYNC_REGIME_PARITY`` (7733 / sync-drop);
3. ``AXIS4_C3_HARDWARE_PRECISION_PARITY`` (7734);
4. ``AXIS4_C4_METRIC_PROTOCOL_PARITY`` (7729);
5. ``AXIS4_C5_STATISTICAL_POWER_MULTISEED`` (7444);
6. ``AXIS4_C6_DEMOGRAPHIC_MINORITY_STRATIFICATION`` (3762).
"""

from __future__ import annotations

import ast
from dataclasses import replace
from pathlib import Path

import pytest
from reality_compiler.ir_contracts import EpistemicLaunderingError
from reality_compiler.metric_comparability_contract import (
    AXIS4_CONTROL_COUNT,
    CANONICAL_AXIS4_CONTROLS,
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
    ComparabilityPolicy,
    ComputeTelemetryProfile,
    DefaultMetricComparabilityAuditor,
    EvaluationProtocolProfile,
    MetricAggregationMode,
    MetricComparabilityAuditorProtocol,
    MetricComparabilityError,
    MetricComparabilityReceiptProtocol,
    MetricIncomparabilityOverclaimError,
    RunComparabilityProfile,
    SubgroupStratumMetric,
    SyncRegime,
    audit_metric_comparability,
    audit_metric_comparability_payload,
    enforce_metric_comparability,
)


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
    assert isinstance(auditor, MetricComparabilityAuditorProtocol)
    assert issubclass(MetricIncomparabilityOverclaimError, EpistemicLaunderingError)
    assert len(CANONICAL_AXIS4_CONTROLS) == AXIS4_CONTROL_COUNT == 6

    receipt = enforce_metric_comparability(_baseline_profile(), _valid_candidate_profile())
    assert isinstance(receipt, MetricComparabilityReceiptProtocol)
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
        in audit_metric_comparability(base, replace(cand, subgroup_strata=cand.subgroup_strata[:2])).reasons
    )

    # 3) Suporte insuficiente em estrato minoritário
    low_support_strata = (
        cand.subgroup_strata[0],
        replace(cand.subgroup_strata[1], support=3),
        cand.subgroup_strata[2],
    )
    assert (
        REASON_C6_INSUFFICIENT_SUPPORT
        in audit_metric_comparability(base, replace(cand, subgroup_strata=low_support_strata)).reasons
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
    """Módulo de produção não pode conter `assert` (seguro sob `python -O`) nem `json.loads` direto."""
    contract_path = Path(__file__).resolve().parents[1] / "metric_comparability_contract.py"
    tree = ast.parse(contract_path.read_text(encoding="utf-8"))
    asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert asserts == [], f"assert proibido em produção: linhas {[n.lineno for n in asserts]}"
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr == "loads":
            if isinstance(node.value, ast.Name) and node.value.id == "json":
                pytest.fail(f"json.loads direto proibido em {contract_path}:{node.lineno}")
