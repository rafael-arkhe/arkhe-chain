"""Testes consumidores e negativos (fail-first) para dinâmica de treinamento e ativações F0.1.

Cobre os 12 conceitos de dinâmica de treinamento (`Underfitting`, `Vanishing Gradient`,
`Exploding Gradient`, `Dead Neurons`, `Data Leakage`, `Mode Collapse`,
`Representation Collapse`, `Label Smoothing`, `Teacher Forcing`,
`Hard Negative Mining`, `Gradient Accumulation`, `Transfer Learning`), as funções de
ativação (`sigmoid`, `tanh`, `relu`, `gelu`) com derivadas analíticas e disciplina F0.1
(`NaN`/`Inf` rejeitados), e a integração consumidora em `validate_arch_optimizer_contract`.
"""

from __future__ import annotations

import math

import pytest
from arkhe_runtime import pretraining_arch_contract
from arkhe_runtime.arch_expressivity_contract import (
    ARCH_G1_INVARIANT,
    ArchExpressivityContractError,
)
from arkhe_runtime.pretraining_arch_contract import (
    ArchitectureSpec,
    DistributedTrainingSpec,
    MuPCoordinateCheckSpec,
    NumericPrecisionSpec,
    OptimizerPartitionSpec,
    PretrainingArchContractError,
    PretrainingArchitectureOptimizerContract,
    ScaleTier,
    validate_arch_optimizer_contract,
)
from arkhe_runtime.training_dynamics_contract import (
    REASON_ACTIVATION_DEAD_NEURON_DETECTED,
    REASON_ACTIVATION_SATURATION_DETECTED,
    REASON_DATA_LEAKAGE_DETECTED,
    REASON_DEAD_NEURONS_DETECTED,
    REASON_DISTRIBUTED_GRAD_ACCUM_MISMATCH,
    REASON_EXPLODING_GRADIENT_DETECTED,
    REASON_INVALID_ACTIVATION_KIND,
    REASON_INVALID_GRADIENT_ACCUMULATION,
    REASON_INVALID_HARD_NEGATIVE_MINING,
    REASON_INVALID_LABEL_SMOOTHING,
    REASON_INVALID_TEACHER_FORCING,
    REASON_INVALID_TRAINING_DYNAMICS_SPEC,
    REASON_INVALID_TRANSFER_LEARNING,
    REASON_MODE_COLLAPSE_DETECTED,
    REASON_NON_FINITE_VALUE,
    REASON_REPRESENTATION_COLLAPSE_DETECTED,
    REASON_UNDERFITTING_DETECTED,
    REASON_VANISHING_GRADIENT_DETECTED,
    TRAINING_DYNAMICS_CONCEPTS,
    TRAINING_DYNAMICS_INVARIANT,
    ActivationGradientCheck,
    ActivationKind,
    TrainingDynamicsContractError,
    TrainingDynamicsReport,
    TrainingDynamicsSpec,
    activation_derivative,
    activation_value,
    check_activation_gradient,
    evaluate_activation_batch,
    validate_training_dynamics,
)

VALID_SHA256 = "a" * 64


def _build_contract_with_dynamics(
    training_dynamics: TrainingDynamicsSpec | None,
    *,
    distributed_training: DistributedTrainingSpec | None = None,
) -> PretrainingArchitectureOptimizerContract:
    return PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.LOCAL_FIRST,
            architecture_family="dense_transformer",
            total_params=3_000_000_000,
            active_params=3_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=0.0,
        ),
        mup_coordinate_check=MuPCoordinateCheckSpec(
            mup_enabled=True,
            coordinate_check_passed=True,
            transfer_ladder_scales_m=(50, 200, 500),
            optimal_lr_drift=0.02,
            max_optimal_lr_drift=0.05,
            hyperparams_exported=True,
        ),
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=1_000,
            stable_steps=20_000,
            decay_steps=4_000,
            muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
            adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
        distributed_training=distributed_training,
        training_dynamics=training_dynamics,
    )


# ---------------------------------------------------------------------------
# 1. Funções de ativação, derivadas analíticas e disciplina F0.1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("kind", "x", "expected_val", "expected_deriv"),
    [
        (ActivationKind.SIGMOID, 0.0, 0.5, 0.25),
        (ActivationKind.TANH, 0.0, 0.0, 1.0),
        (ActivationKind.RELU, 2.5, 2.5, 1.0),
        (ActivationKind.RELU, -1.5, 0.0, 0.0),
        (ActivationKind.RELU, 0.0, 0.0, 0.0),
        (ActivationKind.GELU, 0.0, 0.0, 0.5),
    ],
)
def test_activation_values_and_derivatives_known_points(
    kind: ActivationKind,
    x: float,
    expected_val: float,
    expected_deriv: float,
) -> None:
    """Valida pontos exatos de valor e derivada de sigmoid, tanh, relu e gelu."""
    assert activation_value(kind, x) == pytest.approx(expected_val, abs=1e-12)
    assert activation_derivative(kind, x) == pytest.approx(expected_deriv, abs=1e-12)


@pytest.mark.parametrize(
    "kind",
    [ActivationKind.SIGMOID, ActivationKind.TANH, ActivationKind.RELU, ActivationKind.GELU],
)
@pytest.mark.parametrize("x", [-2.25, -0.75, 0.75, 1.5, 3.0])
def test_activation_derivative_matches_central_finite_difference(
    kind: ActivationKind,
    x: float,
) -> None:
    """Confere a derivada analítica contra diferença finita central fora de x=0."""
    eps = 1e-6
    approx = (activation_value(kind, x + eps) - activation_value(kind, x - eps)) / (2.0 * eps)
    analytic = activation_derivative(kind, x)
    assert analytic == pytest.approx(approx, rel=1e-5, abs=1e-7)


def test_sigmoid_and_tanh_extreme_finite_inputs_do_not_overflow() -> None:
    """Entradas finitas extremas em sigmoid/tanh mantêm estabilidade sem OverflowError."""
    assert activation_value(ActivationKind.SIGMOID, 1000.0) == pytest.approx(1.0, abs=1e-12)
    assert activation_value(ActivationKind.SIGMOID, -1000.0) == pytest.approx(0.0, abs=1e-12)
    assert activation_derivative(ActivationKind.SIGMOID, 1000.0) == pytest.approx(0.0, abs=1e-12)
    assert activation_value(ActivationKind.TANH, 1000.0) == pytest.approx(1.0, abs=1e-12)
    assert activation_value(ActivationKind.TANH, -1000.0) == pytest.approx(-1.0, abs=1e-12)
    assert activation_derivative(ActivationKind.GELU, -1000.0) == pytest.approx(0.0, abs=1e-12)


@pytest.mark.parametrize(
    "kind",
    [ActivationKind.SIGMOID, ActivationKind.TANH, ActivationKind.RELU, ActivationKind.GELU],
)
@pytest.mark.parametrize("bad_x", [float("nan"), float("inf"), float("-inf"), True, False])
def test_activation_f01_rejects_nan_inf_and_bool(kind: ActivationKind, bad_x: object) -> None:
    """Disciplina F0.1: rejeita NaN, +Inf, -Inf e bool em valor, derivada e check."""
    with pytest.raises(TrainingDynamicsContractError) as exc_val:
        activation_value(kind, bad_x)  # type: ignore[arg-type]
    assert exc_val.value.reason == REASON_NON_FINITE_VALUE

    with pytest.raises(TrainingDynamicsContractError) as exc_deriv:
        activation_derivative(kind, bad_x)  # type: ignore[arg-type]
    assert exc_deriv.value.reason == REASON_NON_FINITE_VALUE

    with pytest.raises(TrainingDynamicsContractError) as exc_check:
        check_activation_gradient(kind, bad_x)  # type: ignore[arg-type]
    assert exc_check.value.reason == REASON_NON_FINITE_VALUE


def test_activation_invalid_kind_rejected() -> None:
    """Rejeita fail-closed função de ativação desconhecida."""
    with pytest.raises(TrainingDynamicsContractError) as exc:
        activation_value("swish_unknown", 0.5)
    assert exc.value.reason == REASON_INVALID_ACTIVATION_KIND


def test_activation_saturation_and_dead_neuron_detection() -> None:
    """Detecta saturação em sigmoid/tanh e dead neurons em relu via batch e ponto único."""
    sat_sig = check_activation_gradient(ActivationKind.SIGMOID, 12.0)
    assert isinstance(sat_sig, ActivationGradientCheck)
    assert sat_sig.is_saturated is True
    assert sat_sig.is_dead_neuron is False

    sat_tanh = check_activation_gradient(ActivationKind.TANH, -10.0)
    assert sat_tanh.is_saturated is True

    dead_relu = check_activation_gradient(ActivationKind.RELU, -0.5)
    assert dead_relu.is_dead_neuron is True
    assert dead_relu.output_value == 0.0
    assert dead_relu.derivative_value == 0.0

    healthy_gelu = check_activation_gradient(ActivationKind.GELU, 0.5)
    assert healthy_gelu.is_saturated is False
    assert healthy_gelu.is_dead_neuron is False

    with pytest.raises(TrainingDynamicsContractError) as exc_sat:
        evaluate_activation_batch(
            ActivationKind.SIGMOID,
            (12.0, -12.0, 15.0, 0.1),
            max_saturated_ratio=0.5,
        )
    assert exc_sat.value.reason == REASON_ACTIVATION_SATURATION_DETECTED

    with pytest.raises(TrainingDynamicsContractError) as exc_dead:
        evaluate_activation_batch(
            ActivationKind.RELU,
            (-1.0, -2.0, -0.1, 1.0),
            max_dead_ratio=0.25,
        )
    assert exc_dead.value.reason == REASON_ACTIVATION_DEAD_NEURON_DETECTED


# ---------------------------------------------------------------------------
# 2. Testes consumidores fail-closed dos 12 conceitos via validate_arch_optimizer_contract
# ---------------------------------------------------------------------------


def test_consumer_contract_accepts_healthy_training_dynamics_and_emits_report() -> None:
    """Aceita especificação saudável completa, gera digest determinístico e mantém retrocompatibilidade."""
    spec = TrainingDynamicsSpec(
        train_loss=0.42,
        val_loss=0.48,
        min_grad_norm=1e-2,
        max_grad_norm=2.5,
        activation=ActivationKind.GELU,
        dead_neuron_ratio=0.02,
        activation_probe_inputs=(-0.5, 0.0, 0.5, 1.0),
        train_eval_overlap_count=0,
        mode_entropy_ratio=0.88,
        representation_effective_rank_ratio=0.72,
        representation_variance=0.35,
        label_smoothing_epsilon=0.1,
        teacher_forcing_ratio=0.8,
        scheduled_sampling_enabled=True,
        teacher_forcing_end_ratio=0.2,
        hard_negative_mining_enabled=True,
        hard_negative_ratio=0.25,
        hard_negative_margin=0.2,
        gradient_accumulation_steps=4,
        micro_batch_size=8,
        data_parallel_world_size=2,
        effective_batch_size=64,
        loss_normalized_by_accum_steps=True,
        transfer_learning_enabled=True,
        source_checkpoint_sha256=VALID_SHA256,
        frozen_layer_ratio=0.5,
        target_domain_lr_scale=0.1,
    )
    report = validate_training_dynamics(spec)
    assert isinstance(report, TrainingDynamicsReport)
    assert report.passed is True
    assert report.effective_batch_size == 64
    assert report.checked_concepts == TRAINING_DYNAMICS_CONCEPTS
    assert len(report.activation_checks) == 4
    assert len(report.canonical_digest()) == 64

    contract = _build_contract_with_dynamics(spec)
    validated = validate_arch_optimizer_contract(contract)
    assert validated is contract
    canonical = contract.to_canonical_dict()
    assert "training_dynamics" in canonical
    assert len(contract.contract_digest()) == 64

    # Retrocompatibilidade quando training_dynamics=None
    legacy_contract = _build_contract_with_dynamics(None)
    validate_arch_optimizer_contract(legacy_contract)
    assert "training_dynamics" not in legacy_contract.to_canonical_dict()


@pytest.mark.parametrize(
    ("label", "spec", "expected_reason"),
    [
        (
            "underfitting_high_train_loss",
            TrainingDynamicsSpec(train_loss=3.2, val_loss=3.3, max_underfitting_train_loss=2.5),
            REASON_UNDERFITTING_DETECTED,
        ),
        (
            "underfitting_at_baseline_loss",
            TrainingDynamicsSpec(train_loss=2.30, val_loss=2.31, underfitting_baseline_loss=2.30),
            REASON_UNDERFITTING_DETECTED,
        ),
        (
            "vanishing_gradient",
            TrainingDynamicsSpec(min_grad_norm=1e-9, min_grad_norm_threshold=1e-6),
            REASON_VANISHING_GRADIENT_DETECTED,
        ),
        (
            "exploding_gradient",
            TrainingDynamicsSpec(max_grad_norm=250.0, max_grad_norm_threshold=100.0),
            REASON_EXPLODING_GRADIENT_DETECTED,
        ),
        (
            "dead_neurons_ratio_exceeded",
            TrainingDynamicsSpec(
                activation=ActivationKind.RELU,
                dead_neuron_ratio=0.45,
                max_dead_neuron_ratio=0.25,
            ),
            REASON_DEAD_NEURONS_DETECTED,
        ),
        (
            "data_leakage_overlap",
            TrainingDynamicsSpec(train_eval_overlap_count=3),
            REASON_DATA_LEAKAGE_DETECTED,
        ),
        (
            "data_leakage_feature_target",
            TrainingDynamicsSpec(feature_target_leakage_detected=True),
            REASON_DATA_LEAKAGE_DETECTED,
        ),
        (
            "data_leakage_temporal",
            TrainingDynamicsSpec(temporal_leakage_detected=True),
            REASON_DATA_LEAKAGE_DETECTED,
        ),
        (
            "mode_collapse",
            TrainingDynamicsSpec(mode_entropy_ratio=0.05, min_mode_entropy_ratio=0.20),
            REASON_MODE_COLLAPSE_DETECTED,
        ),
        (
            "representation_collapse_rank",
            TrainingDynamicsSpec(
                representation_effective_rank_ratio=0.02,
                min_representation_rank_ratio=0.10,
            ),
            REASON_REPRESENTATION_COLLAPSE_DETECTED,
        ),
        (
            "representation_collapse_variance",
            TrainingDynamicsSpec(
                representation_variance=1e-7,
                min_representation_variance=1e-4,
            ),
            REASON_REPRESENTATION_COLLAPSE_DETECTED,
        ),
        (
            "label_smoothing_excessive",
            TrainingDynamicsSpec(label_smoothing_epsilon=0.40, max_label_smoothing_epsilon=0.25),
            REASON_INVALID_LABEL_SMOOTHING,
        ),
        (
            "label_smoothing_negative",
            TrainingDynamicsSpec(label_smoothing_epsilon=-0.05),
            REASON_INVALID_LABEL_SMOOTHING,
        ),
        (
            "teacher_forcing_unmitigated_full",
            TrainingDynamicsSpec(teacher_forcing_ratio=1.0, scheduled_sampling_enabled=False),
            REASON_INVALID_TEACHER_FORCING,
        ),
        (
            "teacher_forcing_invalid_decay_schedule",
            TrainingDynamicsSpec(
                teacher_forcing_ratio=0.5,
                scheduled_sampling_enabled=True,
                teacher_forcing_end_ratio=0.8,
            ),
            REASON_INVALID_TEACHER_FORCING,
        ),
        (
            "hard_negative_mining_ratio_excessive",
            TrainingDynamicsSpec(
                hard_negative_mining_enabled=True,
                hard_negative_ratio=0.75,
                max_hard_negative_ratio=0.50,
            ),
            REASON_INVALID_HARD_NEGATIVE_MINING,
        ),
        (
            "hard_negative_mining_disabled_with_positive_ratio",
            TrainingDynamicsSpec(
                hard_negative_mining_enabled=False,
                hard_negative_ratio=0.2,
            ),
            REASON_INVALID_HARD_NEGATIVE_MINING,
        ),
        (
            "gradient_accumulation_unnormalized_loss",
            TrainingDynamicsSpec(
                gradient_accumulation_steps=4,
                loss_normalized_by_accum_steps=False,
            ),
            REASON_INVALID_GRADIENT_ACCUMULATION,
        ),
        (
            "gradient_accumulation_effective_batch_mismatch",
            TrainingDynamicsSpec(
                gradient_accumulation_steps=4,
                micro_batch_size=8,
                data_parallel_world_size=2,
                effective_batch_size=32,
            ),
            REASON_INVALID_GRADIENT_ACCUMULATION,
        ),
        (
            "transfer_learning_missing_source_checkpoint",
            TrainingDynamicsSpec(
                transfer_learning_enabled=True,
                source_checkpoint_sha256=None,
            ),
            REASON_INVALID_TRANSFER_LEARNING,
        ),
        (
            "transfer_learning_all_layers_frozen",
            TrainingDynamicsSpec(
                transfer_learning_enabled=True,
                source_checkpoint_sha256=VALID_SHA256,
                frozen_layer_ratio=1.0,
            ),
            REASON_INVALID_TRANSFER_LEARNING,
        ),
        (
            "transfer_learning_excessive_lr_scale",
            TrainingDynamicsSpec(
                transfer_learning_enabled=True,
                source_checkpoint_sha256=VALID_SHA256,
                target_domain_lr_scale=2.5,
                max_target_domain_lr_scale=1.0,
            ),
            REASON_INVALID_TRANSFER_LEARNING,
        ),
        (
            "activation_probe_nan_rejected",
            TrainingDynamicsSpec(
                activation=ActivationKind.GELU,
                activation_probe_inputs=(0.1, float("nan"), 0.5),
            ),
            REASON_NON_FINITE_VALUE,
        ),
        (
            "activation_probe_relu_dead_neurons_rejected",
            TrainingDynamicsSpec(
                activation=ActivationKind.RELU,
                activation_probe_inputs=(-3.0, -2.0, -1.0, 0.5),
                max_dead_neuron_ratio=0.25,
            ),
            REASON_ACTIVATION_DEAD_NEURON_DETECTED,
        ),
    ],
)
def test_consumer_gate_rejects_unmitigated_training_pathology(
    label: str,
    spec: TrainingDynamicsSpec,
    expected_reason: str,
) -> None:
    """Gate consumidor validate_arch_optimizer_contract falha fechado sob qualquer patologia."""
    contract = _build_contract_with_dynamics(spec)
    with pytest.raises(PretrainingArchContractError) as exc:
        validate_arch_optimizer_contract(contract)
    assert exc.value.reason == expected_reason, f"Falha no cenário {label!r}: {exc.value.reason}"


def test_consumer_gate_rejects_non_finite_training_dynamics_fields() -> None:
    """Campos NaN/Inf em TrainingDynamicsSpec são rejeitados fail-closed pelo gate consumidor."""
    for bad_spec in (
        TrainingDynamicsSpec(train_loss=float("nan")),
        TrainingDynamicsSpec(max_grad_norm=float("inf")),
        TrainingDynamicsSpec(mode_entropy_ratio=float("-inf")),
    ):
        contract = _build_contract_with_dynamics(bad_spec)
        with pytest.raises(PretrainingArchContractError) as exc:
            validate_arch_optimizer_contract(contract)
        assert exc.value.reason == REASON_NON_FINITE_VALUE


def test_consumer_gate_rejects_invalid_training_dynamics_type_and_distributed_mismatch() -> None:
    """Rejeita tipo inválido em training_dynamics e divergência de gradient_accumulation_steps."""
    bad_type_contract = _build_contract_with_dynamics("not-a-spec")  # type: ignore[arg-type]
    with pytest.raises(PretrainingArchContractError) as exc_type:
        validate_arch_optimizer_contract(bad_type_contract)
    assert exc_type.value.reason == REASON_INVALID_TRAINING_DYNAMICS_SPEC

    mismatch_contract = _build_contract_with_dynamics(
        TrainingDynamicsSpec(gradient_accumulation_steps=4, micro_batch_size=2),
        distributed_training=DistributedTrainingSpec(
            world_size=1,
            dp_degree=1,
            tp_degree=1,
            pp_degree=1,
            gradient_accumulation_steps=2,
        ),
    )
    with pytest.raises(PretrainingArchContractError) as exc_mismatch:
        validate_arch_optimizer_contract(mismatch_contract)
    assert exc_mismatch.value.reason == REASON_DISTRIBUTED_GRAD_ACCUM_MISMATCH
    assert not math.isnan(mismatch_contract.training_dynamics.train_loss)  # type: ignore[union-attr]


@pytest.mark.parametrize(
    "bad_digest",
    [
        "aa" + (" " * 60) + "bb",
        ("a" * 60) + "\t\nbb",
        ("a" * 63) + "\n",
        "\t" + ("a" * 63),
        "A" * 64,
        ("a" * 63) + "F",
    ],
)
def test_training_dynamics_rejects_non_strict_sha256_digests(bad_digest: str) -> None:
    """Rejeita whitespace interno, tabs/newlines e hex maiúsculo em digests SHA-256."""
    from arkhe_runtime.training_dynamics_contract import (
        ActivationKind,
        TrainingDynamicsContractError,
        TrainingDynamicsReport,
    )

    bad_spec = TrainingDynamicsSpec(
        transfer_learning_enabled=True,
        source_checkpoint_sha256=bad_digest,
    )
    with pytest.raises(TrainingDynamicsContractError):
        bad_spec.to_canonical_dict()

    bad_report = TrainingDynamicsReport(
        passed=True,
        activation=ActivationKind.GELU,
        effective_batch_size=8,
        checked_concepts=("transfer_learning",),
        spec_digest=bad_digest,
    )
    with pytest.raises(TrainingDynamicsContractError):
        bad_report.to_canonical_dict()


@pytest.mark.parametrize("missing_invariant", [None, ""])
def test_pretraining_arch_contract_except_branches_fallback_invariant(
    monkeypatch: pytest.MonkeyPatch,
    missing_invariant: str | None,
) -> None:
    """Garante fallback explícito de invariante nos 4 ramos except quando exc.invariant é ausente."""
    arch = ArchitectureSpec(
        scale_tier=ScaleTier.LOCAL_FIRST,
        architecture_family="dense_transformer",
        total_params=3_000_000_000,
        active_params=3_000_000_000,
        attention_type="GQA",
        qk_norm=True,
        qat_or_bitllm_compatible=True,
        mup_enabled=True,
        router_z_loss_coeff=0.0,
    )

    def _raise_arch_err(*_args: object, **_kwargs: object) -> object:
        err = ArchExpressivityContractError("falha simulada ARCH-G1", reason="sim_arch_g1")
        err.invariant = missing_invariant
        raise err

    # 1 e 2: ArchitectureSpec.validate() e ArchitectureSpec.to_canonical_dict()
    with monkeypatch.context() as mp:
        mp.setattr(
            pretraining_arch_contract,
            "validate_arch_expressivity_declaration",
            _raise_arch_err,
        )
        with pytest.raises(PretrainingArchContractError) as exc_validate:
            arch.validate()
        assert exc_validate.value.reason == "sim_arch_g1"
        assert exc_validate.value.invariant == ARCH_G1_INVARIANT

        with pytest.raises(PretrainingArchContractError) as exc_canonical:
            arch.to_canonical_dict()
        assert exc_canonical.value.reason == "sim_arch_g1"
        assert exc_canonical.value.invariant == ARCH_G1_INVARIANT

    # 3: _validate_scale_tier_and_architecture() no ramo ScaleTier.FRONTIER_MOE
    frontier_contract = PretrainingArchitectureOptimizerContract(
        architecture=ArchitectureSpec(
            scale_tier=ScaleTier.FRONTIER_MOE,
            architecture_family="moe",
            total_params=40_000_000_000,
            active_params=4_000_000_000,
            attention_type="GQA",
            qk_norm=True,
            qat_or_bitllm_compatible=True,
            mup_enabled=True,
            router_z_loss_coeff=1e-2,
        ),
        mup_coordinate_check=MuPCoordinateCheckSpec(
            mup_enabled=True,
            coordinate_check_passed=True,
            transfer_ladder_scales_m=(50, 200, 500),
            optimal_lr_drift=0.02,
            max_optimal_lr_drift=0.05,
            hyperparams_exported=True,
        ),
        optimizer_partition=OptimizerPartitionSpec(
            lr_schedule="WSD",
            warmup_steps=1_000,
            stable_steps=20_000,
            decay_steps=4_000,
            muon_param_groups=("hidden_2d_attn_proj", "hidden_2d_mlp_weights"),
            adamw_param_groups=("token_embeddings", "lm_head", "rmsnorm_1d", "bias_1d"),
        ),
        numeric_precision=NumericPrecisionSpec(
            compute_dtype="BF16",
            master_accumulator_dtype="FP32",
            z_loss_coeff=1e-4,
        ),
    )
    with monkeypatch.context() as mp:
        mp.setattr(
            pretraining_arch_contract,
            "validate_architecture_family_for_scale_tier",
            _raise_arch_err,
        )
        with pytest.raises(PretrainingArchContractError) as exc_frontier:
            validate_arch_optimizer_contract(frontier_contract)
        assert exc_frontier.value.reason == "sim_arch_g1"
        assert exc_frontier.value.invariant == ARCH_G1_INVARIANT

    # 4: validate_arch_optimizer_contract() no ramo training_dynamics
    def _raise_dynamics_err(*_args: object, **_kwargs: object) -> object:
        err = TrainingDynamicsContractError("falha simulada dinâmica", reason="sim_dynamics")
        err.invariant = missing_invariant
        raise err

    dynamics_contract = _build_contract_with_dynamics(TrainingDynamicsSpec())
    with monkeypatch.context() as mp:
        mp.setattr(
            pretraining_arch_contract,
            "validate_training_dynamics",
            _raise_dynamics_err,
        )
        with pytest.raises(PretrainingArchContractError) as exc_dynamics:
            validate_arch_optimizer_contract(dynamics_contract)
        assert exc_dynamics.value.reason == "sim_dynamics"
        assert exc_dynamics.value.invariant == TRAINING_DYNAMICS_INVARIANT


def test_pretraining_arch_contract_except_branches_preserve_explicit_invariant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Preserva exc.invariant explícito nos ramos except sem sobrescrever com o fallback."""
    dynamics_contract = _build_contract_with_dynamics(TrainingDynamicsSpec())

    def _raise_custom_dynamics(*_args: object, **_kwargs: object) -> object:
        raise TrainingDynamicsContractError(
            "falha customizada",
            reason="sim_custom_dynamics",
            invariant="F0-CUSTOM",
        )

    monkeypatch.setattr(
        pretraining_arch_contract,
        "validate_training_dynamics",
        _raise_custom_dynamics,
    )
    with pytest.raises(PretrainingArchContractError) as exc:
        validate_arch_optimizer_contract(dynamics_contract)
    assert exc.value.reason == "sim_custom_dynamics"
    assert exc.value.invariant == "F0-CUSTOM"


def test_pretraining_arch_contract_error_normalizes_none_invariant(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PretrainingArchContractError normaliza invariant=None para F0-I03 na construção e usa fallback por domínio na propagação."""
    err = PretrainingArchContractError("msg", invariant=None)
    assert err.invariant == "F0-I03"

    err_explicit = PretrainingArchContractError("msg", invariant="ARCH-G1")
    assert err_explicit.invariant == "ARCH-G1"

    def _raise_dynamics_without_invariant(_spec: TrainingDynamicsSpec) -> None:
        exc = TrainingDynamicsContractError("falha de dinâmica sem invariante", reason="dyn_none")
        exc.invariant = None
        raise exc

    monkeypatch.setattr(
        pretraining_arch_contract,
        "validate_training_dynamics",
        _raise_dynamics_without_invariant,
    )
    contract = _build_contract_with_dynamics(TrainingDynamicsSpec())
    with pytest.raises(PretrainingArchContractError) as exc_dyn:
        validate_arch_optimizer_contract(contract)
    assert exc_dyn.value.reason == "dyn_none"
    assert exc_dyn.value.invariant == TRAINING_DYNAMICS_INVARIANT

    def _raise_arch_without_invariant(_decl: object) -> None:
        exc = ArchExpressivityContractError(
            "falha de expressividade sem invariante",
            reason="arch_none",
        )
        exc.invariant = None
        raise exc

    monkeypatch.setattr(
        pretraining_arch_contract,
        "validate_arch_expressivity_declaration",
        _raise_arch_without_invariant,
    )
    with pytest.raises(PretrainingArchContractError) as exc_arch:
        contract.architecture.validate()
    assert exc_arch.value.reason == "arch_none"
    assert exc_arch.value.invariant == ARCH_G1_INVARIANT
