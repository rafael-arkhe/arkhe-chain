"""Contrato executável F0.1 de dinâmica de treinamento e funções de ativação (F1).

Implementa validadores determinísticos fail-closed para os 12 conceitos críticos
de dinâmica de treinamento (`Underfitting`, `Vanishing Gradient`,
`Exploding Gradient`, `Dead Neurons`, `Data Leakage`, `Mode Collapse`,
`Representation Collapse`, `Label Smoothing`, `Teacher Forcing`,
`Hard Negative Mining`, `Gradient Accumulation` e `Transfer Learning`) e para
avaliação numérica determinística de `sigmoid`, `tanh`, `relu` e `gelu` com
derivadas analíticas e detecção de saturação / *dead neurons*.

Sem acoplamento a PyTorch/JAX; todas as entradas não finitas (`NaN`, `Inf`),
booleanos em campos numéricos e valores fora de domínio são rejeitados de forma
determinística (F0.1), sem depender de `assert` (seguro sob `python3 -O`).
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from arkhe_runtime.eval_receipt import normalize_canonical_float
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)

TRAINING_DYNAMICS_CONTRACT_SCHEMA_VERSION = "arkhe.f1.training-dynamics-contract.v1"
TRAINING_DYNAMICS_INVARIANT = "F0-I03"

TRAINING_DYNAMICS_CONCEPTS: tuple[str, ...] = (
    "underfitting",
    "vanishing_gradient",
    "exploding_gradient",
    "dead_neurons",
    "data_leakage",
    "mode_collapse",
    "representation_collapse",
    "label_smoothing",
    "teacher_forcing",
    "hard_negative_mining",
    "gradient_accumulation",
    "transfer_learning",
)

DEFAULT_MAX_UNDERFITTING_TRAIN_LOSS = 2.5
DEFAULT_MIN_GRAD_NORM_THRESHOLD = 1e-6
DEFAULT_MAX_GRAD_NORM_THRESHOLD = 100.0
DEFAULT_MAX_DEAD_NEURON_RATIO = 0.25
DEFAULT_MIN_MODE_ENTROPY_RATIO = 0.20
DEFAULT_MIN_REPRESENTATION_RANK_RATIO = 0.10
DEFAULT_MIN_REPRESENTATION_VARIANCE = 1e-4
DEFAULT_MAX_LABEL_SMOOTHING_EPSILON = 0.25
DEFAULT_MAX_HARD_NEGATIVE_RATIO = 0.50
DEFAULT_MAX_GRADIENT_ACCUMULATION_STEPS = 1024
DEFAULT_MAX_TARGET_DOMAIN_LR_SCALE = 1.0
DEFAULT_SATURATION_DERIVATIVE_THRESHOLD = 1e-3
DEFAULT_MAX_SATURATED_ACTIVATION_RATIO = 0.50

REASON_INVALID_TRAINING_DYNAMICS_SPEC = "invalid_training_dynamics_spec"
REASON_NON_FINITE_VALUE = "non_finite_training_dynamics_value"
REASON_INVALID_ACTIVATION_KIND = "invalid_activation_kind"
REASON_ACTIVATION_SATURATION_DETECTED = "activation_saturation_detected"
REASON_ACTIVATION_DEAD_NEURON_DETECTED = "activation_dead_neuron_detected"
REASON_UNDERFITTING_DETECTED = "underfitting_detected"
REASON_VANISHING_GRADIENT_DETECTED = "vanishing_gradient_detected"
REASON_EXPLODING_GRADIENT_DETECTED = "exploding_gradient_detected"
REASON_DEAD_NEURONS_DETECTED = "dead_neurons_detected"
REASON_DATA_LEAKAGE_DETECTED = "data_leakage_detected"
REASON_MODE_COLLAPSE_DETECTED = "mode_collapse_detected"
REASON_REPRESENTATION_COLLAPSE_DETECTED = "representation_collapse_detected"
REASON_INVALID_LABEL_SMOOTHING = "invalid_label_smoothing"
REASON_INVALID_TEACHER_FORCING = "invalid_teacher_forcing"
REASON_INVALID_HARD_NEGATIVE_MINING = "invalid_hard_negative_mining"
REASON_INVALID_GRADIENT_ACCUMULATION = "invalid_gradient_accumulation"
REASON_INVALID_TRANSFER_LEARNING = "invalid_transfer_learning"
REASON_DISTRIBUTED_GRAD_ACCUM_MISMATCH = "training_dynamics_distributed_grad_accum_mismatch"

_SQRT_2 = math.sqrt(2.0)
_INV_SQRT_2PI = 1.0 / math.sqrt(2.0 * math.pi)


class ActivationKind(str, Enum):
    """Funções de ativação neurais suportadas pelo contrato numérico F0.1."""

    SIGMOID = "sigmoid"
    TANH = "tanh"
    RELU = "relu"
    GELU = "gelu"


class TrainingDynamicsContractError(ExperimentContractError):
    """Erro fail-closed de violação do contrato de dinâmica de treinamento e ativações."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "training_dynamics_contract_violation",
        invariant: str = TRAINING_DYNAMICS_INVARIANT,
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


def _require_bool(value: Any, field_name: str, *, reason: str | None = None) -> bool:
    if not isinstance(value, bool):
        raise TrainingDynamicsContractError(
            f"Campo booleano '{field_name}' inválido: {value!r}.",
            reason=reason or REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )
    return value


def _require_finite_scalar(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TrainingDynamicsContractError(
            f"Campo numérico F0.1 '{field_name}' inválido (esperado escalar finito): {value!r}.",
            reason=REASON_NON_FINITE_VALUE,
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise TrainingDynamicsContractError(
            f"Campo numérico F0.1 '{field_name}' não finito rejeitado (NaN/Inf): {value!r}.",
            reason=REASON_NON_FINITE_VALUE,
        )
    return normalize_canonical_float(fval, field_name=field_name)


def _require_non_negative_int(value: Any, field_name: str, *, reason: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise TrainingDynamicsContractError(
            f"Campo inteiro '{field_name}' deve ser não negativo: {value!r}.",
            reason=reason,
        )
    return int(value)


def _require_positive_int(value: Any, field_name: str, *, reason: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise TrainingDynamicsContractError(
            f"Campo inteiro '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=reason,
        )
    return int(value)


def _require_hex64(value: Any, field_name: str, *, reason: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise TrainingDynamicsContractError(
            f"Campo '{field_name}' deve ser digest SHA-256 hexadecimal minúsculo de 64 caracteres: {value!r}.",
            reason=reason,
        )
    if any(ch not in "0123456789abcdef" for ch in value):
        raise TrainingDynamicsContractError(
            f"Campo '{field_name}' contém caracteres fora de hexadecimal minúsculo: {value!r}.",
            reason=reason,
        )
    return value


def _resolve_activation_kind(kind: ActivationKind | str) -> ActivationKind:
    if isinstance(kind, ActivationKind):
        return kind
    if isinstance(kind, str):
        cleaned = kind.strip().lower()
        try:
            return ActivationKind(cleaned)
        except ValueError as exc:
            raise TrainingDynamicsContractError(
                f"Função de ativação desconhecida: {kind!r}. "
                f"Suportadas: {[item.value for item in ActivationKind]}.",
                reason=REASON_INVALID_ACTIVATION_KIND,
            ) from exc
    raise TrainingDynamicsContractError(
        f"Tipo inválido para função de ativação: {kind!r}.",
        reason=REASON_INVALID_ACTIVATION_KIND,
    )


def activation_value(kind: ActivationKind | str, x: float) -> float:
    """Avalia `sigmoid`, `tanh`, `relu` ou `gelu` com estabilidade numérica e disciplina F0.1."""
    resolved = _resolve_activation_kind(kind)
    xv = _require_finite_scalar(x, "x")

    if resolved is ActivationKind.SIGMOID:
        if xv >= 0.0:
            out = 1.0 / (1.0 + math.exp(-xv))
        else:
            ex = math.exp(xv)
            out = ex / (1.0 + ex)
        return normalize_canonical_float(out, field_name="sigmoid(x)")

    if resolved is ActivationKind.TANH:
        return normalize_canonical_float(math.tanh(xv), field_name="tanh(x)")

    if resolved is ActivationKind.RELU:
        return normalize_canonical_float(xv if xv > 0.0 else 0.0, field_name="relu(x)")

    if resolved is ActivationKind.GELU:
        out = 0.5 * xv * (1.0 + math.erf(xv / _SQRT_2))
        return normalize_canonical_float(out, field_name="gelu(x)")

    raise TrainingDynamicsContractError(
        f"Função de ativação não suportada: {resolved!r}.",
        reason=REASON_INVALID_ACTIVATION_KIND,
    )


def activation_derivative(kind: ActivationKind | str, x: float) -> float:
    """Avalia a derivada analítica de `sigmoid`, `tanh`, `relu` ou `gelu` (F0.1)."""
    resolved = _resolve_activation_kind(kind)
    xv = _require_finite_scalar(x, "x")

    if resolved is ActivationKind.SIGMOID:
        sig = activation_value(ActivationKind.SIGMOID, xv)
        return normalize_canonical_float(sig * (1.0 - sig), field_name="sigmoid'(x)")

    if resolved is ActivationKind.TANH:
        th = math.tanh(xv)
        return normalize_canonical_float(1.0 - th * th, field_name="tanh'(x)")

    if resolved is ActivationKind.RELU:
        return normalize_canonical_float(1.0 if xv > 0.0 else 0.0, field_name="relu'(x)")

    if resolved is ActivationKind.GELU:
        cdf = 0.5 * (1.0 + math.erf(xv / _SQRT_2))
        pdf = math.exp(-0.5 * xv * xv) * _INV_SQRT_2PI
        return normalize_canonical_float(cdf + xv * pdf, field_name="gelu'(x)")

    raise TrainingDynamicsContractError(
        f"Função de ativação não suportada: {resolved!r}.",
        reason=REASON_INVALID_ACTIVATION_KIND,
    )


@dataclass(frozen=True)
class ActivationGradientCheck:
    """Resultado imutável da verificação numérica de ativação e derivada em um ponto."""

    activation: ActivationKind
    input_value: float
    output_value: float
    derivative_value: float
    is_saturated: bool
    is_dead_neuron: bool

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o resultado da verificação de ativação em dicionário canônico."""
        resolved = _resolve_activation_kind(self.activation)
        x = _require_finite_scalar(self.input_value, "input_value")
        y = _require_finite_scalar(self.output_value, "output_value")
        dy = _require_finite_scalar(self.derivative_value, "derivative_value")
        saturated = _require_bool(self.is_saturated, "is_saturated")
        dead = _require_bool(self.is_dead_neuron, "is_dead_neuron")
        return {
            "activation": resolved.value,
            "derivative_value": round(dy, 12),
            "input_value": round(x, 12),
            "is_dead_neuron": dead,
            "is_saturated": saturated,
            "output_value": round(y, 12),
        }


def check_activation_gradient(
    kind: ActivationKind | str,
    x: float,
    *,
    saturation_threshold: float = DEFAULT_SATURATION_DERIVATIVE_THRESHOLD,
) -> ActivationGradientCheck:
    """Verifica valor, derivada, saturação e *dead neuron* para um ponto escalar."""
    resolved = _resolve_activation_kind(kind)
    xv = _require_finite_scalar(x, "x")
    sat_thresh = _require_finite_scalar(saturation_threshold, "saturation_threshold")
    if sat_thresh <= 0.0:
        raise TrainingDynamicsContractError(
            f"saturation_threshold deve ser estritamente positivo: {saturation_threshold!r}.",
            reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )

    yv = activation_value(resolved, xv)
    dyv = activation_derivative(resolved, xv)

    is_dead = resolved is ActivationKind.RELU and xv <= 0.0
    if resolved in (ActivationKind.SIGMOID, ActivationKind.TANH):
        is_saturated = abs(dyv) < sat_thresh
    elif resolved is ActivationKind.GELU:
        is_saturated = xv < 0.0 and abs(dyv) < sat_thresh
    else:
        is_saturated = False

    return ActivationGradientCheck(
        activation=resolved,
        input_value=xv,
        output_value=yv,
        derivative_value=dyv,
        is_saturated=is_saturated,
        is_dead_neuron=is_dead,
    )


def evaluate_activation_batch(
    kind: ActivationKind | str,
    values: Sequence[float],
    *,
    saturation_threshold: float = DEFAULT_SATURATION_DERIVATIVE_THRESHOLD,
    max_saturated_ratio: float = DEFAULT_MAX_SATURATED_ACTIVATION_RATIO,
    max_dead_ratio: float = DEFAULT_MAX_DEAD_NEURON_RATIO,
    fail_on_pathology: bool = True,
) -> tuple[ActivationGradientCheck, ...]:
    """Avalia um lote de entradas de ativação, falhando fechado sob patologia."""
    resolved = _resolve_activation_kind(kind)
    if isinstance(values, (str, bytes)) or not isinstance(values, Sequence) or len(values) == 0:
        raise TrainingDynamicsContractError(
            "values deve ser uma sequência não vazia de escalares finitos.",
            reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )
    max_sat = _require_finite_scalar(max_saturated_ratio, "max_saturated_ratio")
    max_dead = _require_finite_scalar(max_dead_ratio, "max_dead_ratio")
    if not (0.0 <= max_sat <= 1.0):
        raise TrainingDynamicsContractError(
            f"max_saturated_ratio deve estar em [0.0, 1.0]: {max_saturated_ratio!r}.",
            reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )
    if not (0.0 <= max_dead <= 1.0):
        raise TrainingDynamicsContractError(
            f"max_dead_ratio deve estar em [0.0, 1.0]: {max_dead_ratio!r}.",
            reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )

    checks = tuple(
        check_activation_gradient(resolved, val, saturation_threshold=saturation_threshold)
        for val in values
    )
    total = float(len(checks))
    dead_ratio = sum(1 for item in checks if item.is_dead_neuron) / total
    sat_ratio = sum(1 for item in checks if item.is_saturated) / total

    if fail_on_pathology:
        if dead_ratio > max_dead:
            raise TrainingDynamicsContractError(
                f"Taxa de dead neurons ({dead_ratio:.4f}) em '{resolved.value}' excede "
                f"o limite fail-closed ({max_dead:.4f}).",
                reason=REASON_ACTIVATION_DEAD_NEURON_DETECTED,
            )
        if sat_ratio > max_sat:
            raise TrainingDynamicsContractError(
                f"Taxa de saturação ({sat_ratio:.4f}) em '{resolved.value}' excede "
                f"o limite fail-closed ({max_sat:.4f}).",
                reason=REASON_ACTIVATION_SATURATION_DETECTED,
            )
    return checks


@dataclass(frozen=True)
class TrainingDynamicsSpec:
    """Especificação imutável de telemetria e salvaguardas de dinâmica de treinamento."""

    # 1. Underfitting
    train_loss: float = 0.5
    val_loss: float = 0.55
    max_underfitting_train_loss: float = DEFAULT_MAX_UNDERFITTING_TRAIN_LOSS
    underfitting_baseline_loss: float | None = None

    # 2 & 3. Vanishing / Exploding Gradient
    min_grad_norm: float = 1e-3
    max_grad_norm: float = 1.0
    min_grad_norm_threshold: float = DEFAULT_MIN_GRAD_NORM_THRESHOLD
    max_grad_norm_threshold: float = DEFAULT_MAX_GRAD_NORM_THRESHOLD

    # 4. Dead Neurons & Ativações
    activation: ActivationKind | str = ActivationKind.GELU
    dead_neuron_ratio: float = 0.0
    max_dead_neuron_ratio: float = DEFAULT_MAX_DEAD_NEURON_RATIO
    activation_probe_inputs: tuple[float, ...] = ()
    saturation_derivative_threshold: float = DEFAULT_SATURATION_DERIVATIVE_THRESHOLD
    max_saturated_activation_ratio: float = DEFAULT_MAX_SATURATED_ACTIVATION_RATIO

    # 5. Data Leakage
    train_eval_overlap_count: int = 0
    feature_target_leakage_detected: bool = False
    temporal_leakage_detected: bool = False

    # 6. Mode Collapse
    mode_entropy_ratio: float = 0.85
    min_mode_entropy_ratio: float = DEFAULT_MIN_MODE_ENTROPY_RATIO

    # 7. Representation Collapse
    representation_effective_rank_ratio: float = 0.60
    min_representation_rank_ratio: float = DEFAULT_MIN_REPRESENTATION_RANK_RATIO
    representation_variance: float = 0.25
    min_representation_variance: float = DEFAULT_MIN_REPRESENTATION_VARIANCE

    # 8. Label Smoothing
    label_smoothing_epsilon: float = 0.0
    max_label_smoothing_epsilon: float = DEFAULT_MAX_LABEL_SMOOTHING_EPSILON

    # 9. Teacher Forcing
    teacher_forcing_ratio: float = 0.0
    scheduled_sampling_enabled: bool = False
    teacher_forcing_end_ratio: float | None = None

    # 10. Hard Negative Mining
    hard_negative_mining_enabled: bool = False
    hard_negative_ratio: float = 0.0
    max_hard_negative_ratio: float = DEFAULT_MAX_HARD_NEGATIVE_RATIO
    hard_negative_margin: float | None = None

    # 11. Gradient Accumulation
    gradient_accumulation_steps: int = 1
    micro_batch_size: int = 1
    data_parallel_world_size: int = 1
    effective_batch_size: int | None = None
    loss_normalized_by_accum_steps: bool = True

    # 12. Transfer Learning
    transfer_learning_enabled: bool = False
    source_checkpoint_sha256: str | None = None
    frozen_layer_ratio: float = 0.0
    target_domain_lr_scale: float = 1.0
    max_target_domain_lr_scale: float = DEFAULT_MAX_TARGET_DOMAIN_LR_SCALE

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação de dinâmica de treinamento em formato canônico JCS."""
        activation = _resolve_activation_kind(self.activation)
        train_loss = _require_finite_scalar(self.train_loss, "train_loss")
        val_loss = _require_finite_scalar(self.val_loss, "val_loss")
        max_underfit = _require_finite_scalar(
            self.max_underfitting_train_loss, "max_underfitting_train_loss"
        )
        baseline_loss = (
            None
            if self.underfitting_baseline_loss is None
            else _require_finite_scalar(
                self.underfitting_baseline_loss, "underfitting_baseline_loss"
            )
        )
        min_grad = _require_finite_scalar(self.min_grad_norm, "min_grad_norm")
        max_grad = _require_finite_scalar(self.max_grad_norm, "max_grad_norm")
        min_grad_thresh = _require_finite_scalar(
            self.min_grad_norm_threshold, "min_grad_norm_threshold"
        )
        max_grad_thresh = _require_finite_scalar(
            self.max_grad_norm_threshold, "max_grad_norm_threshold"
        )
        dead_ratio = _require_finite_scalar(self.dead_neuron_ratio, "dead_neuron_ratio")
        max_dead = _require_finite_scalar(self.max_dead_neuron_ratio, "max_dead_neuron_ratio")
        sat_thresh = _require_finite_scalar(
            self.saturation_derivative_threshold, "saturation_derivative_threshold"
        )
        max_sat = _require_finite_scalar(
            self.max_saturated_activation_ratio, "max_saturated_activation_ratio"
        )
        if isinstance(self.activation_probe_inputs, (str, bytes)) or not isinstance(
            self.activation_probe_inputs, Sequence
        ):
            raise TrainingDynamicsContractError(
                "activation_probe_inputs deve ser uma sequência de floats finitos.",
                reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
            )
        probes = [
            round(_require_finite_scalar(v, "activation_probe_inputs"), 9)
            for v in self.activation_probe_inputs
        ]
        overlap_count = _require_non_negative_int(
            self.train_eval_overlap_count,
            "train_eval_overlap_count",
            reason=REASON_DATA_LEAKAGE_DETECTED,
        )
        feat_leak = _require_bool(
            self.feature_target_leakage_detected,
            "feature_target_leakage_detected",
            reason=REASON_DATA_LEAKAGE_DETECTED,
        )
        temp_leak = _require_bool(
            self.temporal_leakage_detected,
            "temporal_leakage_detected",
            reason=REASON_DATA_LEAKAGE_DETECTED,
        )
        mode_ent = _require_finite_scalar(self.mode_entropy_ratio, "mode_entropy_ratio")
        min_mode_ent = _require_finite_scalar(self.min_mode_entropy_ratio, "min_mode_entropy_ratio")
        rep_rank = _require_finite_scalar(
            self.representation_effective_rank_ratio, "representation_effective_rank_ratio"
        )
        min_rep_rank = _require_finite_scalar(
            self.min_representation_rank_ratio, "min_representation_rank_ratio"
        )
        rep_var = _require_finite_scalar(self.representation_variance, "representation_variance")
        min_rep_var = _require_finite_scalar(
            self.min_representation_variance, "min_representation_variance"
        )
        ls_eps = _require_finite_scalar(self.label_smoothing_epsilon, "label_smoothing_epsilon")
        max_ls_eps = _require_finite_scalar(
            self.max_label_smoothing_epsilon, "max_label_smoothing_epsilon"
        )
        tf_ratio = _require_finite_scalar(self.teacher_forcing_ratio, "teacher_forcing_ratio")
        sched_samp = _require_bool(
            self.scheduled_sampling_enabled,
            "scheduled_sampling_enabled",
            reason=REASON_INVALID_TEACHER_FORCING,
        )
        tf_end = (
            None
            if self.teacher_forcing_end_ratio is None
            else _require_finite_scalar(self.teacher_forcing_end_ratio, "teacher_forcing_end_ratio")
        )
        hnm_enabled = _require_bool(
            self.hard_negative_mining_enabled,
            "hard_negative_mining_enabled",
            reason=REASON_INVALID_HARD_NEGATIVE_MINING,
        )
        hnm_ratio = _require_finite_scalar(self.hard_negative_ratio, "hard_negative_ratio")
        max_hnm_ratio = _require_finite_scalar(
            self.max_hard_negative_ratio, "max_hard_negative_ratio"
        )
        hnm_margin = (
            None
            if self.hard_negative_margin is None
            else _require_finite_scalar(self.hard_negative_margin, "hard_negative_margin")
        )
        grad_accum = _require_positive_int(
            self.gradient_accumulation_steps,
            "gradient_accumulation_steps",
            reason=REASON_INVALID_GRADIENT_ACCUMULATION,
        )
        micro_bs = _require_positive_int(
            self.micro_batch_size,
            "micro_batch_size",
            reason=REASON_INVALID_GRADIENT_ACCUMULATION,
        )
        dp_ws = _require_positive_int(
            self.data_parallel_world_size,
            "data_parallel_world_size",
            reason=REASON_INVALID_GRADIENT_ACCUMULATION,
        )
        eff_bs = (
            None
            if self.effective_batch_size is None
            else _require_positive_int(
                self.effective_batch_size,
                "effective_batch_size",
                reason=REASON_INVALID_GRADIENT_ACCUMULATION,
            )
        )
        loss_norm = _require_bool(
            self.loss_normalized_by_accum_steps,
            "loss_normalized_by_accum_steps",
            reason=REASON_INVALID_GRADIENT_ACCUMULATION,
        )
        tl_enabled = _require_bool(
            self.transfer_learning_enabled,
            "transfer_learning_enabled",
            reason=REASON_INVALID_TRANSFER_LEARNING,
        )
        src_sha = (
            None
            if self.source_checkpoint_sha256 is None
            else _require_hex64(
                self.source_checkpoint_sha256,
                "source_checkpoint_sha256",
                reason=REASON_INVALID_TRANSFER_LEARNING,
            )
        )
        frozen_ratio = _require_finite_scalar(self.frozen_layer_ratio, "frozen_layer_ratio")
        lr_scale = _require_finite_scalar(self.target_domain_lr_scale, "target_domain_lr_scale")
        max_lr_scale = _require_finite_scalar(
            self.max_target_domain_lr_scale, "max_target_domain_lr_scale"
        )

        return {
            "activation": activation.value,
            "activation_probe_inputs": probes,
            "data_parallel_world_size": dp_ws,
            "dead_neuron_ratio": round(dead_ratio, 9),
            "effective_batch_size": eff_bs,
            "feature_target_leakage_detected": feat_leak,
            "frozen_layer_ratio": round(frozen_ratio, 9),
            "gradient_accumulation_steps": grad_accum,
            "hard_negative_margin": None if hnm_margin is None else round(hnm_margin, 9),
            "hard_negative_mining_enabled": hnm_enabled,
            "hard_negative_ratio": round(hnm_ratio, 9),
            "label_smoothing_epsilon": round(ls_eps, 9),
            "loss_normalized_by_accum_steps": loss_norm,
            "max_dead_neuron_ratio": round(max_dead, 9),
            "max_grad_norm": round(max_grad, 9),
            "max_grad_norm_threshold": round(max_grad_thresh, 9),
            "max_hard_negative_ratio": round(max_hnm_ratio, 9),
            "max_label_smoothing_epsilon": round(max_ls_eps, 9),
            "max_saturated_activation_ratio": round(max_sat, 9),
            "max_target_domain_lr_scale": round(max_lr_scale, 9),
            "max_underfitting_train_loss": round(max_underfit, 9),
            "micro_batch_size": micro_bs,
            "min_grad_norm": round(min_grad, 12),
            "min_grad_norm_threshold": round(min_grad_thresh, 12),
            "min_mode_entropy_ratio": round(min_mode_ent, 9),
            "min_representation_rank_ratio": round(min_rep_rank, 9),
            "min_representation_variance": round(min_rep_var, 12),
            "mode_entropy_ratio": round(mode_ent, 9),
            "representation_effective_rank_ratio": round(rep_rank, 9),
            "representation_variance": round(rep_var, 12),
            "saturation_derivative_threshold": round(sat_thresh, 12),
            "scheduled_sampling_enabled": sched_samp,
            "source_checkpoint_sha256": src_sha,
            "target_domain_lr_scale": round(lr_scale, 9),
            "teacher_forcing_end_ratio": None if tf_end is None else round(tf_end, 9),
            "teacher_forcing_ratio": round(tf_ratio, 9),
            "temporal_leakage_detected": temp_leak,
            "train_eval_overlap_count": overlap_count,
            "train_loss": round(train_loss, 9),
            "transfer_learning_enabled": tl_enabled,
            "underfitting_baseline_loss": (
                None if baseline_loss is None else round(baseline_loss, 9)
            ),
            "val_loss": round(val_loss, 9),
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) da especificação."""
        return sha256_jcs_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class TrainingDynamicsReport:
    """Relatório determinístico imutável de conformidade da dinâmica de treinamento."""

    passed: bool
    activation: ActivationKind
    effective_batch_size: int
    checked_concepts: tuple[str, ...]
    spec_digest: str
    activation_checks: tuple[ActivationGradientCheck, ...] = ()
    schema_version: str = TRAINING_DYNAMICS_CONTRACT_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o relatório em dicionário canônico JCS."""
        return {
            "activation": _resolve_activation_kind(self.activation).value,
            "activation_checks": [item.to_canonical_dict() for item in self.activation_checks],
            "checked_concepts": list(self.checked_concepts),
            "effective_batch_size": _require_positive_int(
                self.effective_batch_size,
                "effective_batch_size",
                reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
            ),
            "passed": _require_bool(self.passed, "passed"),
            "schema_version": self.schema_version,
            "spec_digest": _require_hex64(
                self.spec_digest, "spec_digest", reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC
            ),
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do relatório."""
        return sha256_jcs_canonical(self.to_canonical_dict())


def validate_training_dynamics(spec: TrainingDynamicsSpec) -> TrainingDynamicsReport:
    """Valida em modo fail-closed todos os 12 conceitos de dinâmica de treinamento."""
    if not isinstance(spec, TrainingDynamicsSpec):
        raise TrainingDynamicsContractError(
            "spec deve ser uma instância válida de TrainingDynamicsSpec.",
            reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )

    canonical = spec.to_canonical_dict()
    activation = ActivationKind(canonical["activation"])

    # 1. Underfitting
    train_loss = float(canonical["train_loss"])
    val_loss = float(canonical["val_loss"])
    max_underfit = float(canonical["max_underfitting_train_loss"])
    baseline_loss = canonical["underfitting_baseline_loss"]
    if train_loss < 0.0 or val_loss < 0.0 or max_underfit <= 0.0:
        raise TrainingDynamicsContractError(
            f"Parâmetros de loss inválidos: train_loss={train_loss}, val_loss={val_loss}, "
            f"max_underfitting_train_loss={max_underfit}.",
            reason=REASON_UNDERFITTING_DETECTED,
        )
    if train_loss > max_underfit:
        raise TrainingDynamicsContractError(
            f"Underfitting detectado: train_loss ({train_loss}) excede o limite "
            f"fail-closed ({max_underfit}).",
            reason=REASON_UNDERFITTING_DETECTED,
        )
    if baseline_loss is not None and train_loss >= float(baseline_loss):
        raise TrainingDynamicsContractError(
            f"Underfitting detectado: train_loss ({train_loss}) não supera a "
            f"baseline ({baseline_loss}).",
            reason=REASON_UNDERFITTING_DETECTED,
        )

    # 2 & 3. Vanishing / Exploding Gradient
    min_grad = float(canonical["min_grad_norm"])
    max_grad = float(canonical["max_grad_norm"])
    min_grad_thresh = float(canonical["min_grad_norm_threshold"])
    max_grad_thresh = float(canonical["max_grad_norm_threshold"])
    if min_grad_thresh <= 0.0 or max_grad_thresh <= min_grad_thresh:
        raise TrainingDynamicsContractError(
            "Limiares de norma de gradiente inválidos.",
            reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )
    if min_grad <= 0.0 or min_grad < min_grad_thresh:
        raise TrainingDynamicsContractError(
            f"Vanishing gradient detectado: min_grad_norm ({min_grad}) abaixo do "
            f"limiar fail-closed ({min_grad_thresh}).",
            reason=REASON_VANISHING_GRADIENT_DETECTED,
        )
    if max_grad > max_grad_thresh:
        raise TrainingDynamicsContractError(
            f"Exploding gradient detectado: max_grad_norm ({max_grad}) acima do "
            f"limiar fail-closed ({max_grad_thresh}).",
            reason=REASON_EXPLODING_GRADIENT_DETECTED,
        )
    if max_grad < min_grad:
        raise TrainingDynamicsContractError(
            f"max_grad_norm ({max_grad}) não pode ser menor que min_grad_norm ({min_grad}).",
            reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )

    # 4. Dead Neurons & Saturação de Ativações
    dead_ratio = float(canonical["dead_neuron_ratio"])
    max_dead = float(canonical["max_dead_neuron_ratio"])
    if not (0.0 <= dead_ratio <= 1.0) or not (0.0 <= max_dead <= 1.0):
        raise TrainingDynamicsContractError(
            f"dead_neuron_ratio ({dead_ratio}) e max_dead_neuron_ratio ({max_dead}) "
            "devem estar em [0.0, 1.0].",
            reason=REASON_DEAD_NEURONS_DETECTED,
        )
    if dead_ratio > max_dead:
        raise TrainingDynamicsContractError(
            f"Dead neurons detectados: dead_neuron_ratio ({dead_ratio}) excede "
            f"max_dead_neuron_ratio ({max_dead}).",
            reason=REASON_DEAD_NEURONS_DETECTED,
        )

    activation_checks: tuple[ActivationGradientCheck, ...] = ()
    if spec.activation_probe_inputs:
        activation_checks = evaluate_activation_batch(
            activation,
            spec.activation_probe_inputs,
            saturation_threshold=spec.saturation_derivative_threshold,
            max_saturated_ratio=spec.max_saturated_activation_ratio,
            max_dead_ratio=max_dead,
            fail_on_pathology=True,
        )

    # 5. Data Leakage
    if (
        int(canonical["train_eval_overlap_count"]) > 0
        or bool(canonical["feature_target_leakage_detected"])
        or bool(canonical["temporal_leakage_detected"])
    ):
        raise TrainingDynamicsContractError(
            "Data leakage detectado (sobreposição treino/avaliação, vazamento de alvo ou temporal).",
            reason=REASON_DATA_LEAKAGE_DETECTED,
        )

    # 6. Mode Collapse
    mode_ent = float(canonical["mode_entropy_ratio"])
    min_mode_ent = float(canonical["min_mode_entropy_ratio"])
    if not (0.0 <= mode_ent <= 1.0) or not (0.0 <= min_mode_ent <= 1.0):
        raise TrainingDynamicsContractError(
            "mode_entropy_ratio e min_mode_entropy_ratio devem estar em [0.0, 1.0].",
            reason=REASON_MODE_COLLAPSE_DETECTED,
        )
    if mode_ent < min_mode_ent:
        raise TrainingDynamicsContractError(
            f"Mode collapse detectado: mode_entropy_ratio ({mode_ent}) abaixo de "
            f"min_mode_entropy_ratio ({min_mode_ent}).",
            reason=REASON_MODE_COLLAPSE_DETECTED,
        )

    # 7. Representation Collapse
    rep_rank = float(canonical["representation_effective_rank_ratio"])
    min_rep_rank = float(canonical["min_representation_rank_ratio"])
    rep_var = float(canonical["representation_variance"])
    min_rep_var = float(canonical["min_representation_variance"])
    if not (0.0 <= rep_rank <= 1.0) or not (0.0 <= min_rep_rank <= 1.0):
        raise TrainingDynamicsContractError(
            "representation_effective_rank_ratio e min_representation_rank_ratio "
            "devem estar em [0.0, 1.0].",
            reason=REASON_REPRESENTATION_COLLAPSE_DETECTED,
        )
    if rep_rank < min_rep_rank or rep_var < min_rep_var:
        raise TrainingDynamicsContractError(
            f"Representation collapse detectado: rank_ratio={rep_rank} (min={min_rep_rank}), "
            f"variance={rep_var} (min={min_rep_var}).",
            reason=REASON_REPRESENTATION_COLLAPSE_DETECTED,
        )

    # 8. Label Smoothing
    ls_eps = float(canonical["label_smoothing_epsilon"])
    max_ls_eps = float(canonical["max_label_smoothing_epsilon"])
    if not (0.0 <= max_ls_eps < 1.0) or ls_eps < 0.0 or ls_eps >= 1.0 or ls_eps > max_ls_eps:
        raise TrainingDynamicsContractError(
            f"Label smoothing inválido: epsilon={ls_eps} fora de [0.0, {max_ls_eps}].",
            reason=REASON_INVALID_LABEL_SMOOTHING,
        )

    # 9. Teacher Forcing
    tf_ratio = float(canonical["teacher_forcing_ratio"])
    sched_samp = bool(canonical["scheduled_sampling_enabled"])
    tf_end = canonical["teacher_forcing_end_ratio"]
    if not (0.0 <= tf_ratio <= 1.0):
        raise TrainingDynamicsContractError(
            f"teacher_forcing_ratio ({tf_ratio}) deve estar em [0.0, 1.0].",
            reason=REASON_INVALID_TEACHER_FORCING,
        )
    if tf_ratio == 1.0 and not sched_samp:
        raise TrainingDynamicsContractError(
            "Teacher forcing 100% sem scheduled_sampling_enabled=True expõe o modelo a "
            "exposure bias não mitigado (rejeitado fail-closed).",
            reason=REASON_INVALID_TEACHER_FORCING,
        )
    if sched_samp and tf_end is not None:
        tf_end_f = float(tf_end)
        if tf_end_f < 0.0 or tf_end_f >= tf_ratio:
            raise TrainingDynamicsContractError(
                f"teacher_forcing_end_ratio ({tf_end_f}) deve estar em [0.0, teacher_forcing_ratio={tf_ratio}).",
                reason=REASON_INVALID_TEACHER_FORCING,
            )

    # 10. Hard Negative Mining
    hnm_enabled = bool(canonical["hard_negative_mining_enabled"])
    hnm_ratio = float(canonical["hard_negative_ratio"])
    max_hnm_ratio = float(canonical["max_hard_negative_ratio"])
    hnm_margin = canonical["hard_negative_margin"]
    if not (0.0 <= hnm_ratio <= 1.0) or not (0.0 < max_hnm_ratio <= 1.0):
        raise TrainingDynamicsContractError(
            "hard_negative_ratio e max_hard_negative_ratio fora do intervalo válido.",
            reason=REASON_INVALID_HARD_NEGATIVE_MINING,
        )
    if not hnm_enabled and hnm_ratio > 0.0:
        raise TrainingDynamicsContractError(
            "hard_negative_ratio > 0 exige hard_negative_mining_enabled=True.",
            reason=REASON_INVALID_HARD_NEGATIVE_MINING,
        )
    if hnm_enabled:
        if hnm_ratio <= 0.0 or hnm_ratio > max_hnm_ratio:
            raise TrainingDynamicsContractError(
                f"Hard negative mining inválido: hard_negative_ratio ({hnm_ratio}) deve estar "
                f"em (0.0, {max_hnm_ratio}].",
                reason=REASON_INVALID_HARD_NEGATIVE_MINING,
            )
        if hnm_margin is not None and float(hnm_margin) <= 0.0:
            raise TrainingDynamicsContractError(
                f"hard_negative_margin deve ser estritamente positivo: {hnm_margin!r}.",
                reason=REASON_INVALID_HARD_NEGATIVE_MINING,
            )

    # 11. Gradient Accumulation
    grad_accum = int(canonical["gradient_accumulation_steps"])
    micro_bs = int(canonical["micro_batch_size"])
    dp_ws = int(canonical["data_parallel_world_size"])
    loss_norm = bool(canonical["loss_normalized_by_accum_steps"])
    if grad_accum > DEFAULT_MAX_GRADIENT_ACCUMULATION_STEPS:
        raise TrainingDynamicsContractError(
            f"gradient_accumulation_steps ({grad_accum}) excede o limite máximo "
            f"({DEFAULT_MAX_GRADIENT_ACCUMULATION_STEPS}).",
            reason=REASON_INVALID_GRADIENT_ACCUMULATION,
        )
    if grad_accum > 1 and not loss_norm:
        raise TrainingDynamicsContractError(
            "Gradient accumulation com passos > 1 exige loss_normalized_by_accum_steps=True.",
            reason=REASON_INVALID_GRADIENT_ACCUMULATION,
        )
    computed_eff_bs = micro_bs * grad_accum * dp_ws
    declared_eff_bs = canonical["effective_batch_size"]
    if declared_eff_bs is not None and int(declared_eff_bs) != computed_eff_bs:
        raise TrainingDynamicsContractError(
            f"effective_batch_size declarado ({declared_eff_bs}) diverge de "
            f"micro_batch_size * gradient_accumulation_steps * data_parallel_world_size ({computed_eff_bs}).",
            reason=REASON_INVALID_GRADIENT_ACCUMULATION,
        )

    # 12. Transfer Learning
    tl_enabled = bool(canonical["transfer_learning_enabled"])
    src_sha = canonical["source_checkpoint_sha256"]
    frozen_ratio = float(canonical["frozen_layer_ratio"])
    lr_scale = float(canonical["target_domain_lr_scale"])
    max_lr_scale = float(canonical["max_target_domain_lr_scale"])
    if not (0.0 <= frozen_ratio <= 1.0) or lr_scale <= 0.0 or max_lr_scale <= 0.0:
        raise TrainingDynamicsContractError(
            "Parâmetros de transfer learning inválidos (frozen_layer_ratio ou lr_scale).",
            reason=REASON_INVALID_TRANSFER_LEARNING,
        )
    if not tl_enabled and frozen_ratio > 0.0:
        raise TrainingDynamicsContractError(
            "frozen_layer_ratio > 0 exige transfer_learning_enabled=True.",
            reason=REASON_INVALID_TRANSFER_LEARNING,
        )
    if tl_enabled:
        if src_sha is None:
            raise TrainingDynamicsContractError(
                "Transfer learning exige source_checkpoint_sha256 para rastreabilidade de linhagem.",
                reason=REASON_INVALID_TRANSFER_LEARNING,
            )
        if frozen_ratio >= 1.0:
            raise TrainingDynamicsContractError(
                "Transfer learning com frozen_layer_ratio >= 1.0 impede atualização de parâmetros.",
                reason=REASON_INVALID_TRANSFER_LEARNING,
            )
        if lr_scale > max_lr_scale:
            raise TrainingDynamicsContractError(
                f"target_domain_lr_scale ({lr_scale}) excede max_target_domain_lr_scale "
                f"({max_lr_scale}), risco de esquecimento catastrófico.",
                reason=REASON_INVALID_TRANSFER_LEARNING,
            )

    return TrainingDynamicsReport(
        passed=True,
        activation=activation,
        effective_batch_size=computed_eff_bs,
        checked_concepts=TRAINING_DYNAMICS_CONCEPTS,
        spec_digest=sha256_jcs_canonical(canonical),
        activation_checks=activation_checks,
    )


__all__ = [
    "DEFAULT_MAX_DEAD_NEURON_RATIO",
    "DEFAULT_MAX_GRADIENT_ACCUMULATION_STEPS",
    "DEFAULT_MAX_GRAD_NORM_THRESHOLD",
    "DEFAULT_MAX_HARD_NEGATIVE_RATIO",
    "DEFAULT_MAX_LABEL_SMOOTHING_EPSILON",
    "DEFAULT_MAX_SATURATED_ACTIVATION_RATIO",
    "DEFAULT_MAX_TARGET_DOMAIN_LR_SCALE",
    "DEFAULT_MAX_UNDERFITTING_TRAIN_LOSS",
    "DEFAULT_MIN_GRAD_NORM_THRESHOLD",
    "DEFAULT_MIN_MODE_ENTROPY_RATIO",
    "DEFAULT_MIN_REPRESENTATION_RANK_RATIO",
    "DEFAULT_MIN_REPRESENTATION_VARIANCE",
    "DEFAULT_SATURATION_DERIVATIVE_THRESHOLD",
    "REASON_ACTIVATION_DEAD_NEURON_DETECTED",
    "REASON_ACTIVATION_SATURATION_DETECTED",
    "REASON_DATA_LEAKAGE_DETECTED",
    "REASON_DEAD_NEURONS_DETECTED",
    "REASON_DISTRIBUTED_GRAD_ACCUM_MISMATCH",
    "REASON_EXPLODING_GRADIENT_DETECTED",
    "REASON_INVALID_ACTIVATION_KIND",
    "REASON_INVALID_GRADIENT_ACCUMULATION",
    "REASON_INVALID_HARD_NEGATIVE_MINING",
    "REASON_INVALID_LABEL_SMOOTHING",
    "REASON_INVALID_TEACHER_FORCING",
    "REASON_INVALID_TRAINING_DYNAMICS_SPEC",
    "REASON_INVALID_TRANSFER_LEARNING",
    "REASON_MODE_COLLAPSE_DETECTED",
    "REASON_NON_FINITE_VALUE",
    "REASON_REPRESENTATION_COLLAPSE_DETECTED",
    "REASON_UNDERFITTING_DETECTED",
    "REASON_VANISHING_GRADIENT_DETECTED",
    "TRAINING_DYNAMICS_CONCEPTS",
    "TRAINING_DYNAMICS_CONTRACT_SCHEMA_VERSION",
    "TRAINING_DYNAMICS_INVARIANT",
    "ActivationGradientCheck",
    "ActivationKind",
    "TrainingDynamicsContractError",
    "TrainingDynamicsReport",
    "TrainingDynamicsSpec",
    "activation_derivative",
    "activation_value",
    "check_activation_gradient",
    "evaluate_activation_batch",
    "validate_training_dynamics",
]
