"""Contrato executável de arquitetura, parametrização μP e otimização de pré-treinamento (F1).

Implementa a validação fail-closed acoplada ao `ExperimentContract` (`experiment_contract.py`)
para arquiteturas por faixa de escala (`10M–300M`, `1B–8B` local-first, `30B–70B+` MoE/híbrido),
coordinate check μP com escada de transferência de LR (`50M -> 200M -> 500M`), schedule `WSD`,
partição disjunta `Muon`/`AdamW` e disciplina numérica `BF16`/`FP8` com acumuladores `FP32` e
`z-loss`.

Sem acoplamento a PyTorch/JAX e sem replicar acumuladores de `arkhe-rsi-jax`.
"""

from __future__ import annotations

import math
import re
import unicodedata
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any

from arkhe_runtime.arch_expressivity_contract import (
    ALLOWED_FRONTIER_MOE_FAMILIES,
    ARCH_G1_INVARIANT,
    DEFAULT_ARCHITECTURE_FAMILY,
    DISGUISED_PURE_EXPRESSIVITY_MARKERS,
    REASON_ARCH_G1_DIGEST_MISMATCH,
    REASON_ARCH_G1_OUT_OF_CLASS_REJECTED,
    REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS,
    REASON_INVALID_EXPRESSIVITY_CLASS,
    REASON_MISSING_EXPRESSIVITY_CLASS,
    ArchExpressivityContractError,
    ArchExpressivityDeclaration,
    ExpressivityClass,
    has_disguised_hybrid_signals,
    validate_arch_expressivity_declaration,
    validate_architecture_family_for_scale_tier,
)
from arkhe_runtime.arch_expressivity_contract import (
    compute_arch_g1_digest as _compute_canonical_arch_g1_digest,
)
from arkhe_runtime.arch_expressivity_contract import (
    parse_expressivity_class as _parse_canonical_expressivity_class,
)
from arkhe_runtime.eval_receipt import (
    DEFAULT_MUP_NUMERIC_TOLERANCE,
    NumericTolerancePolicy,
    VerificationMode,
    normalize_canonical_float,
    verify_exact_digest,
    verify_numeric_within_tolerance,
)
from arkhe_runtime.experiment_contract import (
    ExperimentContractError,
    sha256_jcs_canonical,
)
from arkhe_runtime.model_artifact_manifest import (
    FORBIDDEN_PLACEHOLDER_TOKENS,
    REASON_FORBIDDEN_PLACEHOLDER_VALUE,
)
from arkhe_runtime.training_dynamics_contract import (
    REASON_DISTRIBUTED_GRAD_ACCUM_MISMATCH,
    REASON_INVALID_TRAINING_DYNAMICS_SPEC,
    TRAINING_DYNAMICS_INVARIANT,
    TrainingDynamicsContractError,
    TrainingDynamicsSpec,
    validate_training_dynamics,
)

PRETRAINING_ARCH_CONTRACT_SCHEMA_VERSION = "arkhe.f1.pretraining-arch-contract.v1"

ALLOWED_COMPUTE_DTYPES: frozenset[str] = frozenset({"BF16", "FP16", "FP8"})
COMPUTE_DTYPE_PARAM_BYTES: dict[str, float] = {"BF16": 2.0, "FP16": 2.0, "FP8": 1.0}
ALLOWED_LOSS_SCALING_MODES: frozenset[str] = frozenset({"none", "dynamic_grad_scaler"})
ALLOWED_FP8_SCALING_STRATEGIES: frozenset[str] = frozenset({"delayed_scaling", "current_scaling"})
REQUIRED_FP8_FORMAT = "E4M3_FWD_E5M2_BWD"
DEFAULT_FP16_INIT_SCALE = 65536.0
DEFAULT_FP8_AMAX_HISTORY_LEN = 16
DEFAULT_GRAD_CLIP_NORM = 1.0
REQUIRED_MASTER_ACCUMULATOR_DTYPE = "FP32"

REASON_INVALID_LOSS_SCALING_MODE = "invalid_loss_scaling_mode"
REASON_BF16_FORBIDS_LOSS_SCALING = "bf16_forbids_loss_scaling"
REASON_FP16_REQUIRES_DYNAMIC_GRAD_SCALER = "fp16_requires_dynamic_grad_scaler"
REASON_INVALID_LOSS_SCALING_INIT_SCALE = "invalid_loss_scaling_init_scale"
REASON_FP8_MISSING_SCALING_STRATEGY = "fp8_missing_scaling_strategy"
REASON_FP8_INVALID_SCALING_STRATEGY = "fp8_invalid_scaling_strategy"
REASON_FP8_INVALID_AMAX_HISTORY_LEN = "fp8_invalid_amax_history_len"
REASON_FP8_INVALID_FORMAT = "fp8_invalid_format"
REASON_NON_FP8_FORBIDS_FP8_FIELDS = "non_fp8_forbids_fp8_fields"
REASON_FP8_FORBIDS_LOSS_SCALING = "fp8_forbids_loss_scaling"
REASON_INVALID_GRAD_CLIP_NORM = "invalid_grad_clip_norm"
REASON_NON_FINITE_LOSS_OR_GRAD = "non_finite_loss_or_grad"
REQUIRED_LR_SCHEDULE = "WSD"
REQUIRED_LOCAL_FIRST_ATTENTION = "GQA"
REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M: tuple[int, ...] = (50, 200, 500)
MUP_COORDINATE_CHECK_MAX_DRIFT = 0.05
MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO = 1.25
ALLOWED_PARAMETERIZATION_MODES: frozenset[str] = frozenset({"mup", "sp"})

DEBUG_MUP_MIN_PARAMS = 10_000_000
DEBUG_MUP_MAX_PARAMS = 300_000_000
LOCAL_FIRST_MIN_PARAMS = 1_000_000_000
LOCAL_FIRST_MAX_PARAMS = 8_000_000_000
FRONTIER_MOE_MIN_PARAMS = 30_000_000_000

FORBIDDEN_MUON_GROUP_TOKENS: tuple[str, ...] = (
    "embed",
    "lm_head",
    "1d",
    "norm",
    "bias",
    "layernorm",
    "rmsnorm",
)

REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE = REASON_DISGUISED_HYBRID_EXPRESSIVITY_CLASS
REASON_ARCH_G1_MISSING_EXPRESSIVITY_CLASS = REASON_MISSING_EXPRESSIVITY_CLASS
REASON_ARCH_G1_INVALID_EXPRESSIVITY_CLASS = REASON_INVALID_EXPRESSIVITY_CLASS

DEFAULT_MAX_PIPELINE_BUBBLE_RATIO = 0.25
DEFAULT_RANK_SEED_STRIDE = 1009

REASON_DIST_INVALID_SPEC = "invalid_distributed_training_spec"
REASON_DIST_TOPOLOGY_MISMATCH = "distributed_topology_world_size_mismatch"
REASON_DIST_INVALID_GQA_RATIO = "distributed_invalid_gqa_head_ratio"
REASON_DIST_TP_MISSING_HEADS = "distributed_tp_requires_attention_heads"
REASON_DIST_TP_HEADS_NOT_DIVISIBLE = "distributed_tp_heads_not_divisible"
REASON_DIST_TP_KV_HEADS_NOT_DIVISIBLE = "distributed_tp_kv_heads_not_divisible"
REASON_DIST_VRAM_BUDGET_EXCEEDED = "distributed_vram_budget_exceeded"
REASON_DIST_PP_REQUIRES_SCHEDULE = "distributed_pp_requires_pipeline_schedule"
REASON_DIST_PIPELINE_SCHEDULE_WITHOUT_PP = "distributed_pipeline_schedule_without_pp"
REASON_DIST_PIPELINE_BUBBLE_EXCEEDED = "distributed_pipeline_bubble_exceeded"
REASON_DIST_NON_DETERMINISTIC_RANK_SEED = "distributed_non_deterministic_rank_seed"

HYBRID_EXPLICIT_STATE_FAMILY_TOKENS: frozenset[str] = frozenset(
    {
        "tool",
        "tools",
        "rag",
        "memory",
        "scratchpad",
        "retrieval",
        "external_state",
        "explicit_state",
        "agentic",
    }
)
HYBRID_EXTERNAL_QUALIFIER_TOKENS: frozenset[str] = frozenset(
    {
        "tool",
        "tools",
        "rag",
        "memory",
        "mem",
        "scratchpad",
        "index",
        "retrieval",
        "external",
        "explicit",
    }
)


ALLOWED_EXPRESSIVITY_CLASS_VALUES: frozenset[str] = frozenset(
    item.value for item in ExpressivityClass
)
PURE_NEURAL_EXPRESSIVITY_CLASSES: frozenset[ExpressivityClass] = frozenset(
    {
        ExpressivityClass.TC0,
        ExpressivityClass.TC0_SSM_LINEAR,
        ExpressivityClass.NC1,
    }
)
PROMOTABLE_EXPRESSIVITY_CLASSES: frozenset[ExpressivityClass] = frozenset(
    {
        ExpressivityClass.TC0,
        ExpressivityClass.TC0_SSM_LINEAR,
        ExpressivityClass.NC1,
        ExpressivityClass.HYBRID_EXPLICIT_STATE,
    }
)


class ScaleTier(str, Enum):
    """Faixas de escala suportadas pelo contrato de pré-treinamento."""

    DEBUG_MUP = "debug_mup"
    LOCAL_FIRST = "local_first"
    FRONTIER_MOE = "frontier_moe"


class ShardingStrategy(str, Enum):
    """Estratégias de sharding distribuído suportadas pelo contrato F1."""

    DDP = "ddp"
    ZERO_1 = "zero_1"
    ZERO_2 = "zero_2"
    ZERO_3 = "zero_3"
    FSDP_FULL_SHARD = "fsdp_full_shard"
    FSDP_SHARD_GRAD_OP = "fsdp_shard_grad_op"


class PipelineSchedule(str, Enum):
    """Escalonamentos de pipeline parallelism suportados pelo contrato F1."""

    NONE = "none"
    ONE_F_ONE_B = "1f1b"
    INTERLEAVED_1F1B = "interleaved_1f1b"


class PretrainingArchContractError(ExperimentContractError):
    """Erro fail-closed de violação do contrato de arquitetura e otimização."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "pretraining_arch_contract_violation",
        invariant: str | None = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant or "F0-I03")


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise PretrainingArchContractError(
            f"Campo booleano '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PretrainingArchContractError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
        )
    cleaned = unicodedata.normalize("NFC", value).strip()
    lowered = cleaned.lower()
    if lowered in FORBIDDEN_PLACEHOLDER_TOKENS or any(
        tok in FORBIDDEN_PLACEHOLDER_TOKENS for tok in re.split(r"[\s:_\-.]+", lowered) if tok
    ):
        raise PretrainingArchContractError(
            f"Valor placeholder proibido em '{field_name}': {cleaned!r}.",
            reason=REASON_FORBIDDEN_PLACEHOLDER_VALUE,
        )
    return cleaned


def _require_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise PretrainingArchContractError(
            f"Campo inteiro '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return int(value)


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    strictly_positive: bool = False,
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PretrainingArchContractError(
            f"Campo numérico '{field_name}' inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise PretrainingArchContractError(
            f"Campo numérico '{field_name}' deve ser finito: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if strictly_positive and fval <= 0.0:
        raise PretrainingArchContractError(
            f"Campo numérico '{field_name}' deve ser estritamente positivo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if min_value is not None and fval < min_value:
        raise PretrainingArchContractError(
            f"Campo numérico '{field_name}' abaixo do mínimo {min_value}: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return normalize_canonical_float(fval, field_name=field_name)


def _normalize_param_groups(groups: Any, field_name: str) -> tuple[str, ...]:
    if not isinstance(groups, (tuple, list)) or not groups:
        raise PretrainingArchContractError(
            f"Partição '{field_name}' deve ser uma sequência não vazia de grupos.",
            reason=f"empty_{field_name}",
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in groups:
        clean = _require_non_empty_str(raw, field_name).lower()
        if clean in seen:
            raise PretrainingArchContractError(
                f"Grupo duplicado '{clean}' em '{field_name}'.",
                reason=f"duplicate_{field_name}",
            )
        seen.add(clean)
        normalized.append(clean)
    return tuple(sorted(normalized))


def _require_optional_hex64(value: Any, field_name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) != 64:
        raise PretrainingArchContractError(
            f"Campo '{field_name}' deve ser um digest SHA-256 hexadecimal minúsculo de 64 chars: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    if any(ch not in "0123456789abcdef" for ch in value):
        raise PretrainingArchContractError(
            f"Campo '{field_name}' contém caracteres fora de hexadecimal minúsculo: {value!r}.",
            reason=f"invalid_{field_name}",
        )
    return value


def _validate_strictly_increasing_ints(values: Any, field_name: str) -> tuple[int, ...]:
    if not isinstance(values, (tuple, list)):
        raise PretrainingArchContractError(
            f"Campo '{field_name}' deve ser uma tupla ou lista de inteiros positivos.",
            reason=f"invalid_{field_name}",
        )
    cleaned = tuple(_require_positive_int(v, field_name) for v in values)
    for prev, curr in zip(cleaned, cleaned[1:]):
        if curr <= prev:
            raise PretrainingArchContractError(
                f"Progressão '{field_name}' deve ser estritamente crescente: {cleaned!r}.",
                reason=f"unordered_{field_name}",
            )
    return cleaned


def _require_hex64(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise PretrainingArchContractError(
            f"Campo '{field_name}' deve ser SHA-256 hexadecimal minúsculo de 64 caracteres.",
            reason=f"invalid_{field_name}",
        )
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise PretrainingArchContractError(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            reason=f"invalid_{field_name}",
        ) from exc
    if len(raw) != 32:
        raise PretrainingArchContractError(
            f"Campo '{field_name}' contém hexadecimal inválido.",
            reason=f"invalid_{field_name}",
        )
    return value


def _validate_strictly_increasing_floats(values: Any, field_name: str) -> tuple[float, ...]:
    if not isinstance(values, (tuple, list)) or not values:
        raise PretrainingArchContractError(
            f"Campo '{field_name}' deve ser uma sequência não vazia de floats positivos.",
            reason=f"invalid_{field_name}",
        )
    cleaned = tuple(_require_finite_float(v, field_name, strictly_positive=True) for v in values)
    for prev, curr in zip(cleaned, cleaned[1:]):
        if curr <= prev:
            raise PretrainingArchContractError(
                f"Progressão '{field_name}' deve ser estritamente crescente: {cleaned!r}.",
                reason=f"unordered_{field_name}",
            )
    return cleaned


def _validate_width_metric_pairs(
    pairs: Any,
    expected_widths: tuple[int, ...],
    field_name: str,
) -> tuple[tuple[int, float], ...]:
    if not isinstance(pairs, (tuple, list)) or len(pairs) != len(expected_widths):
        raise PretrainingArchContractError(
            f"Campo '{field_name}' deve mapear exatamente cada largura de {expected_widths!r}.",
            reason=f"invalid_{field_name}",
        )
    cleaned: list[tuple[int, float]] = []
    for item, expected_w in zip(pairs, expected_widths):
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise PretrainingArchContractError(
                f"Entrada inválida em '{field_name}': esperado par (width, valor).",
                reason=f"invalid_{field_name}",
            )
        w = _require_positive_int(item[0], f"{field_name}.width")
        if w != expected_w:
            raise PretrainingArchContractError(
                f"Largura divergente em '{field_name}': esperado {expected_w}, recebido {w}.",
                reason=f"mismatched_{field_name}_width",
            )
        val = _require_finite_float(item[1], f"{field_name}.value", strictly_positive=True)
        cleaned.append((w, val))
    return tuple(cleaned)


def parse_expressivity_class(
    value: Any,
    *,
    field_name: str = "expressivity_class",
) -> ExpressivityClass:
    """Valida e converte `expressivity_class` delegando à fonte única `arch_expressivity_contract`."""
    try:
        return _parse_canonical_expressivity_class(value)
    except ArchExpressivityContractError as exc:
        raise PretrainingArchContractError(
            f"Campo '{field_name}': {exc}",
            reason=exc.reason,
            invariant=exc.invariant or ARCH_G1_INVARIANT,
        ) from exc


def family_declares_external_state(architecture_family: str) -> bool:
    """Detecta se `architecture_family` declara arquitetura híbrida delegando a `arch_expressivity_contract`."""
    return has_disguised_hybrid_signals(architecture_family=architecture_family)


def validate_expressivity_class_arch_g1(
    *,
    expressivity_class: Any,
    uses_external_tools: bool = False,
    uses_external_memory: bool = False,
    uses_explicit_state_scratchpad: bool = False,
    external_capabilities: Sequence[str] = (),
    architecture_family: str | None = None,
) -> ExpressivityClass:
    """Enforça a regra anti-disfarce ARCH-G1 delegando integralmente a `ArchExpressivityDeclaration`."""
    resolved_family = (
        DEFAULT_ARCHITECTURE_FAMILY if architecture_family is None else architecture_family
    )
    resolved_capabilities = (
        tuple(external_capabilities)
        if isinstance(external_capabilities, Sequence)
        and not isinstance(external_capabilities, (str, bytes))
        else external_capabilities
    )
    try:
        expr_dict = validate_arch_expressivity_declaration(
            ArchExpressivityDeclaration(
                expressivity_class=expressivity_class,
                architecture_family=resolved_family,
                uses_external_tools=uses_external_tools,
                uses_external_memory=uses_external_memory,
                uses_explicit_state_scratchpad=uses_explicit_state_scratchpad,
                external_capabilities=resolved_capabilities,  # type: ignore[arg-type]
            )
        ).to_canonical_dict()
    except ArchExpressivityContractError as exc:
        raise PretrainingArchContractError(
            str(exc),
            reason=exc.reason,
            invariant=exc.invariant or ARCH_G1_INVARIANT,
        ) from exc
    return ExpressivityClass(expr_dict["expressivity_class"])


def compute_arch_g1_digest(
    *,
    expressivity_class: ExpressivityClass | str | None,
    uses_external_tools: bool = False,
    uses_external_memory: bool = False,
    uses_explicit_state_scratchpad: bool = False,
    external_capabilities: Sequence[str] = (),
    architecture_family: str | None = None,
) -> str:
    """Calcula o digest SHA-256 canônico JCS (RFC 8785) da classificação ARCH-G1.

    Delega integralmente a `arch_expressivity_contract.compute_arch_g1_digest`
    (`validate_arch_expressivity_declaration(...).to_canonical_dict()`).
    """
    try:
        return _compute_canonical_arch_g1_digest(
            expressivity_class=expressivity_class,
            architecture_family=architecture_family,
            uses_external_tools=uses_external_tools,
            uses_external_memory=uses_external_memory,
            uses_explicit_state_scratchpad=uses_explicit_state_scratchpad,
            external_capabilities=external_capabilities,
        )
    except ArchExpressivityContractError as exc:
        raise PretrainingArchContractError(
            str(exc),
            reason=exc.reason,
            invariant=exc.invariant or ARCH_G1_INVARIANT,
        ) from exc


@dataclass(frozen=True)
class ArchitectureSpec:
    """Especificação imutável de arquitetura por faixa de escala com classificação ARCH-G1."""

    scale_tier: ScaleTier
    architecture_family: str
    total_params: int
    active_params: int
    attention_type: str
    qk_norm: bool
    qat_or_bitllm_compatible: bool
    mup_enabled: bool = True
    router_z_loss_coeff: float = 0.0
    expressivity_class: ExpressivityClass | str | None = ExpressivityClass.TC0
    uses_external_tools: bool = False
    uses_external_memory: bool = False
    uses_explicit_state_scratchpad: bool = False
    external_capabilities: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        resolved_class = self.validate()
        object.__setattr__(self, "expressivity_class", resolved_class)

    def expressivity_declaration(self) -> ArchExpressivityDeclaration:
        """Retorna a declaração ARCH-G1 acoplada a esta especificação arquitetural."""
        return ArchExpressivityDeclaration(
            expressivity_class=self.expressivity_class,
            architecture_family=self.architecture_family,
            uses_external_tools=self.uses_external_tools,
            uses_external_memory=self.uses_external_memory,
            uses_explicit_state_scratchpad=self.uses_explicit_state_scratchpad,
            external_capabilities=self.external_capabilities,
        )

    def validate(self) -> ExpressivityClass:
        """Valida em modo fail-closed o contrato ARCH-G1 de expressividade e anti-disfarce."""
        try:
            declaration = validate_arch_expressivity_declaration(self.expressivity_declaration())
            expr_dict = declaration.to_canonical_dict()
        except ArchExpressivityContractError as exc:
            raise PretrainingArchContractError(
                str(exc),
                reason=exc.reason,
                invariant=exc.invariant or ARCH_G1_INVARIANT,
            ) from exc
        return ExpressivityClass(expr_dict["expressivity_class"])

    def arch_g1_digest(self) -> str:
        """Calcula o digest SHA-256 canônico ARCH-G1 desta especificação arquitetural."""
        try:
            return self.expressivity_declaration().canonical_digest()
        except ArchExpressivityContractError as exc:
            raise PretrainingArchContractError(
                str(exc),
                reason=exc.reason,
                invariant=exc.invariant or ARCH_G1_INVARIANT,
            ) from exc

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação arquitetural em formato canônico determinístico."""
        if not isinstance(self.scale_tier, ScaleTier):
            raise PretrainingArchContractError(
                f"scale_tier inválido: {self.scale_tier!r}.",
                reason="invalid_scale_tier",
            )
        try:
            declaration = validate_arch_expressivity_declaration(self.expressivity_declaration())
            expr_dict = declaration.to_canonical_dict()
        except ArchExpressivityContractError as exc:
            raise PretrainingArchContractError(
                str(exc),
                reason=exc.reason,
                invariant=exc.invariant or ARCH_G1_INVARIANT,
            ) from exc
        family = expr_dict["architecture_family"]
        total_params = _require_positive_int(self.total_params, "total_params")
        active_params = _require_positive_int(self.active_params, "active_params")
        if active_params > total_params:
            raise PretrainingArchContractError(
                f"active_params ({active_params}) não pode exceder total_params ({total_params}).",
                reason="active_params_exceeds_total",
            )
        attention = _require_non_empty_str(self.attention_type, "attention_type")
        qk_norm = _require_bool(self.qk_norm, "qk_norm")
        qat_compatible = _require_bool(self.qat_or_bitllm_compatible, "qat_or_bitllm_compatible")
        mup_enabled = _require_bool(self.mup_enabled, "mup_enabled")
        router_z_loss = _require_finite_float(
            self.router_z_loss_coeff, "router_z_loss_coeff", min_value=0.0
        )
        return {
            "active_params": active_params,
            "arch_g1_digest": self.arch_g1_digest(),
            "architecture_family": family,
            "attention_type": attention,
            "expressivity_class": expr_dict["expressivity_class"],
            "external_capabilities": expr_dict["external_capabilities"],
            "mup_enabled": mup_enabled,
            "qat_or_bitllm_compatible": qat_compatible,
            "qk_norm": qk_norm,
            "router_z_loss_coeff": round(router_z_loss, 9),
            "scale_tier": self.scale_tier.value,
            "total_params": total_params,
            "uses_explicit_state_scratchpad": expr_dict["uses_explicit_state_scratchpad"],
            "uses_external_memory": expr_dict["uses_external_memory"],
            "uses_external_tools": expr_dict["uses_external_tools"],
        }


@dataclass(frozen=True)
class CoordinateCheckEvidence:
    """Evidência empírica imutável medida pelo harness determinístico de coordinate check μP."""

    parameterization: str
    widths: tuple[int, ...]
    lr_grid: tuple[float, ...]
    optimal_lrs_by_width: tuple[tuple[int, float], ...]
    act_norm_rms_by_width: tuple[tuple[int, float], ...]
    optimal_lr_drift: float
    max_act_norm_ratio: float
    coordinate_check_passed: bool
    seed: int
    steps_per_trial: int
    z_loss_coeff: float
    muon_param_groups: tuple[str, ...]
    adamw_param_groups: tuple[str, ...]
    lr_schedule: str = REQUIRED_LR_SCHEDULE
    master_accumulator_dtype: str = REQUIRED_MASTER_ACCUMULATOR_DTYPE

    def to_canonical_dict(self) -> dict[str, Any]:
        """Valida e serializa a evidência medida em formato canônico determinístico."""
        param_mode = _require_non_empty_str(self.parameterization, "parameterization").lower()
        if param_mode not in ALLOWED_PARAMETERIZATION_MODES:
            raise PretrainingArchContractError(
                f"parameterization deve estar em {sorted(ALLOWED_PARAMETERIZATION_MODES)}; "
                f"recebido {param_mode!r}.",
                reason="invalid_parameterization_mode",
            )
        widths = _validate_strictly_increasing_ints(self.widths, "widths")
        if len(widths) < 3:
            raise PretrainingArchContractError(
                "CoordinateCheckEvidence exige ao menos 3 larguras crescentes.",
                reason="insufficient_coordinate_check_widths",
            )
        lr_grid = _validate_strictly_increasing_floats(self.lr_grid, "lr_grid")
        if len(lr_grid) < 3:
            raise PretrainingArchContractError(
                "CoordinateCheckEvidence exige grade de LR com ao menos 3 pontos.",
                reason="insufficient_coordinate_check_lr_grid",
            )
        opt_lrs = _validate_width_metric_pairs(
            self.optimal_lrs_by_width, widths, "optimal_lrs_by_width"
        )
        act_norms = _validate_width_metric_pairs(
            self.act_norm_rms_by_width, widths, "act_norm_rms_by_width"
        )
        drift = _require_finite_float(self.optimal_lr_drift, "optimal_lr_drift", min_value=0.0)
        act_ratio = _require_finite_float(
            self.max_act_norm_ratio, "max_act_norm_ratio", min_value=1.0
        )
        passed = _require_bool(self.coordinate_check_passed, "coordinate_check_passed")
        if isinstance(self.seed, bool) or not isinstance(self.seed, int) or self.seed < 0:
            raise PretrainingArchContractError(
                f"Campo 'seed' deve ser inteiro não negativo: {self.seed!r}.",
                reason="invalid_seed",
            )
        steps = _require_positive_int(self.steps_per_trial, "steps_per_trial")
        z_loss = _require_finite_float(self.z_loss_coeff, "z_loss_coeff", strictly_positive=True)
        muon_groups = _normalize_param_groups(self.muon_param_groups, "muon_param_groups")
        adamw_groups = _normalize_param_groups(self.adamw_param_groups, "adamw_param_groups")
        schedule = _require_non_empty_str(self.lr_schedule, "lr_schedule")
        master_dtype = _require_non_empty_str(
            self.master_accumulator_dtype, "master_accumulator_dtype"
        )
        return {
            "act_norm_rms_by_width": [[w, round(v, 9)] for w, v in act_norms],
            "adamw_param_groups": list(adamw_groups),
            "coordinate_check_passed": passed,
            "lr_grid": [round(lr, 9) for lr in lr_grid],
            "lr_schedule": schedule,
            "master_accumulator_dtype": master_dtype,
            "max_act_norm_ratio": round(act_ratio, 9),
            "muon_param_groups": list(muon_groups),
            "optimal_lr_drift": round(drift, 9),
            "optimal_lrs_by_width": [[w, round(lr, 9)] for w, lr in opt_lrs],
            "parameterization": param_mode,
            "seed": int(self.seed),
            "steps_per_trial": steps,
            "widths": list(widths),
            "z_loss_coeff": round(z_loss, 9),
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) da evidência empírica medida."""
        return sha256_jcs_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class MuPCoordinateCheckSpec:
    """Evidência imutável do coordinate check μP e escada de transferência de LR."""

    mup_enabled: bool
    coordinate_check_passed: bool
    transfer_ladder_scales_m: tuple[int, ...] = ()
    transfer_ladder_widths: tuple[int, ...] = ()
    optimal_lr_drift: float = 0.0
    max_optimal_lr_drift: float = 0.15
    hyperparams_exported: bool = False
    evidence: CoordinateCheckEvidence | None = None
    evidence_digest: str | None = None
    measured_widths: tuple[int, ...] = ()

    @classmethod
    def from_measured_evidence(
        cls,
        evidence: CoordinateCheckEvidence,
        *,
        transfer_ladder_scales_m: tuple[int, ...] = (),
        max_optimal_lr_drift: float = MUP_COORDINATE_CHECK_MAX_DRIFT,
        hyperparams_exported: bool = False,
    ) -> MuPCoordinateCheckSpec:
        """Constrói `MuPCoordinateCheckSpec` assinado por digest a partir de evidência medida."""
        if not isinstance(evidence, CoordinateCheckEvidence):
            raise PretrainingArchContractError(
                "from_measured_evidence exige instância válida de CoordinateCheckEvidence.",
                reason="invalid_coordinate_check_evidence",
            )
        canonical_ev = evidence.to_canonical_dict()
        digest = evidence.canonical_digest()
        max_drift = _require_finite_float(
            max_optimal_lr_drift, "max_optimal_lr_drift", strictly_positive=True
        )
        measured_drift = float(canonical_ev["optimal_lr_drift"])
        measured_ratio = float(canonical_ev["max_act_norm_ratio"])
        passed = bool(
            canonical_ev["coordinate_check_passed"]
            and measured_drift <= max_drift
            and measured_ratio <= MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO
        )
        widths = tuple(canonical_ev["widths"])
        return cls(
            mup_enabled=(canonical_ev["parameterization"] == "mup"),
            coordinate_check_passed=passed,
            transfer_ladder_scales_m=tuple(transfer_ladder_scales_m),
            transfer_ladder_widths=widths,
            optimal_lr_drift=measured_drift,
            max_optimal_lr_drift=max_drift,
            hyperparams_exported=hyperparams_exported,
            evidence=evidence,
            evidence_digest=digest,
            measured_widths=widths,
        )

    def to_canonical_dict(
        self,
        *,
        numeric_tolerance: NumericTolerancePolicy = DEFAULT_MUP_NUMERIC_TOLERANCE,
    ) -> dict[str, Any]:
        """Serializa a especificação de coordinate check μP em formato canônico."""
        if (
            not isinstance(numeric_tolerance, NumericTolerancePolicy)
            or numeric_tolerance.mode is not VerificationMode.NUMERIC_TOLERANCE
        ):
            raise PretrainingArchContractError(
                "MuPCoordinateCheckSpec exige NumericTolerancePolicy explícita válida.",
                reason="invalid_numeric_tolerance_policy",
            )
        mup_enabled = _require_bool(self.mup_enabled, "mup_enabled")
        coord_passed = _require_bool(self.coordinate_check_passed, "coordinate_check_passed")
        scales = _validate_strictly_increasing_ints(
            self.transfer_ladder_scales_m, "transfer_ladder_scales_m"
        )
        widths = _validate_strictly_increasing_ints(
            self.transfer_ladder_widths, "transfer_ladder_widths"
        )
        measured_widths = _validate_strictly_increasing_ints(
            self.measured_widths, "measured_widths"
        )
        if widths and scales and len(widths) != len(scales):
            raise PretrainingArchContractError(
                "transfer_ladder_widths deve ter o mesmo comprimento que transfer_ladder_scales_m.",
                reason="mup_ladder_width_scale_length_mismatch",
            )
        evidence_digest = _require_optional_hex64(self.evidence_digest, "evidence_digest")
        if evidence_digest is not None and coord_passed and len(measured_widths) < 2:
            raise PretrainingArchContractError(
                "evidence_digest de coordinate check aprovado exige ao menos 2 larguras em measured_widths.",
                reason="mup_evidence_requires_measured_widths",
            )
        drift = _require_finite_float(self.optimal_lr_drift, "optimal_lr_drift", min_value=0.0)
        max_drift = _require_finite_float(
            self.max_optimal_lr_drift, "max_optimal_lr_drift", strictly_positive=True
        )
        exported = _require_bool(self.hyperparams_exported, "hyperparams_exported")
        canonical: dict[str, Any] = {
            "coordinate_check_passed": coord_passed,
            "evidence_digest": evidence_digest,
            "hyperparams_exported": exported,
            "max_optimal_lr_drift": round(max_drift, 9),
            "measured_widths": list(measured_widths),
            "mup_enabled": mup_enabled,
            "optimal_lr_drift": round(drift, 9),
            "transfer_ladder_scales_m": list(scales),
            "transfer_ladder_widths": list(widths),
        }
        if self.evidence is not None:
            if not isinstance(self.evidence, CoordinateCheckEvidence):
                raise PretrainingArchContractError(
                    "evidence deve ser uma instância válida de CoordinateCheckEvidence.",
                    reason="invalid_coordinate_check_evidence",
                )
            digest = _require_hex64(self.evidence_digest, "evidence_digest")
            evidence_dict = self.evidence.to_canonical_dict()
            expected_digest = self.evidence.canonical_digest()
            digest_check = verify_exact_digest(
                expected_digest, digest, field_name="evidence_digest"
            )
            if not digest_check.passed:
                raise PretrainingArchContractError(
                    "evidence_digest diverge do SHA-256 canônico da CoordinateCheckEvidence.",
                    reason="mup_evidence_digest_mismatch",
                )
            drift_check = verify_numeric_within_tolerance(
                float(evidence_dict["optimal_lr_drift"]),
                drift,
                policy=numeric_tolerance,
            )
            if not drift_check.passed:
                raise PretrainingArchContractError(
                    "optimal_lr_drift declarado diverge da CoordinateCheckEvidence medida "
                    f"sob política {numeric_tolerance.policy_id}.",
                    reason="mup_evidence_drift_mismatch",
                )
            expected_passed = bool(
                evidence_dict["coordinate_check_passed"]
                and float(evidence_dict["optimal_lr_drift"]) <= max_drift
                and float(evidence_dict["max_act_norm_ratio"])
                <= MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO
            )
            if coord_passed != expected_passed:
                raise PretrainingArchContractError(
                    "coordinate_check_passed declarado diverge da CoordinateCheckEvidence medida.",
                    reason="mup_evidence_pass_flag_mismatch",
                )
            canonical["evidence"] = evidence_dict
            canonical["evidence_digest"] = digest
        return canonical


@dataclass(frozen=True)
class OptimizerPartitionSpec:
    """Especificação imutável de schedule WSD e partição disjunta Muon/AdamW."""

    lr_schedule: str
    warmup_steps: int
    stable_steps: int
    decay_steps: int
    muon_param_groups: tuple[str, ...]
    adamw_param_groups: tuple[str, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a partição de otimizadores e schedule em formato canônico."""
        schedule = _require_non_empty_str(self.lr_schedule, "lr_schedule")
        warmup = _require_positive_int(self.warmup_steps, "warmup_steps")
        stable = _require_positive_int(self.stable_steps, "stable_steps")
        decay = _require_positive_int(self.decay_steps, "decay_steps")
        muon_groups = _normalize_param_groups(self.muon_param_groups, "muon_param_groups")
        adamw_groups = _normalize_param_groups(self.adamw_param_groups, "adamw_param_groups")
        return {
            "adamw_param_groups": list(adamw_groups),
            "decay_steps": decay,
            "lr_schedule": schedule,
            "muon_param_groups": list(muon_groups),
            "stable_steps": stable,
            "warmup_steps": warmup,
        }


@dataclass(frozen=True)
class NumericPrecisionSpec:
    """Especificação imutável de precisão numérica (BF16/FP16/FP8), grad clipping e z-loss."""

    compute_dtype: str
    master_accumulator_dtype: str
    z_loss_coeff: float
    loss_scaling_mode: str = "none"
    init_scale: float | None = None
    fp8_scaling_strategy: str | None = None
    fp8_amax_history_len: int | None = None
    fp8_format: str | None = None
    grad_clip_norm: float = DEFAULT_GRAD_CLIP_NORM

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação numérica em formato canônico."""
        compute_dtype = _require_non_empty_str(self.compute_dtype, "compute_dtype")
        master_dtype = _require_non_empty_str(
            self.master_accumulator_dtype, "master_accumulator_dtype"
        )
        z_loss = _require_finite_float(self.z_loss_coeff, "z_loss_coeff", min_value=0.0)
        loss_scaling_mode = _require_non_empty_str(self.loss_scaling_mode, "loss_scaling_mode")
        grad_clip_norm = _require_finite_float(
            self.grad_clip_norm, "grad_clip_norm", strictly_positive=True
        )
        canonical: dict[str, Any] = {
            "compute_dtype": compute_dtype,
            "grad_clip_norm": round(grad_clip_norm, 9),
            "loss_scaling_mode": loss_scaling_mode,
            "master_accumulator_dtype": master_dtype,
            "z_loss_coeff": round(z_loss, 9),
        }
        if self.init_scale is not None:
            if isinstance(self.init_scale, bool) or not isinstance(self.init_scale, (int, float)):
                raise PretrainingArchContractError(
                    f"init_scale deve ser numérico finito positivo; recebido {self.init_scale!r}.",
                    reason=REASON_INVALID_LOSS_SCALING_INIT_SCALE,
                )
            init_scale_f = float(self.init_scale)
            if not math.isfinite(init_scale_f) or init_scale_f <= 0.0:
                raise PretrainingArchContractError(
                    f"init_scale deve ser finito e estritamente positivo (> 0); recebido {self.init_scale!r}.",
                    reason=REASON_INVALID_LOSS_SCALING_INIT_SCALE,
                )
            canonical["init_scale"] = round(
                normalize_canonical_float(init_scale_f, field_name="init_scale"), 9
            )
        if self.fp8_scaling_strategy is not None:
            canonical["fp8_scaling_strategy"] = _require_non_empty_str(
                self.fp8_scaling_strategy, "fp8_scaling_strategy"
            )
        if self.fp8_amax_history_len is not None:
            if (
                isinstance(self.fp8_amax_history_len, bool)
                or not isinstance(self.fp8_amax_history_len, int)
                or self.fp8_amax_history_len <= 0
            ):
                raise PretrainingArchContractError(
                    f"fp8_amax_history_len deve ser inteiro >= 1; recebido {self.fp8_amax_history_len!r}.",
                    reason=REASON_FP8_INVALID_AMAX_HISTORY_LEN,
                )
            canonical["fp8_amax_history_len"] = int(self.fp8_amax_history_len)
        if self.fp8_format is not None:
            canonical["fp8_format"] = _require_non_empty_str(self.fp8_format, "fp8_format")
        return dict(sorted(canonical.items()))


@dataclass(frozen=True)
class DistributedTrainingSpec:
    """Especificação imutável de treinamento distribuído (DDP, FSDP/ZeRO-1..3, TP/PP 1F1B)."""

    world_size: int = 1
    dp_degree: int = 1
    tp_degree: int = 1
    pp_degree: int = 1
    sharding_strategy: ShardingStrategy | str = ShardingStrategy.DDP
    pipeline_schedule: PipelineSchedule | str = PipelineSchedule.NONE
    num_microbatches: int = 1
    gradient_accumulation_steps: int = 1
    vram_per_gpu_gb: float = 80.0
    max_pipeline_bubble_ratio: float = DEFAULT_MAX_PIPELINE_BUBBLE_RATIO
    n_heads: int | None = None
    n_kv_heads: int | None = None
    base_seed: int = 17
    rank_seed_stride: int = DEFAULT_RANK_SEED_STRIDE
    deterministic_rank_seeding: bool = True

    def _resolve_sharding_strategy(self) -> ShardingStrategy:
        if isinstance(self.sharding_strategy, ShardingStrategy):
            return self.sharding_strategy
        if isinstance(self.sharding_strategy, str):
            try:
                return ShardingStrategy(self.sharding_strategy.strip().lower())
            except ValueError as exc:
                raise PretrainingArchContractError(
                    f"sharding_strategy inválido: {self.sharding_strategy!r}.",
                    reason="invalid_sharding_strategy",
                ) from exc
        raise PretrainingArchContractError(
            f"sharding_strategy inválido: {self.sharding_strategy!r}.",
            reason="invalid_sharding_strategy",
        )

    def _resolve_pipeline_schedule(self) -> PipelineSchedule:
        if isinstance(self.pipeline_schedule, PipelineSchedule):
            return self.pipeline_schedule
        if isinstance(self.pipeline_schedule, str):
            try:
                return PipelineSchedule(self.pipeline_schedule.strip().lower())
            except ValueError as exc:
                raise PretrainingArchContractError(
                    f"pipeline_schedule inválido: {self.pipeline_schedule!r}.",
                    reason="invalid_pipeline_schedule",
                ) from exc
        raise PretrainingArchContractError(
            f"pipeline_schedule inválido: {self.pipeline_schedule!r}.",
            reason="invalid_pipeline_schedule",
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação de treinamento distribuído em formato canônico JCS."""
        world_size = _require_positive_int(self.world_size, "world_size")
        dp_degree = _require_positive_int(self.dp_degree, "dp_degree")
        tp_degree = _require_positive_int(self.tp_degree, "tp_degree")
        pp_degree = _require_positive_int(self.pp_degree, "pp_degree")
        sharding = self._resolve_sharding_strategy()
        schedule = self._resolve_pipeline_schedule()
        num_microbatches = _require_positive_int(self.num_microbatches, "num_microbatches")
        grad_accum = _require_positive_int(
            self.gradient_accumulation_steps, "gradient_accumulation_steps"
        )
        vram_gb = _require_finite_float(
            self.vram_per_gpu_gb, "vram_per_gpu_gb", strictly_positive=True
        )
        max_bubble = _require_finite_float(
            self.max_pipeline_bubble_ratio, "max_pipeline_bubble_ratio", strictly_positive=True
        )
        if max_bubble >= 1.0:
            raise PretrainingArchContractError(
                f"max_pipeline_bubble_ratio deve ser < 1.0: {self.max_pipeline_bubble_ratio!r}.",
                reason="invalid_max_pipeline_bubble_ratio",
            )
        n_heads = None if self.n_heads is None else _require_positive_int(self.n_heads, "n_heads")
        n_kv_heads = (
            None
            if self.n_kv_heads is None
            else _require_positive_int(self.n_kv_heads, "n_kv_heads")
        )
        if (
            isinstance(self.base_seed, bool)
            or not isinstance(self.base_seed, int)
            or self.base_seed < 0
        ):
            raise PretrainingArchContractError(
                f"Campo 'base_seed' deve ser inteiro não negativo: {self.base_seed!r}.",
                reason="invalid_base_seed",
            )
        rank_seed_stride = _require_positive_int(self.rank_seed_stride, "rank_seed_stride")
        deterministic = _require_bool(self.deterministic_rank_seeding, "deterministic_rank_seeding")
        return {
            "base_seed": int(self.base_seed),
            "deterministic_rank_seeding": deterministic,
            "dp_degree": dp_degree,
            "gradient_accumulation_steps": grad_accum,
            "max_pipeline_bubble_ratio": round(max_bubble, 9),
            "n_heads": n_heads,
            "n_kv_heads": n_kv_heads,
            "num_microbatches": num_microbatches,
            "pipeline_schedule": schedule.value,
            "pp_degree": pp_degree,
            "rank_seed_stride": rank_seed_stride,
            "sharding_strategy": sharding.value,
            "tp_degree": tp_degree,
            "vram_per_gpu_gb": round(vram_gb, 9),
            "world_size": world_size,
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) da especificação distribuída."""
        return sha256_jcs_canonical(self.to_canonical_dict())


@dataclass(frozen=True)
class PretrainingArchitectureOptimizerContract:
    """Contrato agregador imutável de arquitetura, μP, otimização e precisão numérica."""

    architecture: ArchitectureSpec
    mup_coordinate_check: MuPCoordinateCheckSpec
    optimizer_partition: OptimizerPartitionSpec
    numeric_precision: NumericPrecisionSpec
    schema_version: str = PRETRAINING_ARCH_CONTRACT_SCHEMA_VERSION
    distributed_training: DistributedTrainingSpec | None = None
    training_dynamics: TrainingDynamicsSpec | None = None

    def validate(
        self,
        *,
        require_measured_mup_evidence: bool = False,
        numeric_tolerance: NumericTolerancePolicy = DEFAULT_MUP_NUMERIC_TOLERANCE,
    ) -> PretrainingArchitectureOptimizerContract:
        """Valida em modo fail-closed o contrato completo, opcionalmente exigindo evidência medida."""
        return validate_arch_optimizer_contract(
            self,
            require_measured_mup_evidence=require_measured_mup_evidence,
            numeric_tolerance=numeric_tolerance,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o contrato completo em dicionário canônico determinístico."""
        validate_arch_optimizer_contract(self)
        canonical: dict[str, Any] = {
            "architecture": self.architecture.to_canonical_dict(),
            "mup_coordinate_check": self.mup_coordinate_check.to_canonical_dict(),
            "numeric_precision": self.numeric_precision.to_canonical_dict(),
            "optimizer_partition": self.optimizer_partition.to_canonical_dict(),
            "schema_version": self.schema_version,
        }
        if self.distributed_training is not None:
            canonical["distributed_training"] = self.distributed_training.to_canonical_dict()
        if self.training_dynamics is not None:
            canonical["training_dynamics"] = self.training_dynamics.to_canonical_dict()
        return canonical

    def contract_digest(self) -> str:
        """Calcula o digest SHA-256 canônico JCS (RFC 8785) do contrato validado."""
        return sha256_jcs_canonical(self.to_canonical_dict())


def _validate_scale_tier_and_architecture(
    arch: ArchitectureSpec,
    mup: MuPCoordinateCheckSpec,
    *,
    numeric_tolerance: NumericTolerancePolicy = DEFAULT_MUP_NUMERIC_TOLERANCE,
) -> None:
    arch_dict = arch.to_canonical_dict()
    mup_dict = mup.to_canonical_dict(numeric_tolerance=numeric_tolerance)
    tier = arch.scale_tier
    total_params = arch_dict["total_params"]
    active_params = arch_dict["active_params"]

    if arch_dict["mup_enabled"] != mup_dict["mup_enabled"]:
        raise PretrainingArchContractError(
            "Divergência fail-closed entre architecture.mup_enabled e "
            "mup_coordinate_check.mup_enabled.",
            reason="mup_enabled_mismatch",
        )

    if mup_dict["optimal_lr_drift"] > mup_dict["max_optimal_lr_drift"]:
        raise PretrainingArchContractError(
            f"Drift de LR ótimo μP ({mup_dict['optimal_lr_drift']}) excede a tolerância "
            f"fail-closed ({mup_dict['max_optimal_lr_drift']}).",
            reason="mup_optimal_lr_drift_exceeded",
        )

    if mup_dict["hyperparams_exported"] and not (
        mup_dict["mup_enabled"] and mup_dict["coordinate_check_passed"]
    ):
        raise PretrainingArchContractError(
            "Exportação de hiperparâmetros exige mup_enabled=True e coordinate_check_passed=True.",
            reason="mup_hyperparam_export_without_coordinate_check",
        )

    if tier is ScaleTier.DEBUG_MUP:
        if not (DEBUG_MUP_MIN_PARAMS <= total_params <= DEBUG_MUP_MAX_PARAMS):
            raise PretrainingArchContractError(
                f"Faixa DEBUG_MUP exige total_params entre {DEBUG_MUP_MIN_PARAMS} e "
                f"{DEBUG_MUP_MAX_PARAMS}; recebido {total_params}.",
                reason="params_out_of_debug_mup_bounds",
            )
        if not arch_dict["mup_enabled"]:
            raise PretrainingArchContractError(
                "Faixa DEBUG_MUP (10M–300M) exige mup_enabled=True.",
                reason="debug_mup_requires_mup_enabled",
            )
        if not mup_dict["coordinate_check_passed"]:
            raise PretrainingArchContractError(
                "Faixa DEBUG_MUP (10M–300M) exige evidência de coordinate_check_passed=True "
                "antes de exportar hiperparâmetros.",
                reason="debug_mup_coordinate_check_not_passed",
            )
        return

    if tier is ScaleTier.LOCAL_FIRST:
        if not (LOCAL_FIRST_MIN_PARAMS <= total_params <= LOCAL_FIRST_MAX_PARAMS):
            raise PretrainingArchContractError(
                f"Faixa LOCAL_FIRST exige total_params entre {LOCAL_FIRST_MIN_PARAMS} e "
                f"{LOCAL_FIRST_MAX_PARAMS}; recebido {total_params}.",
                reason="params_out_of_local_first_bounds",
            )
        if arch_dict["attention_type"] != REQUIRED_LOCAL_FIRST_ATTENTION:
            raise PretrainingArchContractError(
                f"Faixa LOCAL_FIRST (1B–8B) exige attention_type=='{REQUIRED_LOCAL_FIRST_ATTENTION}'; "
                f"recebido {arch_dict['attention_type']!r}.",
                reason="local_first_requires_gqa",
            )
        if not arch_dict["qk_norm"]:
            raise PretrainingArchContractError(
                "Faixa LOCAL_FIRST (1B–8B) exige qk_norm=True.",
                reason="local_first_requires_qk_norm",
            )
        if not arch_dict["qat_or_bitllm_compatible"]:
            raise PretrainingArchContractError(
                "Faixa LOCAL_FIRST (1B–8B) exige qat_or_bitllm_compatible=True "
                "(prontidão BitLLM/GGUF local-first).",
                reason="local_first_requires_qat_or_bitllm_compatibility",
            )
        if not mup_dict["mup_enabled"] or not mup_dict["coordinate_check_passed"]:
            raise PretrainingArchContractError(
                "Salto para faixa LOCAL_FIRST (1B–8B) exige mup_enabled=True e "
                "coordinate_check_passed=True.",
                reason="local_first_requires_mup_coordinate_check",
            )
        scales = tuple(mup_dict["transfer_ladder_scales_m"])
        required_subseq = tuple(s for s in scales if s in REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M)
        if required_subseq != REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M:
            raise PretrainingArchContractError(
                "Salto para LOCAL_FIRST (1B–8B) exige escada de transferência de LR μP "
                f"validada com progressão {REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M} (M); "
                f"recebido {scales!r}.",
                reason="local_first_missing_mup_transfer_ladder",
            )
        if scales[-1] * 1_000_000 >= total_params:
            raise PretrainingArchContractError(
                "Escalas da escada de transferência μP devem preceder estritamente o "
                "total_params alvo de 1B–8B.",
                reason="mup_transfer_ladder_not_below_target_scale",
            )
        return

    if tier is ScaleTier.FRONTIER_MOE:
        if total_params < FRONTIER_MOE_MIN_PARAMS:
            raise PretrainingArchContractError(
                f"Faixa FRONTIER_MOE (30B–70B+) exige total_params >= {FRONTIER_MOE_MIN_PARAMS}; "
                f"recebido {total_params}.",
                reason="params_out_of_frontier_moe_bounds",
            )
        try:
            validate_architecture_family_for_scale_tier(
                arch_dict["architecture_family"],
                require_frontier_moe=True,
            )
        except ArchExpressivityContractError as exc:
            raise PretrainingArchContractError(
                str(exc),
                reason=exc.reason,
                invariant=exc.invariant or ARCH_G1_INVARIANT,
            ) from exc
        if active_params >= total_params:
            raise PretrainingArchContractError(
                "Faixa FRONTIER_MOE exige active_params < total_params "
                f"(recebido active={active_params}, total={total_params}).",
                reason="frontier_moe_requires_sparse_active_params",
            )
        if arch_dict["router_z_loss_coeff"] <= 0.0:
            raise PretrainingArchContractError(
                "Faixa FRONTIER_MOE exige router_z_loss_coeff > 0.",
                reason="frontier_moe_requires_router_z_loss",
            )
        if mup_dict["mup_enabled"] and not mup_dict["coordinate_check_passed"]:
            raise PretrainingArchContractError(
                "Coordinate check μP deve ser aprovado quando mup_enabled=True.",
                reason="frontier_moe_mup_coordinate_check_not_passed",
            )
        return

    raise PretrainingArchContractError(
        f"Faixa de escala não suportada: {tier!r}.",
        reason="unsupported_scale_tier",
    )


def _validate_optimizer_partition(opt: OptimizerPartitionSpec) -> None:
    opt_dict = opt.to_canonical_dict()
    if opt_dict["lr_schedule"] != REQUIRED_LR_SCHEDULE:
        raise PretrainingArchContractError(
            f"Contrato exige lr_schedule=='{REQUIRED_LR_SCHEDULE}'; "
            f"recebido {opt_dict['lr_schedule']!r}.",
            reason="non_wsd_lr_schedule_rejected",
        )

    muon_groups = tuple(opt_dict["muon_param_groups"])
    adamw_groups = tuple(opt_dict["adamw_param_groups"])

    overlap = sorted(set(muon_groups) & set(adamw_groups))
    if overlap:
        raise PretrainingArchContractError(
            f"Partição Muon/AdamW deve ser estritamente disjunta; sobreposição em: {overlap}.",
            reason="overlapping_optimizer_param_groups",
        )

    for group in muon_groups:
        if any(token in group for token in FORBIDDEN_MUON_GROUP_TOKENS):
            raise PretrainingArchContractError(
                f"Muon é permitido exclusivamente para matrizes 2D ocultas; grupo proibido "
                f"detectado em muon_param_groups: {group!r}.",
                reason="muon_forbidden_param_group",
            )

    has_embeddings = any("embed" in g for g in adamw_groups)
    has_lm_head = any("lm_head" in g for g in adamw_groups)
    has_1d_or_norm_bias = any(("1d" in g or "norm" in g or "bias" in g) for g in adamw_groups)
    if not (has_embeddings and has_lm_head and has_1d_or_norm_bias):
        raise PretrainingArchContractError(
            "AdamW deve cobrir explicitamente embeddings, lm_head e parâmetros 1D "
            f"(normas/bias); recebido {adamw_groups!r}.",
            reason="incomplete_adamw_param_coverage",
        )


def _validate_numeric_precision(precision: NumericPrecisionSpec) -> None:
    prec_dict = precision.to_canonical_dict()
    compute_dtype = prec_dict["compute_dtype"]
    if compute_dtype not in ALLOWED_COMPUTE_DTYPES:
        raise PretrainingArchContractError(
            f"compute_dtype deve estar em {sorted(ALLOWED_COMPUTE_DTYPES)}; "
            f"recebido {compute_dtype!r}.",
            reason="invalid_compute_dtype",
        )
    if prec_dict["master_accumulator_dtype"] != REQUIRED_MASTER_ACCUMULATOR_DTYPE:
        raise PretrainingArchContractError(
            f"master_accumulator_dtype deve ser '{REQUIRED_MASTER_ACCUMULATOR_DTYPE}'; "
            f"recebido {prec_dict['master_accumulator_dtype']!r}.",
            reason="non_fp32_master_accumulator_rejected",
        )
    if prec_dict["z_loss_coeff"] <= 0.0:
        raise PretrainingArchContractError(
            f"z_loss_coeff deve ser estritamente positivo (> 0); "
            f"recebido {prec_dict['z_loss_coeff']!r}.",
            reason="missing_or_non_positive_z_loss",
        )

    loss_scaling_mode = prec_dict["loss_scaling_mode"]
    if loss_scaling_mode not in ALLOWED_LOSS_SCALING_MODES:
        raise PretrainingArchContractError(
            f"loss_scaling_mode deve estar em {sorted(ALLOWED_LOSS_SCALING_MODES)}; "
            f"recebido {loss_scaling_mode!r}.",
            reason=REASON_INVALID_LOSS_SCALING_MODE,
        )

    if compute_dtype == "BF16":
        if loss_scaling_mode != "none" or "init_scale" in prec_dict:
            raise PretrainingArchContractError(
                "Modo BF16 exige loss_scaling_mode=='none' e ausência de init_scale.",
                reason=REASON_BF16_FORBIDS_LOSS_SCALING,
            )
        if any(
            key in prec_dict
            for key in ("fp8_scaling_strategy", "fp8_amax_history_len", "fp8_format")
        ):
            raise PretrainingArchContractError(
                "Modo BF16 proíbe campos exclusivos de FP8 "
                "(fp8_scaling_strategy, fp8_amax_history_len, fp8_format).",
                reason=REASON_NON_FP8_FORBIDS_FP8_FIELDS,
            )
        return

    if compute_dtype == "FP16":
        if loss_scaling_mode != "dynamic_grad_scaler":
            raise PretrainingArchContractError(
                "Modo FP16 exige loss_scaling_mode=='dynamic_grad_scaler' (fail-closed).",
                reason=REASON_FP16_REQUIRES_DYNAMIC_GRAD_SCALER,
            )
        if "init_scale" not in prec_dict or prec_dict["init_scale"] <= 0.0:
            raise PretrainingArchContractError(
                "Modo FP16 exige init_scale finito e estritamente positivo (> 0).",
                reason=REASON_INVALID_LOSS_SCALING_INIT_SCALE,
            )
        if any(
            key in prec_dict
            for key in ("fp8_scaling_strategy", "fp8_amax_history_len", "fp8_format")
        ):
            raise PretrainingArchContractError(
                "Modo FP16 proíbe campos exclusivos de FP8 "
                "(fp8_scaling_strategy, fp8_amax_history_len, fp8_format).",
                reason=REASON_NON_FP8_FORBIDS_FP8_FIELDS,
            )
        return

    if compute_dtype == "FP8":
        if loss_scaling_mode != "none" or "init_scale" in prec_dict:
            raise PretrainingArchContractError(
                "Modo FP8 exige loss_scaling_mode=='none' e ausência de init_scale.",
                reason=REASON_FP8_FORBIDS_LOSS_SCALING,
            )
        strategy = prec_dict.get("fp8_scaling_strategy")
        if strategy is None:
            raise PretrainingArchContractError(
                "Modo FP8 exige fp8_scaling_strategy explícito "
                f"em {sorted(ALLOWED_FP8_SCALING_STRATEGIES)}.",
                reason=REASON_FP8_MISSING_SCALING_STRATEGY,
            )
        if strategy not in ALLOWED_FP8_SCALING_STRATEGIES:
            raise PretrainingArchContractError(
                f"fp8_scaling_strategy deve estar em {sorted(ALLOWED_FP8_SCALING_STRATEGIES)}; "
                f"recebido {strategy!r}.",
                reason=REASON_FP8_INVALID_SCALING_STRATEGY,
            )
        history_len = prec_dict.get("fp8_amax_history_len")
        if history_len is None or history_len < 1:
            raise PretrainingArchContractError(
                "Modo FP8 exige fp8_amax_history_len >= 1 (para delayed_scaling, >= 16 recomendado).",
                reason=REASON_FP8_INVALID_AMAX_HISTORY_LEN,
            )
        fp8_format = prec_dict.get("fp8_format")
        if fp8_format != REQUIRED_FP8_FORMAT:
            raise PretrainingArchContractError(
                f"Modo FP8 exige fp8_format=='{REQUIRED_FP8_FORMAT}'; recebido {fp8_format!r}.",
                reason=REASON_FP8_INVALID_FORMAT,
            )
        return


def compute_pipeline_bubble_ratio(pp_degree: int, num_microbatches: int) -> float:
    """Calcula a razão analítica de pipeline bubble `(pp - 1) / (m + pp - 1)`."""
    pp = _require_positive_int(pp_degree, "pp_degree")
    microbatches = _require_positive_int(num_microbatches, "num_microbatches")
    if pp == 1:
        return 0.0
    return float(pp - 1) / float(microbatches + pp - 1)


def estimate_distributed_vram_gb(
    total_params: int,
    dist: DistributedTrainingSpec,
    *,
    compute_dtype: str = "BF16",
) -> float:
    """Estima o orçamento analítico de VRAM por GPU (GiB) segundo a estratégia de sharding."""
    params = _require_positive_int(total_params, "total_params")
    if not isinstance(dist, DistributedTrainingSpec):
        raise PretrainingArchContractError(
            "dist deve ser uma instância válida de DistributedTrainingSpec.",
            reason=REASON_DIST_INVALID_SPEC,
        )
    dist_dict = dist.to_canonical_dict()
    dtype = _require_non_empty_str(compute_dtype, "compute_dtype")
    if dtype not in ALLOWED_COMPUTE_DTYPES:
        raise PretrainingArchContractError(
            f"compute_dtype deve estar em {sorted(ALLOWED_COMPUTE_DTYPES)}; recebido {dtype!r}.",
            reason="invalid_compute_dtype",
        )

    param_bytes = COMPUTE_DTYPE_PARAM_BYTES[dtype]
    grad_bytes = 2.0
    optimizer_bytes = 12.0  # FP32 master weights (4B) + estados de otimizador m/v (8B)

    model_parallel = float(dist_dict["tp_degree"] * dist_dict["pp_degree"])
    dp = float(dist_dict["dp_degree"])
    params_per_mp_shard = float(params) / model_parallel

    strategy = ShardingStrategy(dist_dict["sharding_strategy"])
    if strategy is ShardingStrategy.DDP:
        bytes_per_param = param_bytes + grad_bytes + optimizer_bytes
    elif strategy is ShardingStrategy.ZERO_1:
        bytes_per_param = param_bytes + grad_bytes + (optimizer_bytes / dp)
    elif strategy in (ShardingStrategy.ZERO_2, ShardingStrategy.FSDP_SHARD_GRAD_OP):
        bytes_per_param = param_bytes + ((grad_bytes + optimizer_bytes) / dp)
    elif strategy in (ShardingStrategy.ZERO_3, ShardingStrategy.FSDP_FULL_SHARD):
        bytes_per_param = (param_bytes + grad_bytes + optimizer_bytes) / dp
    else:
        raise PretrainingArchContractError(
            f"sharding_strategy não suportada: {strategy!r}.",
            reason="invalid_sharding_strategy",
        )

    bytes_per_gpu = params_per_mp_shard * bytes_per_param
    return bytes_per_gpu / float(1024**3)


def derive_rank_seed(
    base_seed: int,
    rank: int,
    *,
    world_size: int = 1,
    stride: int = DEFAULT_RANK_SEED_STRIDE,
) -> int:
    """Deriva semente determinística e única por `rank` dentro de `world_size`."""
    if isinstance(base_seed, bool) or not isinstance(base_seed, int) or base_seed < 0:
        raise PretrainingArchContractError(
            f"Campo 'base_seed' deve ser inteiro não negativo: {base_seed!r}.",
            reason="invalid_base_seed",
        )
    ws = _require_positive_int(world_size, "world_size")
    step_stride = _require_positive_int(stride, "rank_seed_stride")
    if isinstance(rank, bool) or not isinstance(rank, int) or not (0 <= rank < ws):
        raise PretrainingArchContractError(
            f"rank ({rank!r}) deve estar no intervalo [0, {ws - 1}].",
            reason="invalid_rank",
        )
    return int(base_seed + rank * step_stride)


def _validate_distributed_training(
    arch: ArchitectureSpec,
    precision: NumericPrecisionSpec,
    dist: DistributedTrainingSpec,
) -> None:
    """Valida em modo fail-closed a especificação de treinamento distribuído."""
    arch_dict = arch.to_canonical_dict()
    prec_dict = precision.to_canonical_dict()
    dist_dict = dist.to_canonical_dict()

    world_size = int(dist_dict["world_size"])
    dp_degree = int(dist_dict["dp_degree"])
    tp_degree = int(dist_dict["tp_degree"])
    pp_degree = int(dist_dict["pp_degree"])

    if dp_degree * tp_degree * pp_degree != world_size:
        raise PretrainingArchContractError(
            f"Topologia distribuída inválida: dp_degree ({dp_degree}) * tp_degree ({tp_degree}) * "
            f"pp_degree ({pp_degree}) != world_size ({world_size}).",
            reason=REASON_DIST_TOPOLOGY_MISMATCH,
        )

    n_heads = dist_dict["n_heads"]
    n_kv_heads = dist_dict["n_kv_heads"]
    if n_heads is not None and n_kv_heads is not None and n_heads % n_kv_heads != 0:
        raise PretrainingArchContractError(
            f"n_heads ({n_heads}) deve ser múltiplo de n_kv_heads ({n_kv_heads}) para GQA.",
            reason=REASON_DIST_INVALID_GQA_RATIO,
        )

    if tp_degree > 1:
        if n_heads is None or n_kv_heads is None:
            raise PretrainingArchContractError(
                f"Tensor parallelism (tp_degree={tp_degree}) exige declaração explícita de "
                "n_heads e n_kv_heads.",
                reason=REASON_DIST_TP_MISSING_HEADS,
            )
        if n_heads % tp_degree != 0:
            raise PretrainingArchContractError(
                f"n_heads ({n_heads}) deve ser divisível por tp_degree ({tp_degree}).",
                reason=REASON_DIST_TP_HEADS_NOT_DIVISIBLE,
            )
        if n_kv_heads % tp_degree != 0:
            raise PretrainingArchContractError(
                f"n_kv_heads ({n_kv_heads}) deve ser divisível por tp_degree ({tp_degree}).",
                reason=REASON_DIST_TP_KV_HEADS_NOT_DIVISIBLE,
            )

    schedule = PipelineSchedule(dist_dict["pipeline_schedule"])
    num_microbatches = int(dist_dict["num_microbatches"])
    max_bubble = float(dist_dict["max_pipeline_bubble_ratio"])

    if pp_degree == 1 and schedule is not PipelineSchedule.NONE:
        raise PretrainingArchContractError(
            f"pipeline_schedule='{schedule.value}' não pode ser declarado com pp_degree=1.",
            reason=REASON_DIST_PIPELINE_SCHEDULE_WITHOUT_PP,
        )
    if pp_degree > 1:
        if schedule is PipelineSchedule.NONE:
            raise PretrainingArchContractError(
                f"Pipeline parallelism (pp_degree={pp_degree}) exige pipeline_schedule em "
                f"('{PipelineSchedule.ONE_F_ONE_B.value}', '{PipelineSchedule.INTERLEAVED_1F1B.value}'); "
                "recebido 'none'.",
                reason=REASON_DIST_PP_REQUIRES_SCHEDULE,
            )
        bubble_ratio = compute_pipeline_bubble_ratio(pp_degree, num_microbatches)
        if bubble_ratio > max_bubble:
            raise PretrainingArchContractError(
                f"Pipeline bubble ({bubble_ratio:.4f}) excede max_pipeline_bubble_ratio "
                f"({max_bubble:.4f}) para pp_degree={pp_degree} e num_microbatches={num_microbatches}.",
                reason=REASON_DIST_PIPELINE_BUBBLE_EXCEEDED,
            )

    if not dist_dict["deterministic_rank_seeding"]:
        raise PretrainingArchContractError(
            "Treinamento distribuído exige deterministic_rank_seeding=True para "
            "reprodutibilidade auditável por rank.",
            reason=REASON_DIST_NON_DETERMINISTIC_RANK_SEED,
        )
    # Garante que a derivação de seed por rank é válida nos extremos do world_size
    derive_rank_seed(
        int(dist_dict["base_seed"]),
        0,
        world_size=world_size,
        stride=int(dist_dict["rank_seed_stride"]),
    )
    derive_rank_seed(
        int(dist_dict["base_seed"]),
        world_size - 1,
        world_size=world_size,
        stride=int(dist_dict["rank_seed_stride"]),
    )

    estimated_vram_gb = estimate_distributed_vram_gb(
        int(arch_dict["total_params"]),
        dist,
        compute_dtype=prec_dict["compute_dtype"],
    )
    vram_limit_gb = float(dist_dict["vram_per_gpu_gb"])
    if estimated_vram_gb > vram_limit_gb:
        raise PretrainingArchContractError(
            f"Orçamento analítico de VRAM por GPU excedido: estratégia "
            f"'{dist_dict['sharding_strategy']}' (dp={dp_degree}, tp={tp_degree}, pp={pp_degree}) "
            f"requer ~{estimated_vram_gb:.2f} GiB/GPU > vram_per_gpu_gb ({vram_limit_gb:.2f} GiB) "
            f"para {arch_dict['total_params']} parâmetros. Use FSDP/ZeRO-2/ZeRO-3 ou TP/PP.",
            reason=REASON_DIST_VRAM_BUDGET_EXCEEDED,
        )


def validate_arch_optimizer_contract(
    contract: PretrainingArchitectureOptimizerContract,
    *,
    require_measured_mup_evidence: bool = False,
    numeric_tolerance: NumericTolerancePolicy = DEFAULT_MUP_NUMERIC_TOLERANCE,
) -> PretrainingArchitectureOptimizerContract:
    """Valida em modo fail-closed o contrato de arquitetura, μP, WSD, Muon/AdamW e precisão."""
    if not isinstance(contract, PretrainingArchitectureOptimizerContract):
        raise PretrainingArchContractError(
            "Contrato deve ser uma instância válida de PretrainingArchitectureOptimizerContract.",
            reason="invalid_pretraining_arch_contract_type",
        )
    if contract.schema_version != PRETRAINING_ARCH_CONTRACT_SCHEMA_VERSION:
        raise PretrainingArchContractError(
            f"schema_version não suportada: {contract.schema_version!r}.",
            reason="unsupported_pretraining_contract_schema_version",
        )
    if not isinstance(contract.architecture, ArchitectureSpec):
        raise PretrainingArchContractError(
            "architecture deve ser uma instância válida de ArchitectureSpec.",
            reason="invalid_architecture_spec",
        )
    if not isinstance(contract.mup_coordinate_check, MuPCoordinateCheckSpec):
        raise PretrainingArchContractError(
            "mup_coordinate_check deve ser uma instância válida de MuPCoordinateCheckSpec.",
            reason="invalid_mup_coordinate_check_spec",
        )
    if not isinstance(contract.optimizer_partition, OptimizerPartitionSpec):
        raise PretrainingArchContractError(
            "optimizer_partition deve ser uma instância válida de OptimizerPartitionSpec.",
            reason="invalid_optimizer_partition_spec",
        )
    if not isinstance(contract.numeric_precision, NumericPrecisionSpec):
        raise PretrainingArchContractError(
            "numeric_precision deve ser uma instância válida de NumericPrecisionSpec.",
            reason="invalid_numeric_precision_spec",
        )
    if contract.distributed_training is not None and not isinstance(
        contract.distributed_training, DistributedTrainingSpec
    ):
        raise PretrainingArchContractError(
            "distributed_training deve ser uma instância válida de DistributedTrainingSpec.",
            reason=REASON_DIST_INVALID_SPEC,
        )
    if contract.training_dynamics is not None and not isinstance(
        contract.training_dynamics, TrainingDynamicsSpec
    ):
        raise PretrainingArchContractError(
            "training_dynamics deve ser uma instância válida de TrainingDynamicsSpec.",
            reason=REASON_INVALID_TRAINING_DYNAMICS_SPEC,
        )

    _validate_scale_tier_and_architecture(
        contract.architecture,
        contract.mup_coordinate_check,
        numeric_tolerance=numeric_tolerance,
    )
    _validate_optimizer_partition(contract.optimizer_partition)
    _validate_numeric_precision(contract.numeric_precision)
    if contract.distributed_training is not None:
        _validate_distributed_training(
            contract.architecture,
            contract.numeric_precision,
            contract.distributed_training,
        )
    if contract.training_dynamics is not None:
        try:
            validate_training_dynamics(contract.training_dynamics)
        except TrainingDynamicsContractError as exc:
            raise PretrainingArchContractError(
                str(exc),
                reason=exc.reason,
                invariant=exc.invariant or TRAINING_DYNAMICS_INVARIANT,
            ) from exc
        if (
            contract.distributed_training is not None
            and contract.training_dynamics.gradient_accumulation_steps
            != contract.distributed_training.gradient_accumulation_steps
        ):
            raise PretrainingArchContractError(
                "Divergência fail-closed entre training_dynamics.gradient_accumulation_steps "
                f"({contract.training_dynamics.gradient_accumulation_steps}) e "
                "distributed_training.gradient_accumulation_steps "
                f"({contract.distributed_training.gradient_accumulation_steps}).",
                reason=REASON_DISTRIBUTED_GRAD_ACCUM_MISMATCH,
            )

    if require_measured_mup_evidence:
        mup = contract.mup_coordinate_check
        if mup.evidence_digest is None:
            raise PretrainingArchContractError(
                "Contrato exige evidence_digest produzido por run_mup_coordinate_check() "
                "(valores autodeclarados são rejeitados fail-closed).",
                reason="missing_measured_mup_evidence_digest",
            )
        if mup.evidence is None:
            raise PretrainingArchContractError(
                "evidence_digest sem CoordinateCheckEvidence correspondente é rejeitado fail-closed.",
                reason="mup_evidence_missing_for_digest",
            )
        evidence_dict = mup.evidence.to_canonical_dict()
        if evidence_dict["parameterization"] != "mup":
            raise PretrainingArchContractError(
                f"Parametrização '{evidence_dict['parameterization']}' rejeitada: "
                "somente evidência medida de μP é aceita.",
                reason="non_mup_parameterization_rejected",
            )
        if (
            not mup.coordinate_check_passed
            or float(evidence_dict["optimal_lr_drift"]) > MUP_COORDINATE_CHECK_MAX_DRIFT
            or float(evidence_dict["max_act_norm_ratio"]) > MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO
        ):
            raise PretrainingArchContractError(
                "Coordinate check μP medido falhou nos limiares fail-closed "
                f"(drift={evidence_dict['optimal_lr_drift']}, "
                f"max_act_norm_ratio={evidence_dict['max_act_norm_ratio']}).",
                reason="measured_mup_coordinate_check_failed",
            )
    return contract


PretrainingArchContract = PretrainingArchitectureOptimizerContract


__all__ = [
    "ALLOWED_COMPUTE_DTYPES",
    "ALLOWED_EXPRESSIVITY_CLASS_VALUES",
    "ALLOWED_FP8_SCALING_STRATEGIES",
    "ALLOWED_FRONTIER_MOE_FAMILIES",
    "ALLOWED_LOSS_SCALING_MODES",
    "ALLOWED_PARAMETERIZATION_MODES",
    "COMPUTE_DTYPE_PARAM_BYTES",
    "DEBUG_MUP_MAX_PARAMS",
    "DEBUG_MUP_MIN_PARAMS",
    "DEFAULT_FP8_AMAX_HISTORY_LEN",
    "DEFAULT_FP16_INIT_SCALE",
    "DEFAULT_GRAD_CLIP_NORM",
    "DEFAULT_MAX_PIPELINE_BUBBLE_RATIO",
    "DEFAULT_RANK_SEED_STRIDE",
    "DISGUISED_PURE_EXPRESSIVITY_MARKERS",
    "FORBIDDEN_MUON_GROUP_TOKENS",
    "FRONTIER_MOE_MIN_PARAMS",
    "HYBRID_EXPLICIT_STATE_FAMILY_TOKENS",
    "HYBRID_EXTERNAL_QUALIFIER_TOKENS",
    "LOCAL_FIRST_MAX_PARAMS",
    "LOCAL_FIRST_MIN_PARAMS",
    "MUP_COORDINATE_CHECK_MAX_ACT_NORM_RATIO",
    "MUP_COORDINATE_CHECK_MAX_DRIFT",
    "PRETRAINING_ARCH_CONTRACT_SCHEMA_VERSION",
    "PROMOTABLE_EXPRESSIVITY_CLASSES",
    "PURE_NEURAL_EXPRESSIVITY_CLASSES",
    "REASON_ARCH_G1_DIGEST_MISMATCH",
    "REASON_ARCH_G1_HYBRID_DISGUISED_AS_PURE",
    "REASON_ARCH_G1_INVALID_EXPRESSIVITY_CLASS",
    "REASON_ARCH_G1_MISSING_EXPRESSIVITY_CLASS",
    "REASON_ARCH_G1_OUT_OF_CLASS_REJECTED",
    "REASON_BF16_FORBIDS_LOSS_SCALING",
    "REASON_DIST_INVALID_GQA_RATIO",
    "REASON_DIST_INVALID_SPEC",
    "REASON_DIST_NON_DETERMINISTIC_RANK_SEED",
    "REASON_DIST_PIPELINE_BUBBLE_EXCEEDED",
    "REASON_DIST_PIPELINE_SCHEDULE_WITHOUT_PP",
    "REASON_DIST_PP_REQUIRES_SCHEDULE",
    "REASON_DIST_TOPOLOGY_MISMATCH",
    "REASON_DIST_TP_HEADS_NOT_DIVISIBLE",
    "REASON_DIST_TP_KV_HEADS_NOT_DIVISIBLE",
    "REASON_DIST_TP_MISSING_HEADS",
    "REASON_DIST_VRAM_BUDGET_EXCEEDED",
    "REASON_FP8_FORBIDS_LOSS_SCALING",
    "REASON_FP8_INVALID_AMAX_HISTORY_LEN",
    "REASON_FP8_INVALID_FORMAT",
    "REASON_FP8_INVALID_SCALING_STRATEGY",
    "REASON_FP8_MISSING_SCALING_STRATEGY",
    "REASON_FP16_REQUIRES_DYNAMIC_GRAD_SCALER",
    "REASON_INVALID_GRAD_CLIP_NORM",
    "REASON_INVALID_LOSS_SCALING_INIT_SCALE",
    "REASON_INVALID_LOSS_SCALING_MODE",
    "REASON_NON_FINITE_LOSS_OR_GRAD",
    "REASON_NON_FP8_FORBIDS_FP8_FIELDS",
    "REQUIRED_FP8_FORMAT",
    "REQUIRED_LOCAL_FIRST_ATTENTION",
    "REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M",
    "REQUIRED_LR_SCHEDULE",
    "REQUIRED_MASTER_ACCUMULATOR_DTYPE",
    "ArchExpressivityContractError",
    "ArchExpressivityDeclaration",
    "ArchitectureSpec",
    "CoordinateCheckEvidence",
    "DistributedTrainingSpec",
    "ExpressivityClass",
    "MuPCoordinateCheckSpec",
    "NumericPrecisionSpec",
    "OptimizerPartitionSpec",
    "PipelineSchedule",
    "PretrainingArchContract",
    "PretrainingArchContractError",
    "PretrainingArchitectureOptimizerContract",
    "ScaleTier",
    "ShardingStrategy",
    "TrainingDynamicsContractError",
    "TrainingDynamicsSpec",
    "compute_arch_g1_digest",
    "compute_pipeline_bubble_ratio",
    "derive_rank_seed",
    "estimate_distributed_vram_gb",
    "family_declares_external_state",
    "parse_expressivity_class",
    "validate_arch_optimizer_contract",
    "validate_expressivity_class_arch_g1",
]
