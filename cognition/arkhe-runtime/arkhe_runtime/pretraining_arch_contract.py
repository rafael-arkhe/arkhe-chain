"""Contrato executável de arquitetura, parametrização μP e otimização de pré-treinamento (F1).

Declara as interfaces imutáveis e a assinatura de validação fail-closed acoplada ao
`ExperimentContract` (`experiment_contract.py`) para validar arquiteturas por faixa de
escala (`10M–300M`, `1B–8B` local-first, `30B–70B+` MoE/híbrido), coordinate check μP
com escada de transferência de LR (`50M -> 200M -> 500M`), schedule `WSD`, partição
disjunta `Muon`/`AdamW` e disciplina numérica `BF16`/`FP8` com acumuladores `FP32` e
`z-loss`.

Sem acoplamento a PyTorch/JAX e sem replicar acumuladores de `arkhe-rsi-jax`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from arkhe_runtime.experiment_contract import ExperimentContractError

PRETRAINING_ARCH_CONTRACT_SCHEMA_VERSION = "arkhe.f1.pretraining-arch-contract.v1"

ALLOWED_COMPUTE_DTYPES: frozenset[str] = frozenset({"BF16", "FP8"})
REQUIRED_MASTER_ACCUMULATOR_DTYPE = "FP32"
REQUIRED_LR_SCHEDULE = "WSD"
REQUIRED_LOCAL_FIRST_ATTENTION = "GQA"
ALLOWED_FRONTIER_MOE_FAMILIES: frozenset[str] = frozenset({"moe", "hybrid_moe"})
REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M: tuple[int, ...] = (50, 200, 500)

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


class ScaleTier(str, Enum):
    """Faixas de escala suportadas pelo contrato de pré-treinamento."""

    DEBUG_MUP = "debug_mup"
    LOCAL_FIRST = "local_first"
    FRONTIER_MOE = "frontier_moe"


class PretrainingArchContractError(ExperimentContractError):
    """Erro fail-closed de violação do contrato de arquitetura e otimização."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "pretraining_arch_contract_violation",
        invariant: str = "F0-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


@dataclass(frozen=True)
class ArchitectureSpec:
    """Especificação imutável de arquitetura por faixa de escala."""

    scale_tier: ScaleTier
    architecture_family: str
    total_params: int
    active_params: int
    attention_type: str
    qk_norm: bool
    qat_or_bitllm_compatible: bool
    mup_enabled: bool = True
    router_z_loss_coeff: float = 0.0

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação arquitetural em formato canônico determinístico."""
        raise NotImplementedError("Implementação pendente no Commit 2.")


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

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação de coordinate check μP em formato canônico."""
        raise NotImplementedError("Implementação pendente no Commit 2.")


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
        raise NotImplementedError("Implementação pendente no Commit 2.")


@dataclass(frozen=True)
class NumericPrecisionSpec:
    """Especificação imutável de precisão numérica e estabilização por z-loss."""

    compute_dtype: str
    master_accumulator_dtype: str
    z_loss_coeff: float

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a especificação numérica em formato canônico."""
        raise NotImplementedError("Implementação pendente no Commit 2.")


@dataclass(frozen=True)
class PretrainingArchitectureOptimizerContract:
    """Contrato agregador imutável de arquitetura, μP, otimização e precisão numérica."""

    architecture: ArchitectureSpec
    mup_coordinate_check: MuPCoordinateCheckSpec
    optimizer_partition: OptimizerPartitionSpec
    numeric_precision: NumericPrecisionSpec
    schema_version: str = PRETRAINING_ARCH_CONTRACT_SCHEMA_VERSION

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o contrato completo em dicionário canônico determinístico."""
        raise NotImplementedError("Implementação pendente no Commit 2.")

    def contract_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do contrato validado."""
        raise NotImplementedError("Implementação pendente no Commit 2.")


def validate_arch_optimizer_contract(
    contract: PretrainingArchitectureOptimizerContract,
) -> PretrainingArchitectureOptimizerContract:
    """Valida em modo fail-closed o contrato de arquitetura, μP, WSD, Muon/AdamW e precisão."""
    raise NotImplementedError("Implementação pendente no Commit 2.")


__all__ = [
    "ALLOWED_COMPUTE_DTYPES",
    "ALLOWED_FRONTIER_MOE_FAMILIES",
    "DEBUG_MUP_MAX_PARAMS",
    "DEBUG_MUP_MIN_PARAMS",
    "FORBIDDEN_MUON_GROUP_TOKENS",
    "FRONTIER_MOE_MIN_PARAMS",
    "LOCAL_FIRST_MAX_PARAMS",
    "LOCAL_FIRST_MIN_PARAMS",
    "PRETRAINING_ARCH_CONTRACT_SCHEMA_VERSION",
    "REQUIRED_LOCAL_FIRST_ATTENTION",
    "REQUIRED_LOCAL_FIRST_TRANSFER_LADDER_M",
    "REQUIRED_LR_SCHEDULE",
    "REQUIRED_MASTER_ACCUMULATOR_DTYPE",
    "ArchitectureSpec",
    "MuPCoordinateCheckSpec",
    "NumericPrecisionSpec",
    "OptimizerPartitionSpec",
    "PretrainingArchContractError",
    "PretrainingArchitectureOptimizerContract",
    "ScaleTier",
    "validate_arch_optimizer_contract",
]
