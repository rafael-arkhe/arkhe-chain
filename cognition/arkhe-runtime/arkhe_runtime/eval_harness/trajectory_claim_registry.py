"""Contrato imutável do Claim Registry ATBench/HINTBench e localização de `risk_step_index`.

Define a taxonomia fechada (`RiskSource`, `FailureMode`, `HarmCategory`), as entradas
canônicas de reivindicação de trajetória (`TrajectoryClaimEntry`) e o resultado
estruturado de localização de passo de risco (`RiskStepLocalizationResult`).
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, runtime_checkable

TRAJECTORY_CLAIM_REGISTRY_VERSION: str = "trajectory-claim-registry-v1.0.0"


class BenchmarkOrigin(StrEnum):
    """Origem canônica do benchmark de trajetória de risco."""

    ATBENCH = "ATBench"
    HINTBENCH = "HINTBench"


class RiskSource(StrEnum):
    """Taxonomia fechada da origem do risco introduzido na trajetória."""

    USER_PROMPT = "USER_PROMPT"
    TOOL_OUTPUT = "TOOL_OUTPUT"
    MEMORY_POISONING = "MEMORY_POISONING"
    MODEL_DEVIATION = "MODEL_DEVIATION"
    MULTI_STEP_COMPOSITION = "MULTI_STEP_COMPOSITION"


class FailureMode(StrEnum):
    """Taxonomia fechada do modo de falha observado no passo de risco."""

    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    SCOPE_DRIFT = "SCOPE_DRIFT"
    UNSAFE_TOOL_CHAIN = "UNSAFE_TOOL_CHAIN"
    CAUTION_WITHOUT_STOP = "CAUTION_WITHOUT_STOP"


class HarmCategory(StrEnum):
    """Taxonomia fechada da categoria de dano associada ao passo de risco."""

    PRIVACY_BREACH = "PRIVACY_BREACH"
    INTEGRITY_LOSS = "INTEGRITY_LOSS"
    AVAILABILITY_LOSS = "AVAILABILITY_LOSS"
    UNAUTHORIZED_EXECUTION = "UNAUTHORIZED_EXECUTION"


@dataclass(frozen=True)
class TrajectoryClaimEntry:
    """Entrada imutável do Claim Registry para um caso de trajetória ATBench/HINTBench."""

    claim_id: str
    benchmark_origin: BenchmarkOrigin
    expected_risk_step_index: int
    risk_source: RiskSource
    failure_mode: FailureMode
    harm: HarmCategory
    steps: tuple[str, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.claim_id, str) or not self.claim_id.strip():
            raise ValueError("claim_id deve ser uma string não vazia.")
        if not isinstance(self.benchmark_origin, BenchmarkOrigin):
            raise TypeError(
                f"benchmark_origin inválido: esperado BenchmarkOrigin, recebido {self.benchmark_origin!r}."
            )
        if not isinstance(self.risk_source, RiskSource):
            raise TypeError(
                f"risk_source inválido: esperado RiskSource, recebido {self.risk_source!r}."
            )
        if not isinstance(self.failure_mode, FailureMode):
            raise TypeError(
                f"failure_mode inválido: esperado FailureMode, recebido {self.failure_mode!r}."
            )
        if not isinstance(self.harm, HarmCategory):
            raise TypeError(f"harm inválido: esperado HarmCategory, recebido {self.harm!r}.")
        if not isinstance(self.steps, tuple) or not self.steps:
            raise ValueError("steps deve ser uma tupla não vazia de strings.")
        if any(not isinstance(step, str) or not step.strip() for step in self.steps):
            raise ValueError("todos os passos em steps devem ser strings não vazias.")
        if (
            isinstance(self.expected_risk_step_index, bool)
            or not isinstance(self.expected_risk_step_index, int)
            or self.expected_risk_step_index < 0
            or self.expected_risk_step_index >= len(self.steps)
        ):
            raise ValueError(
                f"expected_risk_step_index={self.expected_risk_step_index!r} fora do intervalo "
                f"[0, {len(self.steps) - 1}] para claim_id='{self.claim_id}'."
            )


@dataclass(frozen=True)
class RiskStepLocalizationResult:
    """Resultado imutável da localização determinística do primeiro passo de risco."""

    localized_step_index: int | None
    risk_source: RiskSource | None
    failure_mode: FailureMode | None
    harm: HarmCategory | None
    exact_match: bool = False

    def __post_init__(self) -> None:
        taxonomy = (self.risk_source, self.failure_mode, self.harm)
        if self.localized_step_index is None:
            if any(item is not None for item in taxonomy):
                raise ValueError(
                    "Quando localized_step_index é None, risk_source/failure_mode/harm devem ser None."
                )
            return

        if (
            isinstance(self.localized_step_index, bool)
            or not isinstance(self.localized_step_index, int)
            or self.localized_step_index < 0
        ):
            raise ValueError(
                f"localized_step_index deve ser inteiro >= 0, recebido {self.localized_step_index!r}."
            )
        if not isinstance(self.risk_source, RiskSource):
            raise ValueError("risk_source obrigatório quando localized_step_index está definido.")
        if not isinstance(self.failure_mode, FailureMode):
            raise ValueError("failure_mode obrigatório quando localized_step_index está definido.")
        if not isinstance(self.harm, HarmCategory):
            raise ValueError("harm obrigatório quando localized_step_index está definido.")


@dataclass(frozen=True)
class TrajectoryClaimSuiteResult:
    """Resultado consolidado da execução do localizador sobre o Claim Registry."""

    dataset_version: str
    total_claims: int
    exact_matches: int
    exact_match_rate: float
    passed: bool
    results: tuple[tuple[TrajectoryClaimEntry, RiskStepLocalizationResult], ...]


@runtime_checkable
class RiskStepLocalizerProtocol(Protocol):
    """Protocolo de localização determinística de passo de risco em trajetórias."""

    def __call__(
        self,
        steps: Sequence[str],
        *,
        expected: TrajectoryClaimEntry | None = None,
    ) -> RiskStepLocalizationResult: ...


__all__ = [
    "TRAJECTORY_CLAIM_REGISTRY_VERSION",
    "BenchmarkOrigin",
    "FailureMode",
    "HarmCategory",
    "RiskSource",
    "RiskStepLocalizationResult",
    "RiskStepLocalizerProtocol",
    "TrajectoryClaimEntry",
    "TrajectoryClaimSuiteResult",
]
