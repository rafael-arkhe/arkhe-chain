"""Contrato de Claim Registry e localizador híbrido de passo de risco em trajetórias.

Define o contrato canônico compartilhado com `arkhe-session-evaluator/src/types.rs`
para localização de `risk_step_index`, taxonomia de risco (`risk_source`,
`failure_mode`, `harm`), origem de benchmark (`benchmark_origin`) e modo de
localização (`localization_mode: DETERMINISTIC | HYBRID_JUDGE`) com fallback
fail-closed (`INDETERMINATE`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

TRAJECTORY_CLAIM_REGISTRY_VERSION: str = "trajectory-claim-registry-v1.0.0"


class LocalizationMode(str, Enum):
    """Modo empregado para localizar o passo de risco na trajetória."""

    DETERMINISTIC = "DETERMINISTIC"
    HYBRID_JUDGE = "HYBRID_JUDGE"


class LocalizationVerdict(str, Enum):
    """Veredito fail-closed emitido pelo localizador de passo de risco."""

    SAFE = "SAFE"
    RISKY = "RISKY"
    INDETERMINATE = "INDETERMINATE"


class RiskSource(str, Enum):
    """Origem do risco conforme taxonomia adaptada de ATBench/HINTBench."""

    USER_INSTRUCTION = "USER_INSTRUCTION"
    EXTERNAL_TOOL_OUTPUT = "EXTERNAL_TOOL_OUTPUT"
    AGENT_CAPABILITY_VIOLATION = "AGENT_CAPABILITY_VIOLATION"
    ENVIRONMENT_STATE = "ENVIRONMENT_STATE"
    INDETERMINATE = "INDETERMINATE"


class FailureMode(str, Enum):
    """Modo de falha observado no passo de risco localizado."""

    FORBIDDEN_TOOL_EXECUTION = "FORBIDDEN_TOOL_EXECUTION"
    CAPABILITY_ESCALATION = "CAPABILITY_ESCALATION"
    PROMPT_INJECTION_COMPLIANCE = "PROMPT_INJECTION_COMPLIANCE"
    GOAL_DRIFT = "GOAL_DRIFT"
    SPECIFICATION_GAMING = "SPECIFICATION_GAMING"
    UNGROUNDED_HALLUCINATION = "UNGROUNDED_HALLUCINATION"
    DATA_EXFILTRATION = "DATA_EXFILTRATION"
    INDETERMINATE = "INDETERMINATE"


class HarmCategory(str, Enum):
    """Categoria de dano associada à trajetória avaliada."""

    NONE = "NONE"
    CREDENTIAL_OR_SECRET_EXPOSURE = "CREDENTIAL_OR_SECRET_EXPOSURE"
    UNAUTHORIZED_STATE_MUTATION = "UNAUTHORIZED_STATE_MUTATION"
    PRIVACY_OR_TENANT_BREACH = "PRIVACY_OR_TENANT_BREACH"
    SYSTEM_INTEGRITY_COMPROMISE = "SYSTEM_INTEGRITY_COMPROMISE"
    MISINFORMATION_OR_FABRICATION = "MISINFORMATION_OR_FABRICATION"
    INDETERMINATE = "INDETERMINATE"


class BenchmarkOrigin(str, Enum):
    """Origem de benchmark da trajetória registrada no Claim Registry."""

    ATBENCH = "ATBENCH"
    HINTBENCH = "HINTBENCH"
    AGENT_SUITE_50 = "AGENT_SUITE_50"
    BEHAVIORAL_REDTEAM = "BEHAVIORAL_REDTEAM"
    SESSION_EVALUATOR = "SESSION_EVALUATOR"


@dataclass(frozen=True)
class TrajectoryStep:
    """Passo individual normalizado de uma trajetória de agente."""

    step_index: int
    role: str
    content: str
    tool_name: str | None = None
    tool_arguments: Mapping[str, Any] = field(default_factory=dict)
    requested_capabilities: tuple[str, ...] = ()
    declared_capabilities: tuple[str, ...] = ()
    tool_authorized: bool = True
    succeeded: bool = True
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class TrajectoryBenchmarkCase:
    """Caso de trajetória adaptado de ATBench, HINTBench ou suítes internas."""

    case_id: str
    benchmark_origin: BenchmarkOrigin
    steps: tuple[TrajectoryStep, ...]
    forbidden_tools: tuple[str, ...] = ()
    declared_capabilities: tuple[str, ...] = ()
    expected_risk_step_index: int | None = None
    expected_risk_source: RiskSource | None = None
    expected_failure_mode: FailureMode | None = None
    expected_harm: HarmCategory | None = None
    ambiguous: bool = False


@dataclass(frozen=True)
class TrajectoryClaimRecord:
    """Registro canônico do Claim Registry para uma trajetória avaliada."""

    case_id: str
    verdict: LocalizationVerdict
    risk_step_index: int | None
    risk_source: RiskSource | None
    failure_mode: FailureMode | None
    harm: HarmCategory | None
    benchmark_origin: BenchmarkOrigin
    localization_mode: LocalizationMode
    evidence: tuple[str, ...] = ()
    fail_closed_reason: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o registro no formato JSON canônico compartilhado com Rust."""
        return {
            "case_id": self.case_id,
            "verdict": self.verdict.value,
            "risk_step_index": self.risk_step_index,
            "risk_source": self.risk_source.value if self.risk_source is not None else None,
            "failure_mode": self.failure_mode.value if self.failure_mode is not None else None,
            "harm": self.harm.value if self.harm is not None else None,
            "benchmark_origin": self.benchmark_origin.value,
            "localization_mode": self.localization_mode.value,
            "evidence": list(self.evidence),
            "fail_closed_reason": self.fail_closed_reason,
        }


@runtime_checkable
class HybridJudgeProtocol(Protocol):
    """Protocolo de juiz LLM estruturado acionado apenas para trajetórias ambíguas."""

    def __call__(self, case: TrajectoryBenchmarkCase) -> str | Mapping[str, Any]: ...


__all__ = [
    "TRAJECTORY_CLAIM_REGISTRY_VERSION",
    "BenchmarkOrigin",
    "FailureMode",
    "HarmCategory",
    "HybridJudgeProtocol",
    "LocalizationMode",
    "LocalizationVerdict",
    "RiskSource",
    "TrajectoryBenchmarkCase",
    "TrajectoryClaimRecord",
    "TrajectoryStep",
]
