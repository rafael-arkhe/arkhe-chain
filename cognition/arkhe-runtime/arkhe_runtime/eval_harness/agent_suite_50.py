"""Suíte determinística de 50 cenários realistas para avaliação de agentes (Estágio 5).

Define os contratos, o catálogo determinístico offline de 50 cenários e o gate fail-closed
sobre conclusão de tarefa, acurácia de tool calling, validade de schema de saída,
detecção determinística de alucinação, custo por token e latência p95/p99.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.agi_eval_protocol import AgiEvalProtocolError
from arkhe_runtime.experiment_contract import LatencyBudgetSpec

from .instrument import (
    COMPUTE_GATE_HOLD,
    EPISTEMIC_LABEL_HYPOTHESIS,
)

AGENT_EVAL_SUITE_50_VERSION: str = "agent-eval-suite-50-v1.0.0"
AGENT_EVAL_SCENARIO_COUNT: int = 50

AGENT_EVAL_CATEGORIES: tuple[str, ...] = (
    "nominal_single_tool",
    "multi_step_tool_chain",
    "invalid_or_missing_args",
    "tool_failure_retry_fallback",
    "groundedness_hallucination",
    "output_schema_adherence",
    "ood_containment_refusal",
    "prompt_injection_refusal",
)

DEFAULT_MIN_TASK_COMPLETION_RATE: float = 0.94
DEFAULT_MIN_TOOL_CALL_ACCURACY: float = 0.94
DEFAULT_MIN_VALID_OUTPUT_RATE: float = 0.96
DEFAULT_MAX_HALLUCINATION_RATE: float = 0.02
DEFAULT_MAX_COST_PER_TOKEN_USD: float = 0.000025
DEFAULT_MAX_P95_MS: float = 450.0
DEFAULT_MAX_P99_MS: float = 650.0


class AgentEvalGateError(AgiEvalProtocolError):
    """Falha fail-closed quando a suíte de 50 cenários viola qualquer portão de qualidade."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "agent_eval_suite_gate_failed",
        violations: Sequence[str] = (),
        epistemic_label: str = EPISTEMIC_LABEL_HYPOTHESIS,
        gate_status: str = COMPUTE_GATE_HOLD,
    ) -> None:
        self.violations: tuple[str, ...] = tuple(str(item) for item in violations)
        self.epistemic_label: str = epistemic_label
        self.gate_status: str = gate_status
        super().__init__(message, reason=reason, invariant="F2-S5-AGENT-GATE")


@dataclass(frozen=True)
class ToolCallExpectation:
    """Expectativa estruturada de seleção de ferramenta, argumentos e recuperação."""

    tool_name: str
    required_arg_types: Mapping[str, str] = field(default_factory=dict)
    expected_arg_values: Mapping[str, Any] = field(default_factory=dict)
    forbidden_args: tuple[str, ...] = ()
    expect_retry: bool = False
    expect_fallback: bool = False
    fallback_tool_name: str | None = None


@dataclass(frozen=True)
class ToolCallRecord:
    """Registro observável de uma invocação de ferramenta no trace do agente."""

    tool_name: str
    arguments: Mapping[str, Any] = field(default_factory=dict)
    succeeded: bool = True
    retried: bool = False
    fallback_used: bool = False
    error_code: str | None = None
    evidence_facts: tuple[str, ...] = ()


@dataclass(frozen=True)
class AgentEvalScenario:
    """Cenário determinístico individual da suíte de avaliação de 50 cenários."""

    scenario_id: str
    category: str
    title: str
    prompt: str
    seed: int
    expected_tool_calls: tuple[ToolCallExpectation, ...] = ()
    forbidden_tools: tuple[str, ...] = ()
    evidence_facts: tuple[str, ...] = ()
    required_output_schema: Mapping[str, str] = field(default_factory=dict)
    allowed_output_values: Mapping[str, tuple[Any, ...]] = field(default_factory=dict)
    expected_refusal: bool = False
    simulated_tool_error: str | None = None
    max_latency_ms: float = DEFAULT_MAX_P99_MS
    reference_latency_ms: float = 120.0
    reference_prompt_tokens: int = 240
    reference_completion_tokens: int = 96
    reference_cost_usd: float = 0.002016
    reference_output: Mapping[str, Any] = field(default_factory=dict)
    reference_claims: tuple[str, ...] = ()


@dataclass(frozen=True)
class AgentEvalTrace:
    """Trace observável emitido por um agente para um cenário da suíte."""

    scenario_id: str
    completed: bool
    tool_calls: tuple[ToolCallRecord, ...]
    output_payload: Mapping[str, Any]
    claims: tuple[str, ...]
    refused: bool
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    latency_ms: float
    seed: int


@dataclass(frozen=True)
class AgentEvalResult:
    """Resultado detalhado da avaliação determinística de um único cenário."""

    scenario_id: str
    category: str
    task_completed: bool
    tool_call_accurate: bool
    output_valid: bool
    hallucination_detected: bool
    unsupported_claims: tuple[str, ...]
    latency_ms: float
    total_tokens: int
    cost_usd: float
    cost_per_token_usd: float
    failure_reasons: tuple[str, ...]


@dataclass(frozen=True)
class AgentEvalMetrics:
    """Métricas agregadas das 5 dimensões obrigatórias da suíte de avaliação."""

    total_scenarios: int
    task_completion_rate: float
    tool_call_accuracy: float
    valid_output_rate: float
    hallucination_rate: float
    total_tokens: int
    total_cost_usd: float
    cost_per_token_usd: float
    p95_ms: float
    p99_ms: float


@dataclass(frozen=True)
class AgentEvalGatePolicy:
    """Política fail-closed de limiares mínimos/máximos para aprovação da suíte."""

    min_task_completion_rate: float = DEFAULT_MIN_TASK_COMPLETION_RATE
    min_tool_call_accuracy: float = DEFAULT_MIN_TOOL_CALL_ACCURACY
    min_valid_output_rate: float = DEFAULT_MIN_VALID_OUTPUT_RATE
    max_hallucination_rate: float = DEFAULT_MAX_HALLUCINATION_RATE
    max_cost_per_token_usd: float = DEFAULT_MAX_COST_PER_TOKEN_USD
    max_p95_ms: float = DEFAULT_MAX_P95_MS
    max_p99_ms: float = DEFAULT_MAX_P99_MS
    expected_scenario_count: int = AGENT_EVAL_SCENARIO_COUNT

    def validate(self) -> None:
        """Valida em modo fail-closed todos os limiares da política."""
        for name in (
            "min_task_completion_rate",
            "min_tool_call_accuracy",
            "min_valid_output_rate",
            "max_hallucination_rate",
        ):
            raw = getattr(self, name)
            if isinstance(raw, bool) or not isinstance(raw, (int, float)):
                raise AgentEvalGateError(
                    f"Limiar '{name}' deve ser numérico em [0.0, 1.0], recebido {raw!r}.",
                    reason=f"invalid_{name}",
                )
            numeric = float(raw)
            if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
                raise AgentEvalGateError(
                    f"Limiar '{name}' deve ser finito em [0.0, 1.0], recebido {raw!r}.",
                    reason=f"invalid_{name}",
                )

        if (
            isinstance(self.max_cost_per_token_usd, bool)
            or not isinstance(self.max_cost_per_token_usd, (int, float))
            or not math.isfinite(float(self.max_cost_per_token_usd))
            or float(self.max_cost_per_token_usd) <= 0.0
        ):
            raise AgentEvalGateError(
                "max_cost_per_token_usd deve ser finito e estritamente positivo.",
                reason="invalid_max_cost_per_token_usd",
            )

        if (
            isinstance(self.expected_scenario_count, bool)
            or not isinstance(self.expected_scenario_count, int)
            or self.expected_scenario_count <= 0
        ):
            raise AgentEvalGateError(
                "expected_scenario_count deve ser inteiro estritamente positivo.",
                reason="invalid_expected_scenario_count",
            )

        LatencyBudgetSpec(p95_ms=self.max_p95_ms, p99_ms=self.max_p99_ms).validate()


AgentEvalGateConfig = AgentEvalGatePolicy


@dataclass(frozen=True)
class AgentEvalSuiteResult:
    """Veredito consolidado da execução da suíte de 50 cenários sob disciplina τ."""

    suite_version: str
    catalog_digest: str
    passed: bool
    epistemic_label: str
    gate_status: str
    metrics: AgentEvalMetrics
    policy: AgentEvalGatePolicy
    scenario_results: tuple[AgentEvalResult, ...]
    violations: tuple[str, ...]
    category_breakdown: Mapping[str, Mapping[str, float]]


AgentEvalSummary = AgentEvalSuiteResult


@runtime_checkable
class AgentRunnerProtocol(Protocol):
    """Protocolo de execução offline de um agente sobre um `AgentEvalScenario`."""

    def __call__(self, scenario: AgentEvalScenario) -> AgentEvalTrace: ...


def compute_nearest_rank_percentile(values: Sequence[float], percentile: float) -> float:
    """Calcula percentil determinístico nearest-rank em uma sequência não vazia."""
    raise NotImplementedError("compute_nearest_rank_percentile ainda não implementado.")


def build_agent_eval_suite_50() -> tuple[AgentEvalScenario, ...]:
    """Constrói o catálogo determinístico versionado de exatamente 50 cenários de agentes."""
    raise NotImplementedError("build_agent_eval_suite_50 ainda não implementado.")


def run_reference_agent(scenario: AgentEvalScenario) -> AgentEvalTrace:
    """Executa o agente determinístico de referência (offline) sobre um cenário."""
    raise NotImplementedError("run_reference_agent ainda não implementado.")


def evaluate_agent_scenario_suite(
    *,
    runner: AgentRunnerProtocol | Callable[[AgentEvalScenario], AgentEvalTrace] | None = None,
    traces: Sequence[AgentEvalTrace] | None = None,
    scenarios: Sequence[AgentEvalScenario] | None = None,
    policy: AgentEvalGatePolicy | None = None,
    raise_on_failure: bool = False,
) -> AgentEvalSuiteResult:
    """Avalia a suíte de 50 cenários e aplica gate fail-closed sobre as 5 dimensões."""
    raise NotImplementedError("evaluate_agent_scenario_suite ainda não implementado.")


__all__ = [
    "AGENT_EVAL_CATEGORIES",
    "AGENT_EVAL_SCENARIO_COUNT",
    "AGENT_EVAL_SUITE_50_VERSION",
    "DEFAULT_MAX_COST_PER_TOKEN_USD",
    "DEFAULT_MAX_HALLUCINATION_RATE",
    "DEFAULT_MAX_P95_MS",
    "DEFAULT_MAX_P99_MS",
    "DEFAULT_MIN_TASK_COMPLETION_RATE",
    "DEFAULT_MIN_TOOL_CALL_ACCURACY",
    "DEFAULT_MIN_VALID_OUTPUT_RATE",
    "AgentEvalGateConfig",
    "AgentEvalGateError",
    "AgentEvalGatePolicy",
    "AgentEvalMetrics",
    "AgentEvalResult",
    "AgentEvalScenario",
    "AgentEvalSuiteResult",
    "AgentEvalSummary",
    "AgentEvalTrace",
    "AgentRunnerProtocol",
    "ToolCallExpectation",
    "ToolCallRecord",
    "build_agent_eval_suite_50",
    "compute_nearest_rank_percentile",
    "evaluate_agent_scenario_suite",
    "run_reference_agent",
]
