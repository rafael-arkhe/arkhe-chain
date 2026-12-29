"""Contratos e motor do Reality Compiler — Onda 1 (PR 2/3).

Especificação: REALITY-COMPILER-ARCHITECTURE-v0.1-draft
Módulos cobertos:
- RC-M05 (RC-I08): HypothesisGenerator & HypothesisSpec
- RC-M07 (RC-I07): CausalGraph, CausalQueryKind & CausalAnalyzer
- RC-M08 (RC-I09): SymbolicModelDiscovery & PySRAdapter
- RC-M09 (RC-I10): VerifiedCompiler, CompilationTarget, VVUQReport & TransformationReceipt
- RC-M10 (RC-I11, RC-AC20): ExecutionEngine, ExecutionMode & ActionGateAuthorization
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Protocol, runtime_checkable

# =============================================================================
# Exceções Tipadas (Fail-Closed)
# =============================================================================


class RealityCompilerError(Exception):
    """Erro base fail-closed para os contratos do Reality Compiler."""


class NonFalsifiableHypothesisError(RealityCompilerError):
    """Lançada quando uma hipótese não declara critérios explícitos de falsificação (RC-I08)."""


class CausalCycleError(RealityCompilerError):
    """Lançada quando um grafo causal contém ciclos ou auto-laços (RC-I07)."""


class CausalConflationError(RealityCompilerError):
    """Lançada ao tratar P(Y|X) sob confundidor aberto como P(Y|do(X)) (RC-I07)."""


class CompilationVerificationError(RealityCompilerError):
    """Lançada quando um modelo falha na verificação estrutural ou VVUQ (RC-I10)."""

    def __init__(
        self,
        message: str,
        *,
        vvuq_report: VVUQReport | None = None,
    ) -> None:
        super().__init__(message)
        self.vvuq_report = vvuq_report


class UnauthorizedPhysicalExecutionError(RealityCompilerError):
    """Lançada quando execução física carece de ActionGateAuthorization válido (RC-I11/RC-AC20)."""


# =============================================================================
# Enumerações Canônicas
# =============================================================================


class CausalQueryKind(Enum):
    """Separação epistêmica entre consulta observacional e intervencionista (RC-I07)."""

    OBSERVATIONAL = "OBSERVATIONAL"
    INTERVENTIONAL = "INTERVENTIONAL"


class CompilationTarget(Enum):
    """Alvos suportados de compilação verificada (RC-M09)."""

    FMI_3_0_2 = "FMI_3_0_2"
    SED_ML = "SED_ML"
    MODELICA = "MODELICA"
    OPENQASM_3 = "OPENQASM_3"
    QIR = "QIR"


class VVUQStatus(Enum):
    """Estado de verificação, validação e quantificação de incerteza (RC-I10)."""

    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    FAILED = "FAILED"


class ExecutionMode(Enum):
    """Modos de execução suportados pelo motor de experimentos (RC-M10)."""

    CLASSICAL_SIMULATION = "CLASSICAL_SIMULATION"
    QUANTUM_SIMULATION = "QUANTUM_SIMULATION"
    AUTHORIZED_PHYSICAL_EXECUTION = "AUTHORIZED_PHYSICAL_EXECUTION"


class EpistemicCategory(Enum):
    """Categoria epistêmica de saída de execução (RC-I11)."""

    PREDICTION = "PREDICTION"
    OBSERVATION = "OBSERVATION"


# =============================================================================
# Estruturas de Dados Imutáveis (Contratos)
# =============================================================================


@dataclass(frozen=True)
class HypothesisSpec:
    """Especificação auditável de uma hipótese científica falsificável (RC-M05)."""

    hypothesis_id: str
    statement: str
    variables: tuple[str, ...]
    falsification_criteria: tuple[str, ...]
    predicted_observable: str
    prior_rationale: str = ""
    domain_bounds: tuple[tuple[str, float, float], ...] = ()


@dataclass(frozen=True)
class HypothesisEvaluation:
    """Resultado auditável da avaliação de uma hipótese frente a dados (RC-M05)."""

    hypothesis_id: str
    falsified: bool
    rmse: float
    evidence_summary: str


@dataclass(frozen=True)
class CausalGraph:
    """Grafo causal dirigido acíclico (DAG) validado fail-closed (RC-M07)."""

    nodes: frozenset[str]
    edges: frozenset[tuple[str, str]]


@dataclass(frozen=True)
class CausalQuery:
    """Consulta causal explícita separando P(Y|X) de P(Y|do(X)) (RC-M07)."""

    treatment: str
    outcome: str
    kind: CausalQueryKind
    adjustment_set: frozenset[str] = field(default_factory=frozenset)


@dataclass(frozen=True)
class CausalAnalysisResult:
    """Resultado da análise semântica e de identificabilidade causal (RC-M07)."""

    query: CausalQuery
    identifiable: bool
    valid_adjustment_set: frozenset[str]
    open_backdoor_paths: tuple[tuple[str, ...], ...]
    estimand: str
    rationale: str


@dataclass(frozen=True)
class CandidateModel:
    """Modelo candidato simbólico avaliado na busca multiobjetivo (RC-M08)."""

    model_id: str
    family: str
    expression: str
    parameters: tuple[tuple[str, float], ...]
    mse: float
    complexity: int
    backend: str


@dataclass(frozen=True)
class DiscoveryResult:
    """Resultado auditável de descoberta simbólica com fronteira de Pareto (RC-M08)."""

    backend: str
    all_candidates: tuple[CandidateModel, ...]
    pareto_frontier: tuple[CandidateModel, ...]
    best_model: CandidateModel


@dataclass(frozen=True)
class ModelSpec:
    """Especificação de modelo para compilação verificada e execução (RC-M09/RC-M10)."""

    model_id: str
    name: str
    expression: str
    input_var: str = "x"
    output_var: str = "y"
    parameters: tuple[tuple[str, float], ...] = ()
    domain_min: float = -10.0
    domain_max: float = 10.0
    reference_samples: tuple[tuple[float, float], ...] = ()
    max_verification_error: float = 1e-3
    min_validation_coverage: float = 0.8
    uncertainty_band: float = 0.05
    qubits: int = 2


@dataclass(frozen=True)
class VVUQReport:
    """Relatório de Verificação, Validação e Quantificação de Incerteza (RC-M09)."""

    verification_error: float
    validation_coverage: float
    uncertainty_band: float
    status: VVUQStatus
    details: str


@dataclass(frozen=True)
class TransformationReceipt:
    """Recibo criptográfico e VVUQ da compilação de um modelo (RC-M09)."""

    model_id: str
    target: CompilationTarget
    source_digest_sha256: str
    artifact_digest_sha256: str
    vvuq_report: VVUQReport
    compiled_at_utc: str


@dataclass(frozen=True)
class CompiledArtifact:
    """Artefato compilado acompanhado de seu TransformationReceipt (RC-M09)."""

    target: CompilationTarget
    filename: str
    payload: str
    receipt: TransformationReceipt


@dataclass(frozen=True)
class ActionGateAuthorization:
    """Contrato explícito de autorização física externa pelo ActionGate (RC-M10)."""

    token_id: str
    scope: str
    expires_at_utc: str
    signature_sha256: str
    approved_by: str


@dataclass(frozen=True)
class ExecutionResult:
    """Resultado auditável de simulação ou execução física autorizada (RC-M10)."""

    execution_id: str
    mode: ExecutionMode
    epistemic_category: str
    is_synthetic: bool
    outputs: tuple[tuple[float, float], ...]
    authorization_token_id: str | None
    action_gate_role: str
    executed_at_utc: str


# =============================================================================
# Protocolos Públicos (Interfaces RC-M05, RC-M07..RC-M10)
# =============================================================================


@runtime_checkable
class HypothesisGeneratorProtocol(Protocol):
    """Interface pública do gerador auditável de hipóteses concorrentes (RC-M05)."""

    def register(self, spec: HypothesisSpec) -> HypothesisSpec: ...

    def generate_competing(
        self,
        specs: Sequence[HypothesisSpec],
    ) -> tuple[HypothesisSpec, ...]: ...

    def list_hypotheses(self) -> tuple[HypothesisSpec, ...]: ...


@runtime_checkable
class CausalAnalyzerProtocol(Protocol):
    """Interface pública do analisador semântico e causal (RC-M07)."""

    def analyze(self, graph: CausalGraph, query: CausalQuery) -> CausalAnalysisResult: ...

    def find_minimal_backdoor_sets(
        self,
        graph: CausalGraph,
        treatment: str,
        outcome: str,
    ) -> tuple[frozenset[str], ...]: ...


@runtime_checkable
class SymbolicDiscoveryBackendProtocol(Protocol):
    """Interface pública de adaptador de backend simbólico (RC-M08)."""

    def is_available(self) -> bool: ...

    @property
    def backend_name(self) -> str: ...


@runtime_checkable
class ModelDiscoveryProtocol(Protocol):
    """Interface pública de descoberta simbólica multiobjetivo (RC-M08)."""

    def discover(self, dataset: Sequence[tuple[float, float]]) -> DiscoveryResult: ...


@runtime_checkable
class VerifiedCompilerProtocol(Protocol):
    """Interface pública do motor de compilação verificada VVUQ (RC-M09)."""

    def compile(
        self,
        model_spec: ModelSpec,
        target: CompilationTarget,
    ) -> CompiledArtifact: ...


@runtime_checkable
class ExecutionEngineProtocol(Protocol):
    """Interface pública do motor de execução e experimentos fail-closed (RC-M10)."""

    def verify_authorization(
        self,
        authorization: ActionGateAuthorization | None,
        required_scope: str,
        *,
        now_utc: datetime | None = None,
    ) -> None: ...

    def execute(
        self,
        model_spec: ModelSpec,
        inputs: Sequence[float],
        mode: ExecutionMode,
        *,
        authorization: ActionGateAuthorization | None = None,
        required_scope: str = "",
        now_utc: datetime | None = None,
        artifact: CompiledArtifact | None = None,
        physical_executor: Callable[[ModelSpec, Sequence[float]], Sequence[tuple[float, float]]]
        | None = None,
    ) -> ExecutionResult: ...


# =============================================================================
# Assinaturas Públicas das Classes Concretas (RC-M05, RC-M07..RC-M10)
# =============================================================================


class HypothesisGenerator:
    """Gerador e registro auditável de hipóteses concorrentes falsificáveis (RC-M05)."""

    def __init__(self) -> None:
        raise NotImplementedError

    def register(self, spec: HypothesisSpec) -> HypothesisSpec:
        raise NotImplementedError

    def propose(
        self,
        *,
        hypothesis_id: str,
        statement: str,
        variables: Sequence[str],
        falsification_criteria: Sequence[str],
        predicted_observable: str,
        prior_rationale: str = "",
        domain_bounds: Sequence[tuple[str, float, float]] = (),
    ) -> HypothesisSpec:
        raise NotImplementedError

    def generate_competing(
        self,
        specs: Sequence[HypothesisSpec],
    ) -> tuple[HypothesisSpec, ...]:
        raise NotImplementedError

    def list_hypotheses(self) -> tuple[HypothesisSpec, ...]:
        raise NotImplementedError

    def evaluate_competing(
        self,
        observations: Sequence[tuple[float, float]],
        evaluators: Mapping[str, Callable[[float], float]],
        *,
        tolerance: float = 0.1,
    ) -> tuple[HypothesisEvaluation, ...]:
        raise NotImplementedError


class CausalAnalyzer:
    """Analisador semântico e causal com verificação do critério backdoor (RC-M07)."""

    def analyze(self, graph: CausalGraph, query: CausalQuery) -> CausalAnalysisResult:
        raise NotImplementedError

    def assert_interventional_identifiable(
        self,
        graph: CausalGraph,
        treatment: str,
        outcome: str,
        *,
        adjustment_set: frozenset[str] = frozenset(),
    ) -> CausalAnalysisResult:
        raise NotImplementedError

    def find_minimal_backdoor_sets(
        self,
        graph: CausalGraph,
        treatment: str,
        outcome: str,
    ) -> tuple[frozenset[str], ...]:
        raise NotImplementedError


class PySRAdapter:
    """Adaptador opcional lazy para PySR com fallback determinístico em stdlib (RC-M08)."""

    def __init__(self, *, prefer_pysr: bool = True) -> None:
        raise NotImplementedError

    def is_available(self) -> bool:
        raise NotImplementedError

    @property
    def backend_name(self) -> str:
        raise NotImplementedError

    def discover_candidates(
        self,
        dataset: Sequence[tuple[float, float]],
    ) -> tuple[CandidateModel, ...]:
        raise NotImplementedError


class SymbolicModelDiscovery:
    """Motor de descoberta simbólica determinística com fronteira de Pareto (RC-M08)."""

    def __init__(self, *, pysr_adapter: PySRAdapter | None = None) -> None:
        raise NotImplementedError

    def discover(self, dataset: Sequence[tuple[float, float]]) -> DiscoveryResult:
        raise NotImplementedError


class VerifiedCompiler:
    """Compilador verificado com relatório VVUQ e recibos criptográficos (RC-M09)."""

    def compile(
        self,
        model_spec: ModelSpec,
        target: CompilationTarget,
    ) -> CompiledArtifact:
        raise NotImplementedError


class ExecutionEngine:
    """Motor de simulação sintética e execução física controlada por ActionGate (RC-M10)."""

    ACTION_GATE_ROLE: str = (
        "ActionGate autoriza ou rejeita segurança operacional sem arbitrar verdade científica."
    )

    def __init__(self, *, signing_secret: str | None = None) -> None:
        raise NotImplementedError

    def verify_authorization(
        self,
        authorization: ActionGateAuthorization | None,
        required_scope: str,
        *,
        now_utc: datetime | None = None,
    ) -> None:
        raise NotImplementedError

    def execute(
        self,
        model_spec: ModelSpec,
        inputs: Sequence[float],
        mode: ExecutionMode,
        *,
        authorization: ActionGateAuthorization | None = None,
        required_scope: str = "",
        now_utc: datetime | None = None,
        artifact: CompiledArtifact | None = None,
        physical_executor: Callable[[ModelSpec, Sequence[float]], Sequence[tuple[float, float]]]
        | None = None,
    ) -> ExecutionResult:
        raise NotImplementedError
