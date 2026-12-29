"""Contratos e interfaces do pipeline Reality Compiler (Rank 1).

Este módulo declara exclusivamente os contratos públicos (constantes canônicas,
exceções tipadas, enums fechados, dataclasses imutáveis e protocolos) para:
- `DimensionalCausalAnalyzer`: análise dimensional SI e separação estrita entre
  consultas observacionais `P(Y|X)` e intervencionais `P(Y|do(X))` (`RC-T007`, `RC-T008`);
- `ModelDiscoverySelector`: seleção multiobjetivo na fronteira de Pareto sobre
  `(erro, complexidade, parcimônia)` com preservação de hipóteses concorrentes (`RC-T009`);
- `TransformationReceipt`: recibos encadeados por hash com avaliação VVUQ
  (`NASA-STD-7009B`) e alvos de compilação `FMI 3.0.2`, `SED-ML`, `Modelica`,
  `QIR` e `OpenQASM 3` (`RC-T010`);
- `ExecutionLane` e fronteira de autorização com `ActionGate`: separação entre
  `CLASSICAL_SIMULATION`, `QUANTUM_SIMULATION` e `PHYSICAL_INTERVENTION`, com
  delegação exclusiva a `action_gate_client.py` (`RC-I11`, `RC-AC20`, `RC-T011`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from arkhe_runtime.action_gate_client import ActionGateClient, ActionGateReceipt

# =============================================================================
# Constantes Canônicas e Códigos de Falha Fechada (Fail-Closed)
# =============================================================================

REALITY_COMPILER_PIPELINE_SCHEMA_VERSION: str = "reality-compiler-pipeline/v1"
TRANSFORMATION_RECEIPT_DOMAIN: str = "rc/transformation-receipt/v1"
MODEL_SELECTION_DOMAIN: str = "rc/model-selection/v1"
DIMENSIONAL_CAUSAL_ANALYSIS_DOMAIN: str = "rc/dimensional-causal-analysis/v1"
EXECUTION_DECISION_DOMAIN: str = "rc/execution-decision/v1"

GENESIS_RECEIPT_HASH: str = "0" * 64

FAIL_CLOSED_DIMENSIONAL_MISMATCH: str = "FAIL_CLOSED_DIMENSIONAL_MISMATCH"
FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED: str = "FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED"
FAIL_CLOSED_OBSERVATIONAL_AS_DO_FORBIDDEN: str = "FAIL_CLOSED_OBSERVATIONAL_AS_DO_FORBIDDEN"
FAIL_CLOSED_MODEL_SELECTION_EMPTY: str = "FAIL_CLOSED_MODEL_SELECTION_EMPTY"
FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT: str = "FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT"
FAIL_CLOSED_HASH_CHAIN_BROKEN: str = "FAIL_CLOSED_HASH_CHAIN_BROKEN"
FAIL_CLOSED_UNDECLARED_APPROXIMATION: str = "FAIL_CLOSED_UNDECLARED_APPROXIMATION"
FAIL_CLOSED_ACTION_GATE_REQUIRED: str = "FAIL_CLOSED_ACTION_GATE_REQUIRED"
FAIL_CLOSED_ACTION_GATE_DENIED: str = "FAIL_CLOSED_ACTION_GATE_DENIED"
FAIL_CLOSED_SCIENTIFIC_VERDICT_FORBIDDEN: str = "FAIL_CLOSED_SCIENTIFIC_VERDICT_FORBIDDEN"
FAIL_CLOSED_INVALID_INPUT: str = "FAIL_CLOSED_INVALID_INPUT"


# =============================================================================
# Exceções Tipadas Fail-Closed
# =============================================================================


class RealityCompilerPipelineError(ValueError):
    """Erro determinístico fail-closed para violações do pipeline Reality Compiler."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = FAIL_CLOSED_INVALID_INPUT,
        invariant: str = "RC-CORE",
    ) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.invariant = invariant


class DimensionalAnalysisError(RealityCompilerPipelineError):
    """Erro fail-closed para incompatibilidade dimensional SI (`RC-T007`)."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = FAIL_CLOSED_DIMENSIONAL_MISMATCH,
        invariant: str = "RC-T007",
    ) -> None:
        super().__init__(message, reason_code=reason_code, invariant=invariant)


class CausalIdentificationError(RealityCompilerPipelineError):
    """Erro fail-closed para alegação causal não identificada (`RC-T008`)."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
        invariant: str = "RC-T008",
    ) -> None:
        super().__init__(message, reason_code=reason_code, invariant=invariant)


class ModelDiscoveryError(RealityCompilerPipelineError):
    """Erro fail-closed para falha na seleção multiobjetivo de modelos (`RC-T009`)."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = FAIL_CLOSED_MODEL_SELECTION_EMPTY,
        invariant: str = "RC-T009",
    ) -> None:
        super().__init__(message, reason_code=reason_code, invariant=invariant)


class TransformationReceiptError(RealityCompilerPipelineError):
    """Erro fail-closed para violação de VVUQ ou cadeia de hashes (`RC-T010`)."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
        invariant: str = "RC-T010",
    ) -> None:
        super().__init__(message, reason_code=reason_code, invariant=invariant)


class PhysicalExecutionGateError(RealityCompilerPipelineError):
    """Erro fail-closed na fronteira `ActionGate` para intervenção física (`RC-I11`/`RC-AC20`)."""

    def __init__(
        self,
        message: str,
        *,
        reason_code: str = FAIL_CLOSED_ACTION_GATE_REQUIRED,
        invariant: str = "RC-I11",
    ) -> None:
        super().__init__(message, reason_code=reason_code, invariant=invariant)


# =============================================================================
# Enums Fechados
# =============================================================================


class CausalQueryKind(str, Enum):
    """Distinção normativa entre consulta observacional `P(Y|X)` e intervencional `P(Y|do(X))`."""

    OBSERVATIONAL = "P(Y|X)"
    INTERVENTIONAL = "P(Y|do(X))"


class CausalEvidenceBasis(str, Enum):
    """Base evidencial declarada para sustentar uma consulta causal."""

    OBSERVATIONAL_DATA = "OBSERVATIONAL_DATA"
    BACKDOOR_IDENTIFIED = "BACKDOOR_IDENTIFIED"
    FRONTDOOR_IDENTIFIED = "FRONTDOOR_IDENTIFIED"
    RANDOMIZED_INTERVENTION = "RANDOMIZED_INTERVENTION"


class CompilationTarget(str, Enum):
    """Alvos de compilação suportados pelo `TransformationReceipt`."""

    FMI_3_0_2 = "FMI 3.0.2"
    SED_ML = "SED-ML"
    MODELICA = "Modelica"
    QIR = "QIR"
    OPENQASM_3 = "OpenQASM 3"


class ExecutionLane(str, Enum):
    """Faixas de execução com fronteiras de autoridade distintas."""

    CLASSICAL_SIMULATION = "CLASSICAL_SIMULATION"
    QUANTUM_SIMULATION = "QUANTUM_SIMULATION"
    PHYSICAL_INTERVENTION = "PHYSICAL_INTERVENTION"


class EquivalenceClass(str, Enum):
    """Classes de equivalência de transformação semântica (Seção 16)."""

    STRUCTURAL = "STRUCTURAL_EQUIVALENCE"
    MATHEMATICAL = "MATHEMATICAL_EQUIVALENCE"
    OBSERVATIONAL = "OBSERVATIONAL_EQUIVALENCE"
    NUMERICAL = "NUMERICAL_AGREEMENT"
    EMPIRICAL = "EMPIRICAL_AGREEMENT"


class VvuqVerificationStatus(str, Enum):
    """Estado de verificação de cada pilar VVUQ (`NASA-STD-7009B`)."""

    VERIFIED = "VERIFIED"
    FAILED = "FAILED"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_EVALUATED = "NOT_EVALUATED"


class AuthorizationVerdict(str, Enum):
    """Veredito de autorização operacional retornado pela fronteira de execução."""

    AUTHORIZED = "AUTHORIZED"
    DENIED = "DENIED"
    NOT_REQUIRED = "NOT_REQUIRED"


class ScientificTruthAuthority(str, Enum):
    """Marcador fechado que impede o `ActionGate` de emitir veredito de verdade científica."""

    NONE_ACTION_GATE_AUTHORIZATION_ONLY = "NONE_ACTION_GATE_AUTHORIZATION_ONLY"


# =============================================================================
# Contratos Dimensionais e Causais (`RC-T007`, `RC-T008`)
# =============================================================================


@dataclass(frozen=True)
class DimensionVector:
    """Vetor de expoentes das 7 dimensões de base do Sistema Internacional (SI)."""

    length_m: int = 0
    mass_kg: int = 0
    time_s: int = 0
    current_a: int = 0
    temperature_k: int = 0
    amount_mol: int = 0
    luminous_cd: int = 0

    @classmethod
    def dimensionless(cls) -> DimensionVector:
        """Retorna o vetor adimensional canônico (todos os expoentes zerados)."""
        return cls()

    def multiply(self, other: DimensionVector) -> DimensionVector:
        """Retorna a dimensão produto (`self * other`)."""
        return DimensionVector(
            length_m=self.length_m + other.length_m,
            mass_kg=self.mass_kg + other.mass_kg,
            time_s=self.time_s + other.time_s,
            current_a=self.current_a + other.current_a,
            temperature_k=self.temperature_k + other.temperature_k,
            amount_mol=self.amount_mol + other.amount_mol,
            luminous_cd=self.luminous_cd + other.luminous_cd,
        )

    def divide(self, other: DimensionVector) -> DimensionVector:
        """Retorna a dimensão quociente (`self / other`)."""
        return DimensionVector(
            length_m=self.length_m - other.length_m,
            mass_kg=self.mass_kg - other.mass_kg,
            time_s=self.time_s - other.time_s,
            current_a=self.current_a - other.current_a,
            temperature_k=self.temperature_k - other.temperature_k,
            amount_mol=self.amount_mol - other.amount_mol,
            luminous_cd=self.luminous_cd - other.luminous_cd,
        )

    def power(self, exponent: int) -> DimensionVector:
        """Retorna a dimensão elevada a um expoente inteiro (`self ** exponent`)."""
        if isinstance(exponent, bool) or not isinstance(exponent, int):
            raise DimensionalAnalysisError(
                f"Expoente dimensional deve ser inteiro, obtido {type(exponent).__name__}.",
                reason_code=FAIL_CLOSED_INVALID_INPUT,
            )
        return DimensionVector(
            length_m=self.length_m * exponent,
            mass_kg=self.mass_kg * exponent,
            time_s=self.time_s * exponent,
            current_a=self.current_a * exponent,
            temperature_k=self.temperature_k * exponent,
            amount_mol=self.amount_mol * exponent,
            luminous_cd=self.luminous_cd * exponent,
        )

    def to_dict(self) -> dict[str, int]:
        """Serializa o vetor dimensional SI para dicionário canônico."""
        return {
            "length_m": self.length_m,
            "mass_kg": self.mass_kg,
            "time_s": self.time_s,
            "current_a": self.current_a,
            "temperature_k": self.temperature_k,
            "amount_mol": self.amount_mol,
            "luminous_cd": self.luminous_cd,
        }


@dataclass(frozen=True)
class DimensionalTerm:
    """Termo simbólico associado a um vetor dimensional SI."""

    symbol: str
    dimension: DimensionVector
    quantity_kind: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o termo dimensional para dicionário canônico."""
        return {
            "symbol": self.symbol,
            "dimension": self.dimension.to_dict(),
            "quantity_kind": self.quantity_kind,
        }


@dataclass(frozen=True)
class DimensionalEquationSpec:
    """Equação ou operação binária sujeita à verificação de homogeneidade dimensional."""

    equation_id: str
    lhs: DimensionalTerm
    rhs: DimensionalTerm
    operator: str = "="

    def to_dict(self) -> dict[str, Any]:
        """Serializa a especificação da equação dimensional."""
        return {
            "equation_id": self.equation_id,
            "operator": self.operator,
            "lhs": self.lhs.to_dict(),
            "rhs": self.rhs.to_dict(),
        }


@dataclass(frozen=True)
class DimensionalCheckResult:
    """Resultado individual da verificação dimensional SI."""

    equation_id: str
    consistent: bool
    lhs_dimension: DimensionVector
    rhs_dimension: DimensionVector
    reason_code: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado dimensional para dicionário canônico."""
        return {
            "equation_id": self.equation_id,
            "consistent": self.consistent,
            "lhs_dimension": self.lhs_dimension.to_dict(),
            "rhs_dimension": self.rhs_dimension.to_dict(),
            "reason_code": self.reason_code,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class CausalGraphSpec:
    """Especificação de grafo causal dirigido acíclico (DAG)."""

    nodes: tuple[str, ...]
    edges: tuple[tuple[str, str], ...]

    def to_dict(self) -> dict[str, Any]:
        """Serializa o grafo causal em ordem determinística."""
        return {
            "nodes": sorted(self.nodes),
            "edges": [list(edge) for edge in sorted(self.edges)],
        }


@dataclass(frozen=True)
class CausalClaimSpec:
    """Alegação causal submetida à auditoria `P(Y|X)` vs `P(Y|do(X))`."""

    claim_id: str
    treatment: str
    outcome: str
    claimed_query: CausalQueryKind
    evidence_basis: CausalEvidenceBasis
    adjustment_set: tuple[str, ...] = ()
    graph: CausalGraphSpec | None = None
    provenance_ref: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa a alegação causal para dicionário canônico."""
        return {
            "claim_id": self.claim_id,
            "treatment": self.treatment,
            "outcome": self.outcome,
            "claimed_query": self.claimed_query.value,
            "evidence_basis": self.evidence_basis.value,
            "adjustment_set": sorted(self.adjustment_set),
            "graph": self.graph.to_dict() if self.graph is not None else None,
            "provenance_ref": self.provenance_ref,
        }


@dataclass(frozen=True)
class CausalAuditResult:
    """Resultado da auditoria causal fail-closed para uma alegação."""

    claim_id: str
    admissible: bool
    claimed_query: CausalQueryKind
    justified_query: CausalQueryKind
    backdoor_valid: bool
    reason_code: str | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado da auditoria causal."""
        return {
            "claim_id": self.claim_id,
            "admissible": self.admissible,
            "claimed_query": self.claimed_query.value,
            "justified_query": self.justified_query.value,
            "backdoor_valid": self.backdoor_valid,
            "reason_code": self.reason_code,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class DimensionalCausalAnalysisReport:
    """Relatório consolidado da análise dimensional e causal com digest canônico."""

    dimensional_results: tuple[DimensionalCheckResult, ...]
    causal_results: tuple[CausalAuditResult, ...]
    passed: bool
    reason_codes: tuple[str, ...]
    canonical_digest: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório consolidado."""
        return {
            "dimensional_results": [item.to_dict() for item in self.dimensional_results],
            "causal_results": [item.to_dict() for item in self.causal_results],
            "passed": self.passed,
            "reason_codes": list(self.reason_codes),
            "canonical_digest": self.canonical_digest,
        }


# =============================================================================
# Contratos de Seleção Multiobjetivo Pareto (`RC-T009`)
# =============================================================================


@dataclass(frozen=True)
class ModelCandidateSpec:
    """Candidato de modelo avaliado por erro, complexidade e parcimônia."""

    model_id: str
    family: str
    prediction_error: float
    complexity: float
    parsimony_score: float
    dimensionally_consistent: bool = True
    causal_identifiable: bool = True
    parameter_count: int = 1
    canonical_model_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serializa o candidato de modelo para dicionário canônico."""
        return {
            "model_id": self.model_id,
            "family": self.family,
            "prediction_error": self.prediction_error,
            "complexity": self.complexity,
            "parsimony_score": self.parsimony_score,
            "dimensionally_consistent": self.dimensionally_consistent,
            "causal_identifiable": self.causal_identifiable,
            "parameter_count": self.parameter_count,
            "canonical_model_hash": self.canonical_model_hash,
        }


@dataclass(frozen=True)
class ParetoSelectionPolicy:
    """Política determinística de seleção multiobjetivo sobre a fronteira de Pareto."""

    error_weight: float = 0.5
    complexity_weight: float = 0.3
    parsimony_weight: float = 0.2
    require_dimensional_consistency: bool = True
    require_causal_identifiability: bool = False
    preserve_competing_hypotheses: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serializa a política de seleção multiobjetivo."""
        return {
            "error_weight": self.error_weight,
            "complexity_weight": self.complexity_weight,
            "parsimony_weight": self.parsimony_weight,
            "require_dimensional_consistency": self.require_dimensional_consistency,
            "require_causal_identifiability": self.require_causal_identifiability,
            "preserve_competing_hypotheses": self.preserve_competing_hypotheses,
        }


@dataclass(frozen=True)
class ParetoSelectionResult:
    """Resultado determinístico da seleção multiobjetivo com hipóteses concorrentes."""

    pareto_frontier: tuple[ModelCandidateSpec, ...]
    dominated_model_ids: tuple[str, ...]
    rejected_model_ids: tuple[str, ...]
    selected_model: ModelCandidateSpec
    competing_hypotheses: tuple[ModelCandidateSpec, ...]
    selection_digest: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado da seleção multiobjetivo."""
        return {
            "pareto_frontier": [item.to_dict() for item in self.pareto_frontier],
            "dominated_model_ids": list(self.dominated_model_ids),
            "rejected_model_ids": list(self.rejected_model_ids),
            "selected_model": self.selected_model.to_dict(),
            "competing_hypotheses": [item.to_dict() for item in self.competing_hypotheses],
            "selection_digest": self.selection_digest,
        }


# =============================================================================
# Contratos de `TransformationReceipt` com VVUQ (`RC-T010`)
# =============================================================================


@dataclass(frozen=True)
class DeclaredApproximation:
    """Aproximação explicitamente declarada conforme a política `RC-I14`."""

    approximation_type: str
    justification: str
    domain: str
    estimated_error_bound: float
    observable_impact: str
    invalidation_condition: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa a aproximação declarada para dicionário canônico."""
        return {
            "approximation_type": self.approximation_type,
            "justification": self.justification,
            "domain": self.domain,
            "estimated_error_bound": self.estimated_error_bound,
            "observable_impact": self.observable_impact,
            "invalidation_condition": self.invalidation_condition,
        }


@dataclass(frozen=True)
class VvuqAssessment:
    """Avaliação VVUQ estruturada em 5 pilares (`NASA-STD-7009B`)."""

    code_verification: VvuqVerificationStatus
    solution_verification: VvuqVerificationStatus
    model_validation: VvuqVerificationStatus
    uncertainty_quantification: VvuqVerificationStatus
    applicability_assessment: VvuqVerificationStatus
    uncertainty_bound: float
    notes: str = ""

    def is_semantically_preserving_ready(self) -> bool:
        """Retorna `True` somente quando todos os pilares VVUQ estão `VERIFIED`."""
        return all(
            status == VvuqVerificationStatus.VERIFIED
            for status in (
                self.code_verification,
                self.solution_verification,
                self.model_validation,
                self.uncertainty_quantification,
                self.applicability_assessment,
            )
        )

    def to_dict(self) -> dict[str, Any]:
        """Serializa a avaliação VVUQ para dicionário canônico."""
        return {
            "code_verification": self.code_verification.value,
            "solution_verification": self.solution_verification.value,
            "model_validation": self.model_validation.value,
            "uncertainty_quantification": self.uncertainty_quantification.value,
            "applicability_assessment": self.applicability_assessment.value,
            "uncertainty_bound": self.uncertainty_bound,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class TransformationReceipt:
    """Recibo criptograficamente encadeado de uma transformação de modelo."""

    receipt_id: str
    transformation_id: str
    transformation_name: str
    transformation_version: str
    source_model_hash: str
    target_model_hash: str
    previous_receipt_hash: str
    compilation_target: CompilationTarget
    execution_lane: ExecutionLane
    equivalence_class: EquivalenceClass
    semantic_contract: str
    preserved_observables: tuple[str, ...]
    declared_approximations: tuple[DeclaredApproximation, ...]
    input_domain: str
    validity_conditions: tuple[str, ...]
    vvuq: VvuqAssessment
    provenance_ref: str
    timestamp_utc: str
    receipt_hash: str

    def body_dict(self) -> dict[str, Any]:
        """Retorna o corpo canônico sem `receipt_hash` usado no cálculo do digest."""
        return {
            "domain": TRANSFORMATION_RECEIPT_DOMAIN,
            "schema_version": REALITY_COMPILER_PIPELINE_SCHEMA_VERSION,
            "receipt_id": self.receipt_id,
            "transformation_id": self.transformation_id,
            "transformation_name": self.transformation_name,
            "transformation_version": self.transformation_version,
            "source_model_hash": self.source_model_hash,
            "target_model_hash": self.target_model_hash,
            "previous_receipt_hash": self.previous_receipt_hash,
            "compilation_target": self.compilation_target.value,
            "execution_lane": self.execution_lane.value,
            "equivalence_class": self.equivalence_class.value,
            "semantic_contract": self.semantic_contract,
            "preserved_observables": list(self.preserved_observables),
            "declared_approximations": [item.to_dict() for item in self.declared_approximations],
            "input_domain": self.input_domain,
            "validity_conditions": list(self.validity_conditions),
            "vvuq": self.vvuq.to_dict(),
            "provenance_ref": self.provenance_ref,
            "timestamp_utc": self.timestamp_utc,
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa o recibo completo incluindo `receipt_hash`."""
        payload = self.body_dict()
        payload["receipt_hash"] = self.receipt_hash
        return payload


# =============================================================================
# Contratos de `ExecutionLane` e Fronteira `ActionGate` (`RC-I11`, `RC-AC20`, `RC-T011`)
# =============================================================================


@dataclass(frozen=True)
class PhysicalExecutionRequest:
    """Requisição de execução em uma `ExecutionLane` vinculada a um `TransformationReceipt`."""

    request_id: str
    execution_lane: ExecutionLane
    action: str
    goal: str
    anchor: str
    transformation_receipt: TransformationReceipt
    step_index: int = 0
    telemetry: tuple[tuple[str, Any], ...] = ()
    action_scope: str | None = None
    plan_id: str | None = None
    causal_parents: tuple[str, ...] = ()

    def telemetry_mapping(self) -> dict[str, Any]:
        """Retorna a telemetria como dicionário ordenado para envio ao `ActionGate`."""
        return {key: value for key, value in sorted(self.telemetry, key=lambda item: item[0])}


@dataclass(frozen=True)
class ExecutionGateDecision:
    """Decisão determinística da fronteira de execução sem veredito de verdade científica."""

    request_id: str
    execution_lane: ExecutionLane
    authorization_verdict: AuthorizationVerdict
    allowed_to_execute: bool
    reason_code: str
    scientific_truth_verdict: ScientificTruthAuthority
    action_gate_receipt_hash: str | None
    action_gate_terminal_state: str | None
    transformation_receipt_hash: str
    decision_digest: str

    def to_dict(self) -> dict[str, Any]:
        """Serializa a decisão da fronteira de execução."""
        return {
            "domain": EXECUTION_DECISION_DOMAIN,
            "request_id": self.request_id,
            "execution_lane": self.execution_lane.value,
            "authorization_verdict": self.authorization_verdict.value,
            "allowed_to_execute": self.allowed_to_execute,
            "reason_code": self.reason_code,
            "scientific_truth_verdict": self.scientific_truth_verdict.value,
            "action_gate_receipt_hash": self.action_gate_receipt_hash,
            "action_gate_terminal_state": self.action_gate_terminal_state,
            "transformation_receipt_hash": self.transformation_receipt_hash,
            "decision_digest": self.decision_digest,
        }


# =============================================================================
# Protocolos Públicos (`@runtime_checkable`)
# =============================================================================


@runtime_checkable
class DimensionalCausalAnalyzer(Protocol):
    """Protocolo do analisador dimensional SI e auditor causal `P(Y|X)` vs `P(Y|do(X))`."""

    def check_equation(self, spec: DimensionalEquationSpec) -> DimensionalCheckResult:
        """Verifica a homogeneidade dimensional de uma equação ou operação."""
        ...

    def audit_causal_claim(self, claim: CausalClaimSpec) -> CausalAuditResult:
        """Audita se uma alegação `P(Y|X)` ou `P(Y|do(X))` é suportada pela base evidencial."""
        ...

    def analyze(
        self,
        equations: Sequence[DimensionalEquationSpec],
        causal_claims: Sequence[CausalClaimSpec],
    ) -> DimensionalCausalAnalysisReport:
        """Executa análise dimensional e causal consolidada em modo determinístico."""
        ...


@runtime_checkable
class ModelDiscoverySelector(Protocol):
    """Protocolo do seletor multiobjetivo na fronteira de Pareto."""

    def select(
        self,
        candidates: Sequence[ModelCandidateSpec],
        policy: ParetoSelectionPolicy | None = None,
    ) -> ParetoSelectionResult:
        """Seleciona determinísticamente sobre a fronteira de Pareto preservando concorrentes."""
        ...


@runtime_checkable
class TransformationReceiptChainBuilder(Protocol):
    """Protocolo de emissão e verificação da cadeia de hashes de `TransformationReceipt`."""

    def issue_receipt(
        self,
        *,
        receipt_id: str,
        transformation_id: str,
        transformation_name: str,
        transformation_version: str,
        source_model_hash: str,
        target_model_hash: str,
        compilation_target: CompilationTarget,
        execution_lane: ExecutionLane,
        equivalence_class: EquivalenceClass,
        semantic_contract: str,
        preserved_observables: Sequence[str],
        declared_approximations: Sequence[DeclaredApproximation],
        input_domain: str,
        validity_conditions: Sequence[str],
        vvuq: VvuqAssessment,
        provenance_ref: str,
        timestamp_utc: str,
        previous_receipt_hash: str = GENESIS_RECEIPT_HASH,
    ) -> TransformationReceipt:
        """Emite um `TransformationReceipt` validado com digest JCS/SHA-256."""
        ...

    def verify_chain(self, receipts: Sequence[TransformationReceipt]) -> bool:
        """Verifica integralmente a cadeia de hashes, linhagem de modelos e contrato VVUQ."""
        ...


@runtime_checkable
class ExecutionLaneGate(Protocol):
    """Protocolo da fronteira de execução que delega intervenções físicas ao `ActionGate`."""

    def evaluate_execution(
        self,
        request: PhysicalExecutionRequest,
        *,
        action_gate_receipt: ActionGateReceipt | None = None,
        action_gate_client: ActionGateClient | None = None,
        telemetry_override: Mapping[str, Any] | None = None,
    ) -> ExecutionGateDecision:
        """Avalia autorização de execução preservando fail-closed para `PHYSICAL_INTERVENTION`."""
        ...


__all__ = [
    "AuthorizationVerdict",
    "CausalAuditResult",
    "CausalClaimSpec",
    "CausalEvidenceBasis",
    "CausalGraphSpec",
    "CausalIdentificationError",
    "CausalQueryKind",
    "CompilationTarget",
    "DIMENSIONAL_CAUSAL_ANALYSIS_DOMAIN",
    "DeclaredApproximation",
    "DimensionVector",
    "DimensionalAnalysisError",
    "DimensionalCausalAnalysisReport",
    "DimensionalCausalAnalyzer",
    "DimensionalCheckResult",
    "DimensionalEquationSpec",
    "DimensionalTerm",
    "EXECUTION_DECISION_DOMAIN",
    "EquivalenceClass",
    "ExecutionGateDecision",
    "ExecutionLane",
    "ExecutionLaneGate",
    "FAIL_CLOSED_ACTION_GATE_DENIED",
    "FAIL_CLOSED_ACTION_GATE_REQUIRED",
    "FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED",
    "FAIL_CLOSED_DIMENSIONAL_MISMATCH",
    "FAIL_CLOSED_HASH_CHAIN_BROKEN",
    "FAIL_CLOSED_INVALID_INPUT",
    "FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT",
    "FAIL_CLOSED_MODEL_SELECTION_EMPTY",
    "FAIL_CLOSED_OBSERVATIONAL_AS_DO_FORBIDDEN",
    "FAIL_CLOSED_SCIENTIFIC_VERDICT_FORBIDDEN",
    "FAIL_CLOSED_UNDECLARED_APPROXIMATION",
    "GENESIS_RECEIPT_HASH",
    "MODEL_SELECTION_DOMAIN",
    "ModelCandidateSpec",
    "ModelDiscoveryError",
    "ModelDiscoverySelector",
    "ParetoSelectionPolicy",
    "ParetoSelectionResult",
    "PhysicalExecutionGateError",
    "PhysicalExecutionRequest",
    "REALITY_COMPILER_PIPELINE_SCHEMA_VERSION",
    "RealityCompilerPipelineError",
    "ScientificTruthAuthority",
    "TRANSFORMATION_RECEIPT_DOMAIN",
    "TransformationReceipt",
    "TransformationReceiptChainBuilder",
    "TransformationReceiptError",
    "VvuqAssessment",
    "VvuqVerificationStatus",
]
