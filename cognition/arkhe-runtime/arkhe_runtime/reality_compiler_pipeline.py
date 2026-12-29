"""Implementação determinística e fail-closed do pipeline Reality Compiler (Rank 1).

Implementa os contratos definidos em `reality_compiler_pipeline_contracts.py`:
- `DefaultDimensionalCausalAnalyzer`: verificação dimensional SI (`RC-T007`) e
  auditoria causal `P(Y|X)` vs `P(Y|do(X))` com validação determinística de DAG
  acíclico e critérios *backdoor*/*frontdoor* via Bayes-Ball (`RC-T008`);
- `ParetoModelDiscoverySelector`: seleção multiobjetivo determinística na
  fronteira de Pareto `(erro, complexidade, parcimônia)` com preservação de
  hipóteses concorrentes (`RC-I07`, `RC-T009`);
- `VvuqTransformationReceiptChain`: emissão e verificação da cadeia de hashes
  JCS/SHA-256 de `TransformationReceipt` com avaliação VVUQ (`NASA-STD-7009B`)
  e alvos `FMI 3.0.2`, `SED-ML`, `Modelica`, `QIR` e `OpenQASM 3` (`RC-T010`);
- `ActionGateExecutionBoundary`: fronteira de não-duplicação entre `ExecutionLane`
  e `action_gate_client.py` (`RC-I11`, `RC-AC20`, `RC-T011`), falhando fechado
  com `FAIL_CLOSED_ACTION_GATE_REQUIRED` na ausência de recibo `AUTHORIZED` e
  impedindo que o `ActionGate` emita veredito de verdade científica.
"""

from __future__ import annotations

import hashlib
import math
from collections import deque
from collections.abc import Mapping, Sequence
from typing import Any

from arkhe_runtime.action_gate_client import (
    TERMINAL_STATE_E_EXEC,
    ZERO_BYTES32_HEX,
    ActionGateClient,
    ActionGateReceipt,
    ActionType,
)
from arkhe_runtime.f01_jcs_core import STRICT_HEX_LOWER_CHARS, jcs_canonical_bytes
from arkhe_runtime.reality_compiler_pipeline_contracts import (
    DIMENSIONAL_CAUSAL_ANALYSIS_DOMAIN,
    EXECUTION_DECISION_DOMAIN,
    FAIL_CLOSED_ACTION_GATE_DENIED,
    FAIL_CLOSED_ACTION_GATE_REQUIRED,
    FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
    FAIL_CLOSED_DIMENSIONAL_MISMATCH,
    FAIL_CLOSED_HASH_CHAIN_BROKEN,
    FAIL_CLOSED_INVALID_INPUT,
    FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
    FAIL_CLOSED_MODEL_SELECTION_EMPTY,
    FAIL_CLOSED_OBSERVATIONAL_AS_DO_FORBIDDEN,
    FAIL_CLOSED_UNDECLARED_APPROXIMATION,
    GENESIS_RECEIPT_HASH,
    MODEL_SELECTION_DOMAIN,
    AuthorizationVerdict,
    CausalAuditResult,
    CausalClaimSpec,
    CausalEvidenceBasis,
    CausalGraphSpec,
    CausalQueryKind,
    CompilationTarget,
    DeclaredApproximation,
    DimensionalAnalysisError,
    DimensionalCausalAnalysisReport,
    DimensionalCheckResult,
    DimensionalEquationSpec,
    DimensionVector,
    EquivalenceClass,
    ExecutionGateDecision,
    ExecutionLane,
    ModelCandidateSpec,
    ModelDiscoveryError,
    ParetoSelectionPolicy,
    ParetoSelectionResult,
    PhysicalExecutionGateError,
    PhysicalExecutionRequest,
    ScientificTruthAuthority,
    TransformationReceipt,
    TransformationReceiptError,
    VvuqAssessment,
    VvuqVerificationStatus,
)

_HOMOGENEOUS_OPERATORS: frozenset[str] = frozenset({"=", "+", "-"})
_CLASSICAL_TARGETS: frozenset[CompilationTarget] = frozenset(
    {
        CompilationTarget.FMI_3_0_2,
        CompilationTarget.SED_ML,
        CompilationTarget.MODELICA,
    }
)
_QUANTUM_TARGETS: frozenset[CompilationTarget] = frozenset(
    {
        CompilationTarget.QIR,
        CompilationTarget.OPENQASM_3,
    }
)
_SEMANTIC_PRESERVATION_CLASSES: frozenset[EquivalenceClass] = frozenset(
    {
        EquivalenceClass.STRUCTURAL,
        EquivalenceClass.MATHEMATICAL,
        EquivalenceClass.OBSERVATIONAL,
    }
)


# =============================================================================
# Utilitários Canônicos Fail-Closed (Compatíveis com `python3 -O`)
# =============================================================================


def _sha256_jcs_hex(payload: Any) -> str:
    """Calcula SHA-256 hexadecimal minúsculo sobre a serialização canônica JCS (RFC 8785)."""
    return hashlib.sha256(jcs_canonical_bytes(payload)).hexdigest()


def _validate_non_empty_text(value: str, *, field_name: str, error_cls: type[ValueError]) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(f"Campo obrigatório '{field_name}' deve ser string não vazia.")
    return value.strip()


def _validate_sha256_hex(value: str, *, field_name: str) -> str:
    if (
        not isinstance(value, str)
        or len(value) != 64
        or any(ch not in STRICT_HEX_LOWER_CHARS for ch in value)
    ):
        raise TransformationReceiptError(
            f"Campo '{field_name}' deve ser hash SHA-256 hexadecimal minúsculo de 64 caracteres.",
            reason_code=FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
        )
    return value


def _validate_finite_float(
    value: float,
    *,
    field_name: str,
    minimum: float | None = None,
    maximum: float | None = None,
    error_cls: type[ValueError],
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(f"Campo '{field_name}' deve ser numérico finito.")
    numeric = float(value)
    if not math.isfinite(numeric):
        raise error_cls(f"Campo '{field_name}' não pode ser NaN ou infinito.")
    if minimum is not None and numeric < minimum:
        raise error_cls(f"Campo '{field_name}' deve ser >= {minimum}, obtido {numeric}.")
    if maximum is not None and numeric > maximum:
        raise error_cls(f"Campo '{field_name}' deve ser <= {maximum}, obtido {numeric}.")
    return numeric


def _validate_dimension_vector(vector: DimensionVector, *, context: str) -> None:
    if not isinstance(vector, DimensionVector):
        raise DimensionalAnalysisError(
            f"Vetor dimensional inválido em '{context}'.",
            reason_code=FAIL_CLOSED_INVALID_INPUT,
        )
    for field_name, exp in vector.to_dict().items():
        if isinstance(exp, bool) or not isinstance(exp, int):
            raise DimensionalAnalysisError(
                f"Expoente dimensional '{field_name}' em '{context}' deve ser inteiro.",
                reason_code=FAIL_CLOSED_INVALID_INPUT,
            )


# =============================================================================
# Utilitários de DAG Causal e Bayes-Ball (Alinhados a `simulator.rs`)
# =============================================================================


def _validate_dag(
    graph: CausalGraphSpec,
) -> tuple[frozenset[str], dict[str, frozenset[str]], dict[str, frozenset[str]]] | None:
    """Valida que `graph` é um DAG acíclico e retorna `(nodes, parents, children)`."""
    if not graph.nodes:
        return None
    node_set: set[str] = set()
    for node in graph.nodes:
        if not isinstance(node, str) or not node.strip() or node in node_set:
            return None
        node_set.add(node)

    parents_mut: dict[str, set[str]] = {n: set() for n in node_set}
    children_mut: dict[str, set[str]] = {n: set() for n in node_set}
    indegree: dict[str, int] = {n: 0 for n in node_set}

    for src, dst in graph.edges:
        if src not in node_set or dst not in node_set or src == dst:
            return None
        if dst not in children_mut[src]:
            children_mut[src].add(dst)
            parents_mut[dst].add(src)
            indegree[dst] += 1

    ready = sorted(n for n, deg in indegree.items() if deg == 0)
    visited = 0
    while ready:
        current = ready.pop(0)
        visited += 1
        for child in sorted(children_mut[current]):
            indegree[child] -= 1
            if indegree[child] == 0:
                ready.append(child)
        ready.sort()

    if visited != len(node_set):
        return None

    return (
        frozenset(node_set),
        {n: frozenset(p) for n, p in parents_mut.items()},
        {n: frozenset(c) for n, c in children_mut.items()},
    )


def _descendants(node: str, children: Mapping[str, frozenset[str]]) -> frozenset[str]:
    visited: set[str] = set()
    queue: deque[str] = deque(sorted(children.get(node, frozenset())))
    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        for nxt in sorted(children.get(cur, frozenset())):
            if nxt not in visited:
                queue.append(nxt)
    return frozenset(visited)


def _ancestors_including_self(
    targets: frozenset[str], parents: Mapping[str, frozenset[str]]
) -> frozenset[str]:
    visited: set[str] = set(targets)
    queue: deque[str] = deque(sorted(targets))
    while queue:
        cur = queue.popleft()
        for parent in sorted(parents.get(cur, frozenset())):
            if parent not in visited:
                visited.add(parent)
                queue.append(parent)
    return frozenset(visited)


def _mutilate_outgoing(
    removed_out_nodes: frozenset[str],
    nodes: frozenset[str],
    parents: Mapping[str, frozenset[str]],
    children: Mapping[str, frozenset[str]],
) -> tuple[dict[str, frozenset[str]], dict[str, frozenset[str]]]:
    """Constrói o grafo mutilado `G_{\\underline{X}}` removendo arestas de saída de `X`."""
    new_children: dict[str, set[str]] = {
        n: (set() if n in removed_out_nodes else set(children[n])) for n in nodes
    }
    new_parents: dict[str, set[str]] = {n: set() for n in nodes}
    for src, dsts in new_children.items():
        for dst in dsts:
            new_parents[dst].add(src)
    return (
        {n: frozenset(p) for n, p in new_parents.items()},
        {n: frozenset(c) for n, c in new_children.items()},
    )


def _is_d_separated(
    source: str,
    target: str,
    conditioning: frozenset[str],
    parents: Mapping[str, frozenset[str]],
    children: Mapping[str, frozenset[str]],
) -> bool:
    """Verifica d-separação `source ⊥ target | conditioning` via algoritmo Bayes-Ball."""
    if source == target:
        return False
    ancestors_of_z = _ancestors_including_self(conditioning, parents)
    visited: set[tuple[str, str]] = set()
    queue: deque[tuple[str, str]] = deque()
    for p in sorted(parents.get(source, frozenset())):
        queue.append((p, "UP"))
    for c in sorted(children.get(source, frozenset())):
        queue.append((c, "DOWN"))

    while queue:
        node, direction = queue.popleft()
        if (node, direction) in visited:
            continue
        visited.add((node, direction))
        if node == target:
            return False

        if direction == "UP":
            if node not in conditioning:
                for p in sorted(parents.get(node, frozenset())):
                    queue.append((p, "UP"))
                for c in sorted(children.get(node, frozenset())):
                    queue.append((c, "DOWN"))
        else:
            if node not in conditioning:
                for c in sorted(children.get(node, frozenset())):
                    queue.append((c, "DOWN"))
            if node in ancestors_of_z:
                for p in sorted(parents.get(node, frozenset())):
                    queue.append((p, "UP"))
    return True


def _has_directed_path_avoiding(
    source: str,
    target: str,
    blocked: frozenset[str],
    children: Mapping[str, frozenset[str]],
) -> bool:
    visited: set[str] = set()
    queue: deque[str] = deque([source])
    while queue:
        cur = queue.popleft()
        if cur in visited:
            continue
        visited.add(cur)
        for nxt in sorted(children.get(cur, frozenset())):
            if nxt == target:
                return True
            if nxt not in blocked and nxt not in visited:
                queue.append(nxt)
    return False


# =============================================================================
# 1. Analisador Dimensional e Causal (`RC-T007`, `RC-T008`)
# =============================================================================


class DefaultDimensionalCausalAnalyzer:
    """Analisador determinístico de homogeneidade dimensional SI e identificação causal."""

    def check_equation(self, spec: DimensionalEquationSpec) -> DimensionalCheckResult:
        """Verifica homogeneidade dimensional SI para operadores `=`, `+`, `-`."""
        _validate_non_empty_text(
            spec.equation_id, field_name="equation_id", error_cls=DimensionalAnalysisError
        )
        _validate_dimension_vector(spec.lhs.dimension, context=f"{spec.equation_id}.lhs")
        _validate_dimension_vector(spec.rhs.dimension, context=f"{spec.equation_id}.rhs")

        if spec.operator not in _HOMOGENEOUS_OPERATORS:
            raise DimensionalAnalysisError(
                f"Operador dimensional não suportado '{spec.operator}'; "
                f"permitidos: {sorted(_HOMOGENEOUS_OPERATORS)}.",
                reason_code=FAIL_CLOSED_INVALID_INPUT,
            )

        if spec.lhs.dimension == spec.rhs.dimension:
            return DimensionalCheckResult(
                equation_id=spec.equation_id,
                consistent=True,
                lhs_dimension=spec.lhs.dimension,
                rhs_dimension=spec.rhs.dimension,
                reason_code=None,
                detail="Dimensões SI homogêneas verificadas.",
            )

        return DimensionalCheckResult(
            equation_id=spec.equation_id,
            consistent=False,
            lhs_dimension=spec.lhs.dimension,
            rhs_dimension=spec.rhs.dimension,
            reason_code=FAIL_CLOSED_DIMENSIONAL_MISMATCH,
            detail=(
                f"Incompatibilidade dimensional em '{spec.equation_id}': "
                f"{spec.lhs.symbol} {spec.lhs.dimension.to_dict()} != "
                f"{spec.rhs.symbol} {spec.rhs.dimension.to_dict()}."
            ),
        )

    def require_equation_consistency(self, spec: DimensionalEquationSpec) -> DimensionalCheckResult:
        """Verifica a equação dimensional e lança `DimensionalAnalysisError` se inconsistente."""
        result = self.check_equation(spec)
        if not result.consistent:
            raise DimensionalAnalysisError(
                result.detail,
                reason_code=result.reason_code or FAIL_CLOSED_DIMENSIONAL_MISMATCH,
            )
        return result

    def audit_causal_claim(self, claim: CausalClaimSpec) -> CausalAuditResult:
        """Audita estritamente `P(Y|X)` vs `P(Y|do(X))` em modo fail-closed."""
        if not claim.claim_id.strip() or not claim.treatment.strip() or not claim.outcome.strip():
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=False,
                claimed_query=claim.claimed_query,
                justified_query=CausalQueryKind.OBSERVATIONAL,
                backdoor_valid=False,
                reason_code=FAIL_CLOSED_INVALID_INPUT,
                detail="Campos obrigatórios da alegação causal estão ausentes.",
            )

        if claim.claimed_query == CausalQueryKind.OBSERVATIONAL:
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=True,
                claimed_query=CausalQueryKind.OBSERVATIONAL,
                justified_query=CausalQueryKind.OBSERVATIONAL,
                backdoor_valid=False,
                reason_code=None,
                detail="Consulta observacional P(Y|X) registrada sem promoção causal.",
            )

        # A partir deste ponto, `claimed_query == CausalQueryKind.INTERVENTIONAL` (`P(Y|do(X))`).
        if claim.evidence_basis == CausalEvidenceBasis.OBSERVATIONAL_DATA:
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=False,
                claimed_query=CausalQueryKind.INTERVENTIONAL,
                justified_query=CausalQueryKind.OBSERVATIONAL,
                backdoor_valid=False,
                reason_code=FAIL_CLOSED_OBSERVATIONAL_AS_DO_FORBIDDEN,
                detail=(
                    "Dados puramente observacionais suportam apenas P(Y|X) e não podem "
                    "ser promovidos a intervenção P(Y|do(X))."
                ),
            )

        if claim.evidence_basis == CausalEvidenceBasis.RANDOMIZED_INTERVENTION:
            if not claim.provenance_ref.strip():
                return CausalAuditResult(
                    claim_id=claim.claim_id,
                    admissible=False,
                    claimed_query=CausalQueryKind.INTERVENTIONAL,
                    justified_query=CausalQueryKind.OBSERVATIONAL,
                    backdoor_valid=False,
                    reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                    detail="Intervenção randomizada exige referência de proveniência não vazia.",
                )
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=True,
                claimed_query=CausalQueryKind.INTERVENTIONAL,
                justified_query=CausalQueryKind.INTERVENTIONAL,
                backdoor_valid=True,
                reason_code=None,
                detail="Intervenção randomizada com proveniência declarada suporta P(Y|do(X)).",
            )

        if claim.graph is None:
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=False,
                claimed_query=CausalQueryKind.INTERVENTIONAL,
                justified_query=CausalQueryKind.OBSERVATIONAL,
                backdoor_valid=False,
                reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                detail="Identificação causal gráfica exige DAG explícito.",
            )

        validated = _validate_dag(claim.graph)
        if validated is None:
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=False,
                claimed_query=CausalQueryKind.INTERVENTIONAL,
                justified_query=CausalQueryKind.OBSERVATIONAL,
                backdoor_valid=False,
                reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                detail="Grafo causal inválido ou cíclico rejeitado em modo fail-closed.",
            )

        nodes, parents, children = validated
        adjustment = frozenset(claim.adjustment_set)
        if (
            claim.treatment not in nodes
            or claim.outcome not in nodes
            or claim.treatment == claim.outcome
            or not adjustment.issubset(nodes)
            or claim.treatment in adjustment
            or claim.outcome in adjustment
        ):
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=False,
                claimed_query=CausalQueryKind.INTERVENTIONAL,
                justified_query=CausalQueryKind.OBSERVATIONAL,
                backdoor_valid=False,
                reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                detail="Tratamento, desfecho ou conjunto de ajuste inválidos no DAG.",
            )

        if claim.evidence_basis == CausalEvidenceBasis.BACKDOOR_IDENTIFIED:
            treatment_descendants = _descendants(claim.treatment, children)
            if adjustment & treatment_descendants:
                return CausalAuditResult(
                    claim_id=claim.claim_id,
                    admissible=False,
                    claimed_query=CausalQueryKind.INTERVENTIONAL,
                    justified_query=CausalQueryKind.OBSERVATIONAL,
                    backdoor_valid=False,
                    reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                    detail="Conjunto de ajuste contém descendente do tratamento (viola backdoor).",
                )
            mut_parents, mut_children = _mutilate_outgoing(
                frozenset({claim.treatment}), nodes, parents, children
            )
            separated = _is_d_separated(
                claim.treatment, claim.outcome, adjustment, mut_parents, mut_children
            )
            if not separated:
                return CausalAuditResult(
                    claim_id=claim.claim_id,
                    admissible=False,
                    claimed_query=CausalQueryKind.INTERVENTIONAL,
                    justified_query=CausalQueryKind.OBSERVATIONAL,
                    backdoor_valid=False,
                    reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                    detail=(
                        "Critério backdoor falhou: existe caminho confundidor aberto "
                        "no grafo mutilado."
                    ),
                )
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=True,
                claimed_query=CausalQueryKind.INTERVENTIONAL,
                justified_query=CausalQueryKind.INTERVENTIONAL,
                backdoor_valid=True,
                reason_code=None,
                detail="Critério backdoor satisfeito; P(Y|do(X)) identificado pelo DAG.",
            )

        # `CausalEvidenceBasis.FRONTDOOR_IDENTIFIED`
        if not adjustment:
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=False,
                claimed_query=CausalQueryKind.INTERVENTIONAL,
                justified_query=CausalQueryKind.OBSERVATIONAL,
                backdoor_valid=False,
                reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                detail="Critério frontdoor exige conjunto mediador não vazio.",
            )

        # 1) Mediadores interceptam todos os caminhos dirigidos de X até Y.
        if _has_directed_path_avoiding(claim.treatment, claim.outcome, adjustment, children):
            return CausalAuditResult(
                claim_id=claim.claim_id,
                admissible=False,
                claimed_query=CausalQueryKind.INTERVENTIONAL,
                justified_query=CausalQueryKind.OBSERVATIONAL,
                backdoor_valid=False,
                reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                detail="Critério frontdoor falhou: há caminho dirigido X -> Y fora dos mediadores.",
            )

        # 2) Sem caminho backdoor aberto de X até qualquer mediador.
        mut_x_parents, mut_x_children = _mutilate_outgoing(
            frozenset({claim.treatment}), nodes, parents, children
        )
        for mediator in sorted(adjustment):
            if not _is_d_separated(
                claim.treatment, mediator, frozenset(), mut_x_parents, mut_x_children
            ):
                return CausalAuditResult(
                    claim_id=claim.claim_id,
                    admissible=False,
                    claimed_query=CausalQueryKind.INTERVENTIONAL,
                    justified_query=CausalQueryKind.OBSERVATIONAL,
                    backdoor_valid=False,
                    reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                    detail="Critério frontdoor falhou: há caminho backdoor aberto X -> mediador.",
                )

        # 3) X bloqueia todos os caminhos backdoor de cada mediador até Y.
        for mediator in sorted(adjustment):
            mut_m_parents, mut_m_children = _mutilate_outgoing(
                frozenset({mediator}), nodes, parents, children
            )
            if not _is_d_separated(
                mediator,
                claim.outcome,
                frozenset({claim.treatment}),
                mut_m_parents,
                mut_m_children,
            ):
                return CausalAuditResult(
                    claim_id=claim.claim_id,
                    admissible=False,
                    claimed_query=CausalQueryKind.INTERVENTIONAL,
                    justified_query=CausalQueryKind.OBSERVATIONAL,
                    backdoor_valid=False,
                    reason_code=FAIL_CLOSED_CAUSAL_CLAIM_UNIDENTIFIED,
                    detail="Critério frontdoor falhou: X não bloqueia backdoor mediador -> Y.",
                )

        return CausalAuditResult(
            claim_id=claim.claim_id,
            admissible=True,
            claimed_query=CausalQueryKind.INTERVENTIONAL,
            justified_query=CausalQueryKind.INTERVENTIONAL,
            backdoor_valid=False,
            reason_code=None,
            detail="Critério frontdoor satisfeito; P(Y|do(X)) identificado pelo DAG.",
        )

    def analyze(
        self,
        equations: Sequence[DimensionalEquationSpec],
        causal_claims: Sequence[CausalClaimSpec],
    ) -> DimensionalCausalAnalysisReport:
        """Executa análise dimensional e causal consolidada com digest JCS/SHA-256."""
        dim_results = tuple(self.check_equation(eq) for eq in equations)
        causal_results = tuple(self.audit_causal_claim(claim) for claim in causal_claims)

        reason_codes: list[str] = []
        for dim_item in dim_results:
            if not dim_item.consistent and dim_item.reason_code:
                reason_codes.append(dim_item.reason_code)
        for causal_item in causal_results:
            if not causal_item.admissible and causal_item.reason_code:
                reason_codes.append(causal_item.reason_code)

        passed = all(item.consistent for item in dim_results) and all(
            item.admissible for item in causal_results
        )
        dedup_reasons = tuple(sorted(set(reason_codes)))
        digest = _sha256_jcs_hex(
            {
                "domain": DIMENSIONAL_CAUSAL_ANALYSIS_DOMAIN,
                "dimensional_results": [item.to_dict() for item in dim_results],
                "causal_results": [item.to_dict() for item in causal_results],
                "passed": passed,
                "reason_codes": list(dedup_reasons),
            }
        )
        return DimensionalCausalAnalysisReport(
            dimensional_results=dim_results,
            causal_results=causal_results,
            passed=passed,
            reason_codes=dedup_reasons,
            canonical_digest=digest,
        )


# =============================================================================
# 2. Seletor Multiobjetivo Pareto (`RC-T009`, `RC-I07`)
# =============================================================================


class ParetoModelDiscoverySelector:
    """Seletor multiobjetivo determinístico na fronteira de Pareto `(erro, complexidade, parcimônia)`."""

    @staticmethod
    def _validate_policy(policy: ParetoSelectionPolicy) -> None:
        w_err = _validate_finite_float(
            policy.error_weight,
            field_name="error_weight",
            minimum=0.0,
            error_cls=ModelDiscoveryError,
        )
        w_comp = _validate_finite_float(
            policy.complexity_weight,
            field_name="complexity_weight",
            minimum=0.0,
            error_cls=ModelDiscoveryError,
        )
        w_pars = _validate_finite_float(
            policy.parsimony_weight,
            field_name="parsimony_weight",
            minimum=0.0,
            error_cls=ModelDiscoveryError,
        )
        if (w_err + w_comp + w_pars) <= 0.0:
            raise ModelDiscoveryError(
                "A soma dos pesos da política Pareto deve ser estritamente positiva.",
                reason_code=FAIL_CLOSED_INVALID_INPUT,
            )

    @staticmethod
    def _validate_candidate(candidate: ModelCandidateSpec) -> None:
        _validate_non_empty_text(
            candidate.model_id, field_name="model_id", error_cls=ModelDiscoveryError
        )
        _validate_non_empty_text(
            candidate.family, field_name="family", error_cls=ModelDiscoveryError
        )
        _validate_finite_float(
            candidate.prediction_error,
            field_name="prediction_error",
            minimum=0.0,
            error_cls=ModelDiscoveryError,
        )
        _validate_finite_float(
            candidate.complexity,
            field_name="complexity",
            minimum=0.0,
            error_cls=ModelDiscoveryError,
        )
        _validate_finite_float(
            candidate.parsimony_score,
            field_name="parsimony_score",
            minimum=0.0,
            maximum=1.0,
            error_cls=ModelDiscoveryError,
        )

    @staticmethod
    def _dominates(a: ModelCandidateSpec, b: ModelCandidateSpec) -> bool:
        """Retorna `True` se `a` domina `b` em `(erro↓, complexidade↓, parcimônia↑)`."""
        no_worse = (
            a.prediction_error <= b.prediction_error
            and a.complexity <= b.complexity
            and a.parsimony_score >= b.parsimony_score
        )
        strictly_better = (
            a.prediction_error < b.prediction_error
            or a.complexity < b.complexity
            or a.parsimony_score > b.parsimony_score
        )
        return no_worse and strictly_better

    def select(
        self,
        candidates: Sequence[ModelCandidateSpec],
        policy: ParetoSelectionPolicy | None = None,
    ) -> ParetoSelectionResult:
        """Calcula a fronteira de Pareto e seleciona o modelo de forma invariante à ordem."""
        active_policy = policy if policy is not None else ParetoSelectionPolicy()
        self._validate_policy(active_policy)

        if not candidates:
            raise ModelDiscoveryError(
                "Nenhum candidato fornecido para seleção multiobjetivo Pareto.",
                reason_code=FAIL_CLOSED_MODEL_SELECTION_EMPTY,
            )

        seen_ids: set[str] = set()
        eligible: list[ModelCandidateSpec] = []
        rejected_ids: list[str] = []

        for candidate in candidates:
            self._validate_candidate(candidate)
            if candidate.model_id in seen_ids:
                raise ModelDiscoveryError(
                    f"Identificador de modelo duplicado: '{candidate.model_id}'.",
                    reason_code=FAIL_CLOSED_INVALID_INPUT,
                )
            seen_ids.add(candidate.model_id)

            if (
                active_policy.require_dimensional_consistency
                and not candidate.dimensionally_consistent
            ):
                rejected_ids.append(candidate.model_id)
                continue
            if active_policy.require_causal_identifiability and not candidate.causal_identifiable:
                rejected_ids.append(candidate.model_id)
                continue
            eligible.append(candidate)

        if not eligible:
            raise ModelDiscoveryError(
                "Todos os candidatos foram rejeitados pelos filtros dimensionais/causais.",
                reason_code=FAIL_CLOSED_MODEL_SELECTION_EMPTY,
            )

        # Ordena canonicamente antes de qualquer cálculo para garantir invariância a permutações.
        eligible_sorted = sorted(eligible, key=lambda c: c.model_id)

        frontier: list[ModelCandidateSpec] = []
        dominated_ids: list[str] = []
        for cand in eligible_sorted:
            if any(
                other.model_id != cand.model_id and self._dominates(other, cand)
                for other in eligible_sorted
            ):
                dominated_ids.append(cand.model_id)
            else:
                frontier.append(cand)

        min_err = min(c.prediction_error for c in eligible_sorted)
        max_err = max(c.prediction_error for c in eligible_sorted)
        min_comp = min(c.complexity for c in eligible_sorted)
        max_comp = max(c.complexity for c in eligible_sorted)
        min_pars = min(c.parsimony_score for c in eligible_sorted)
        max_pars = max(c.parsimony_score for c in eligible_sorted)

        def _norm_min(val: float, lo: float, hi: float) -> float:
            return 0.0 if hi == lo else (val - lo) / (hi - lo)

        def _norm_max_penalty(val: float, lo: float, hi: float) -> float:
            return 0.0 if hi == lo else (hi - val) / (hi - lo)

        weight_sum = (
            active_policy.error_weight
            + active_policy.complexity_weight
            + active_policy.parsimony_weight
        )

        def _ranking_key(cand: ModelCandidateSpec) -> tuple[float, float, float, float, str]:
            scalar_cost = (
                active_policy.error_weight * _norm_min(cand.prediction_error, min_err, max_err)
                + active_policy.complexity_weight * _norm_min(cand.complexity, min_comp, max_comp)
                + active_policy.parsimony_weight
                * _norm_max_penalty(cand.parsimony_score, min_pars, max_pars)
            ) / weight_sum
            return (
                round(scalar_cost, 12),
                cand.prediction_error,
                cand.complexity,
                -cand.parsimony_score,
                cand.model_id,
            )

        ordered_frontier = tuple(sorted(frontier, key=_ranking_key))
        selected = ordered_frontier[0]
        competing = ordered_frontier[1:] if active_policy.preserve_competing_hypotheses else ()

        sorted_dominated = tuple(sorted(dominated_ids))
        sorted_rejected = tuple(sorted(rejected_ids))
        digest = _sha256_jcs_hex(
            {
                "domain": MODEL_SELECTION_DOMAIN,
                "policy": active_policy.to_dict(),
                "pareto_frontier": [item.to_dict() for item in ordered_frontier],
                "dominated_model_ids": list(sorted_dominated),
                "rejected_model_ids": list(sorted_rejected),
                "selected_model_id": selected.model_id,
            }
        )
        return ParetoSelectionResult(
            pareto_frontier=ordered_frontier,
            dominated_model_ids=sorted_dominated,
            rejected_model_ids=sorted_rejected,
            selected_model=selected,
            competing_hypotheses=competing,
            selection_digest=digest,
        )


# =============================================================================
# 3. Cadeia de `TransformationReceipt` com VVUQ (`RC-T010`)
# =============================================================================


class VvuqTransformationReceiptChain:
    """Emissor e verificador determinístico de cadeias de `TransformationReceipt` com VVUQ."""

    @staticmethod
    def _validate_target_lane_compatibility(target: CompilationTarget, lane: ExecutionLane) -> None:
        if lane == ExecutionLane.QUANTUM_SIMULATION and target not in _QUANTUM_TARGETS:
            raise TransformationReceiptError(
                f"Alvo '{target.value}' é incompatível com faixa '{lane.value}'.",
                reason_code=FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
            )
        if lane == ExecutionLane.CLASSICAL_SIMULATION and target not in _CLASSICAL_TARGETS:
            raise TransformationReceiptError(
                f"Alvo '{target.value}' é incompatível com faixa '{lane.value}'.",
                reason_code=FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
            )

    @staticmethod
    def _validate_vvuq_and_approximations(
        *,
        equivalence_class: EquivalenceClass,
        semantic_contract: str,
        preserved_observables: Sequence[str],
        declared_approximations: Sequence[DeclaredApproximation],
        input_domain: str,
        validity_conditions: Sequence[str],
        vvuq: VvuqAssessment,
    ) -> None:
        _validate_non_empty_text(
            semantic_contract,
            field_name="semantic_contract",
            error_cls=TransformationReceiptError,
        )
        _validate_non_empty_text(
            input_domain,
            field_name="input_domain",
            error_cls=TransformationReceiptError,
        )
        if not preserved_observables or any(
            not isinstance(obs, str) or not obs.strip() for obs in preserved_observables
        ):
            raise TransformationReceiptError(
                "Recibo deve declarar ao menos um observável preservado não vazio.",
                reason_code=FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
            )
        if not validity_conditions or any(
            not isinstance(cond, str) or not cond.strip() for cond in validity_conditions
        ):
            raise TransformationReceiptError(
                "Recibo deve declarar ao menos uma condição de validade não vazia.",
                reason_code=FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
            )
        _validate_finite_float(
            vvuq.uncertainty_bound,
            field_name="vvuq.uncertainty_bound",
            minimum=0.0,
            error_cls=TransformationReceiptError,
        )

        for approx in declared_approximations:
            _validate_non_empty_text(
                approx.approximation_type,
                field_name="approximation_type",
                error_cls=TransformationReceiptError,
            )
            if approx.approximation_type.strip().upper() == "UNCHARACTERIZED_APPROXIMATION":
                raise TransformationReceiptError(
                    "Aproximação não caracterizada (UNCHARACTERIZED_APPROXIMATION) bloqueada.",
                    reason_code=FAIL_CLOSED_UNDECLARED_APPROXIMATION,
                )
            _validate_non_empty_text(
                approx.justification,
                field_name="approximation.justification",
                error_cls=TransformationReceiptError,
            )
            _validate_non_empty_text(
                approx.domain,
                field_name="approximation.domain",
                error_cls=TransformationReceiptError,
            )
            _validate_finite_float(
                approx.estimated_error_bound,
                field_name="approximation.estimated_error_bound",
                minimum=0.0,
                error_cls=TransformationReceiptError,
            )
            _validate_non_empty_text(
                approx.observable_impact,
                field_name="approximation.observable_impact",
                error_cls=TransformationReceiptError,
            )
            _validate_non_empty_text(
                approx.invalidation_condition,
                field_name="approximation.invalidation_condition",
                error_cls=TransformationReceiptError,
            )

        if (
            equivalence_class in _SEMANTIC_PRESERVATION_CLASSES
            and not vvuq.is_semantically_preserving_ready()
        ):
            raise TransformationReceiptError(
                "Transformação não pode ser promovida a semanticamente preservadora "
                "com pilares VVUQ falhos, inconclusivos ou não avaliados.",
                reason_code=FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
            )

        if any(
            status == VvuqVerificationStatus.FAILED
            for status in (
                vvuq.code_verification,
                vvuq.solution_verification,
                vvuq.model_validation,
                vvuq.uncertainty_quantification,
                vvuq.applicability_assessment,
            )
        ):
            raise TransformationReceiptError(
                "Recibo de transformação rejeitado: pilar VVUQ com estado FAILED.",
                reason_code=FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
            )

    @staticmethod
    def compute_receipt_hash(receipt: TransformationReceipt) -> str:
        """Recalcula deterministicamente o `receipt_hash` JCS/SHA-256 de um recibo."""
        return _sha256_jcs_hex(receipt.body_dict())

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
        """Emite `TransformationReceipt` validado e vinculado ao hash anterior da cadeia."""
        _validate_non_empty_text(
            receipt_id, field_name="receipt_id", error_cls=TransformationReceiptError
        )
        _validate_non_empty_text(
            transformation_id, field_name="transformation_id", error_cls=TransformationReceiptError
        )
        _validate_non_empty_text(
            transformation_name,
            field_name="transformation_name",
            error_cls=TransformationReceiptError,
        )
        _validate_non_empty_text(
            transformation_version,
            field_name="transformation_version",
            error_cls=TransformationReceiptError,
        )
        _validate_non_empty_text(
            provenance_ref, field_name="provenance_ref", error_cls=TransformationReceiptError
        )
        _validate_non_empty_text(
            timestamp_utc, field_name="timestamp_utc", error_cls=TransformationReceiptError
        )

        src_hash = _validate_sha256_hex(source_model_hash, field_name="source_model_hash")
        dst_hash = _validate_sha256_hex(target_model_hash, field_name="target_model_hash")
        prev_hash = _validate_sha256_hex(previous_receipt_hash, field_name="previous_receipt_hash")

        self._validate_target_lane_compatibility(compilation_target, execution_lane)
        self._validate_vvuq_and_approximations(
            equivalence_class=equivalence_class,
            semantic_contract=semantic_contract,
            preserved_observables=preserved_observables,
            declared_approximations=declared_approximations,
            input_domain=input_domain,
            validity_conditions=validity_conditions,
            vvuq=vvuq,
        )

        placeholder = TransformationReceipt(
            receipt_id=receipt_id.strip(),
            transformation_id=transformation_id.strip(),
            transformation_name=transformation_name.strip(),
            transformation_version=transformation_version.strip(),
            source_model_hash=src_hash,
            target_model_hash=dst_hash,
            previous_receipt_hash=prev_hash,
            compilation_target=compilation_target,
            execution_lane=execution_lane,
            equivalence_class=equivalence_class,
            semantic_contract=semantic_contract.strip(),
            preserved_observables=tuple(obs.strip() for obs in preserved_observables),
            declared_approximations=tuple(declared_approximations),
            input_domain=input_domain.strip(),
            validity_conditions=tuple(cond.strip() for cond in validity_conditions),
            vvuq=vvuq,
            provenance_ref=provenance_ref.strip(),
            timestamp_utc=timestamp_utc.strip(),
            receipt_hash=GENESIS_RECEIPT_HASH,
        )
        computed_hash = self.compute_receipt_hash(placeholder)
        return TransformationReceipt(
            receipt_id=placeholder.receipt_id,
            transformation_id=placeholder.transformation_id,
            transformation_name=placeholder.transformation_name,
            transformation_version=placeholder.transformation_version,
            source_model_hash=placeholder.source_model_hash,
            target_model_hash=placeholder.target_model_hash,
            previous_receipt_hash=placeholder.previous_receipt_hash,
            compilation_target=placeholder.compilation_target,
            execution_lane=placeholder.execution_lane,
            equivalence_class=placeholder.equivalence_class,
            semantic_contract=placeholder.semantic_contract,
            preserved_observables=placeholder.preserved_observables,
            declared_approximations=placeholder.declared_approximations,
            input_domain=placeholder.input_domain,
            validity_conditions=placeholder.validity_conditions,
            vvuq=placeholder.vvuq,
            provenance_ref=placeholder.provenance_ref,
            timestamp_utc=placeholder.timestamp_utc,
            receipt_hash=computed_hash,
        )

    def verify_receipt(self, receipt: TransformationReceipt) -> None:
        """Valida integridade estrutural, VVUQ e hash de um único `TransformationReceipt`."""
        _validate_sha256_hex(receipt.source_model_hash, field_name="source_model_hash")
        _validate_sha256_hex(receipt.target_model_hash, field_name="target_model_hash")
        _validate_sha256_hex(receipt.previous_receipt_hash, field_name="previous_receipt_hash")
        _validate_sha256_hex(receipt.receipt_hash, field_name="receipt_hash")

        self._validate_target_lane_compatibility(receipt.compilation_target, receipt.execution_lane)
        self._validate_vvuq_and_approximations(
            equivalence_class=receipt.equivalence_class,
            semantic_contract=receipt.semantic_contract,
            preserved_observables=receipt.preserved_observables,
            declared_approximations=receipt.declared_approximations,
            input_domain=receipt.input_domain,
            validity_conditions=receipt.validity_conditions,
            vvuq=receipt.vvuq,
        )

        expected_hash = self.compute_receipt_hash(receipt)
        if receipt.receipt_hash != expected_hash:
            raise TransformationReceiptError(
                f"Hash adulterado no recibo '{receipt.receipt_id}': "
                f"esperado {expected_hash}, obtido {receipt.receipt_hash}.",
                reason_code=FAIL_CLOSED_HASH_CHAIN_BROKEN,
            )

    def verify_chain(self, receipts: Sequence[TransformationReceipt]) -> bool:
        """Verifica a cadeia completa de recibos (hashes, parentesco e linhagem de modelos)."""
        if not receipts:
            raise TransformationReceiptError(
                "Cadeia de TransformationReceipt não pode estar vazia.",
                reason_code=FAIL_CLOSED_HASH_CHAIN_BROKEN,
            )

        expected_prev = GENESIS_RECEIPT_HASH
        expected_source_model: str | None = None

        for idx, receipt in enumerate(receipts):
            self.verify_receipt(receipt)
            if receipt.previous_receipt_hash != expected_prev:
                raise TransformationReceiptError(
                    f"Quebra na cadeia de hashes no índice {idx} ('{receipt.receipt_id}'): "
                    f"esperado previous_receipt_hash={expected_prev}, "
                    f"obtido {receipt.previous_receipt_hash}.",
                    reason_code=FAIL_CLOSED_HASH_CHAIN_BROKEN,
                )
            if (
                expected_source_model is not None
                and receipt.source_model_hash != expected_source_model
            ):
                raise TransformationReceiptError(
                    f"Quebra na linhagem de modelo no índice {idx} ('{receipt.receipt_id}'): "
                    f"esperado source_model_hash={expected_source_model}, "
                    f"obtido {receipt.source_model_hash}.",
                    reason_code=FAIL_CLOSED_HASH_CHAIN_BROKEN,
                )
            expected_prev = receipt.receipt_hash
            expected_source_model = receipt.target_model_hash

        return True


# =============================================================================
# 4. Fronteira `ExecutionLane` -> `ActionGate` (`RC-I11`, `RC-AC20`, `RC-T011`)
# =============================================================================


class ActionGateExecutionBoundary:
    """Fronteira de não-duplicação que delega `PHYSICAL_INTERVENTION` ao `action_gate_client.py`.

    Invariantes estruturais:
    - `CLASSICAL_SIMULATION` e `QUANTUM_SIMULATION` não acionam autorização física,
      mas ainda exigem `TransformationReceipt` íntegro e compatível com a faixa.
    - `PHYSICAL_INTERVENTION` sem recibo `AUTHORIZED` emitido pelo `ActionGate`
      falha fechado com `FAIL_CLOSED_ACTION_GATE_REQUIRED` (ou `FAIL_CLOSED_ACTION_GATE_DENIED`
      se o recibo do `ActionGate` foi vetado/rejeitado ou não corresponde à ação).
    - O `ActionGate` nunca emite veredito de verdade científica: toda decisão fixa
      `scientific_truth_verdict = ScientificTruthAuthority.NONE_ACTION_GATE_AUTHORIZATION_ONLY`.
    """

    def __init__(self, *, receipt_verifier: VvuqTransformationReceiptChain | None = None) -> None:
        self._receipt_verifier = (
            receipt_verifier if receipt_verifier is not None else VvuqTransformationReceiptChain()
        )

    @staticmethod
    def _build_decision(
        *,
        request: PhysicalExecutionRequest,
        authorization_verdict: AuthorizationVerdict,
        allowed_to_execute: bool,
        reason_code: str,
        action_gate_receipt_hash: str | None,
        action_gate_terminal_state: str | None,
    ) -> ExecutionGateDecision:
        truth_authority = ScientificTruthAuthority.NONE_ACTION_GATE_AUTHORIZATION_ONLY
        digest = _sha256_jcs_hex(
            {
                "domain": EXECUTION_DECISION_DOMAIN,
                "request_id": request.request_id,
                "execution_lane": request.execution_lane.value,
                "authorization_verdict": authorization_verdict.value,
                "allowed_to_execute": allowed_to_execute,
                "reason_code": reason_code,
                "scientific_truth_verdict": truth_authority.value,
                "action_gate_receipt_hash": action_gate_receipt_hash,
                "action_gate_terminal_state": action_gate_terminal_state,
                "transformation_receipt_hash": request.transformation_receipt.receipt_hash,
            }
        )
        return ExecutionGateDecision(
            request_id=request.request_id,
            execution_lane=request.execution_lane,
            authorization_verdict=authorization_verdict,
            allowed_to_execute=allowed_to_execute,
            reason_code=reason_code,
            scientific_truth_verdict=truth_authority,
            action_gate_receipt_hash=action_gate_receipt_hash,
            action_gate_terminal_state=action_gate_terminal_state,
            transformation_receipt_hash=request.transformation_receipt.receipt_hash,
            decision_digest=digest,
        )

    @staticmethod
    def _is_action_gate_receipt_authorized(
        receipt: ActionGateReceipt, *, expected_action: str
    ) -> bool:
        if not isinstance(receipt, ActionGateReceipt):
            return False
        if not receipt.approved or not receipt.seam_s7_approved:
            return False
        if receipt.resolved_terminal_state() != TERMINAL_STATE_E_EXEC:
            return False
        if not receipt.receipt_hash or receipt.receipt_hash == ZERO_BYTES32_HEX:
            return False
        if receipt.action != expected_action:
            return False
        return True

    def evaluate_execution(
        self,
        request: PhysicalExecutionRequest,
        *,
        action_gate_receipt: ActionGateReceipt | None = None,
        action_gate_client: ActionGateClient | None = None,
        telemetry_override: Mapping[str, Any] | None = None,
    ) -> ExecutionGateDecision:
        """Avalia autorização de execução em modo fail-closed para a faixa declarada."""
        _validate_non_empty_text(
            request.request_id, field_name="request_id", error_cls=PhysicalExecutionGateError
        )
        _validate_non_empty_text(
            request.action, field_name="action", error_cls=PhysicalExecutionGateError
        )
        self._receipt_verifier.verify_receipt(request.transformation_receipt)

        if request.execution_lane != request.transformation_receipt.execution_lane:
            raise PhysicalExecutionGateError(
                f"Faixa de execução divergente: requisição='{request.execution_lane.value}', "
                f"recibo='{request.transformation_receipt.execution_lane.value}'.",
                reason_code=FAIL_CLOSED_INVALID_TRANSFORMATION_RECEIPT,
            )

        if request.execution_lane in {
            ExecutionLane.CLASSICAL_SIMULATION,
            ExecutionLane.QUANTUM_SIMULATION,
        }:
            return self._build_decision(
                request=request,
                authorization_verdict=AuthorizationVerdict.NOT_REQUIRED,
                allowed_to_execute=True,
                reason_code="SIMULATION_LANE_NO_PHYSICAL_GATE_REQUIRED",
                action_gate_receipt_hash=None,
                action_gate_terminal_state=None,
            )

        # Faixa `PHYSICAL_INTERVENTION`: delegação exclusiva ao `action_gate_client.py`.
        resolved_receipt = action_gate_receipt
        if resolved_receipt is None:
            if action_gate_client is None:
                return self._build_decision(
                    request=request,
                    authorization_verdict=AuthorizationVerdict.DENIED,
                    allowed_to_execute=False,
                    reason_code=FAIL_CLOSED_ACTION_GATE_REQUIRED,
                    action_gate_receipt_hash=None,
                    action_gate_terminal_state=None,
                )
            merged_telemetry = request.telemetry_mapping()
            if telemetry_override is not None:
                merged_telemetry.update(telemetry_override)
            merged_telemetry.setdefault(
                "transformation_receipt_hash", request.transformation_receipt.receipt_hash
            )
            merged_telemetry.setdefault(
                "compilation_target", request.transformation_receipt.compilation_target.value
            )
            causal_parents = (
                request.causal_parents
                if request.causal_parents
                else (request.transformation_receipt.receipt_hash,)
            )
            resolved_receipt = action_gate_client.execute_action(
                action=request.action,
                goal=request.goal,
                anchor=request.anchor,
                telemetry=merged_telemetry,
                step_index=request.step_index,
                causal_parents=causal_parents,
                action_scope=request.action_scope,
                plan_id=request.plan_id,
                action_type=ActionType.TOOL_CALL,
            )

        if not self._is_action_gate_receipt_authorized(
            resolved_receipt, expected_action=request.action
        ):
            receipt_hash = (
                resolved_receipt.receipt_hash
                if isinstance(resolved_receipt, ActionGateReceipt)
                else None
            )
            terminal_state = (
                resolved_receipt.resolved_terminal_state()
                if isinstance(resolved_receipt, ActionGateReceipt)
                else None
            )
            return self._build_decision(
                request=request,
                authorization_verdict=AuthorizationVerdict.DENIED,
                allowed_to_execute=False,
                reason_code=FAIL_CLOSED_ACTION_GATE_DENIED,
                action_gate_receipt_hash=receipt_hash,
                action_gate_terminal_state=terminal_state,
            )

        return self._build_decision(
            request=request,
            authorization_verdict=AuthorizationVerdict.AUTHORIZED,
            allowed_to_execute=True,
            reason_code=AuthorizationVerdict.AUTHORIZED.value,
            action_gate_receipt_hash=resolved_receipt.receipt_hash,
            action_gate_terminal_state=resolved_receipt.resolved_terminal_state(),
        )

    def require_authorized_execution(
        self,
        request: PhysicalExecutionRequest,
        *,
        action_gate_receipt: ActionGateReceipt | None = None,
        action_gate_client: ActionGateClient | None = None,
        telemetry_override: Mapping[str, Any] | None = None,
    ) -> ExecutionGateDecision:
        """Executa `evaluate_execution` e lança `PhysicalExecutionGateError` quando bloqueado."""
        decision = self.evaluate_execution(
            request,
            action_gate_receipt=action_gate_receipt,
            action_gate_client=action_gate_client,
            telemetry_override=telemetry_override,
        )
        if not decision.allowed_to_execute:
            raise PhysicalExecutionGateError(
                f"Execução física bloqueada em modo fail-closed ({decision.reason_code}).",
                reason_code=decision.reason_code,
            )
        return decision


__all__ = [
    "ActionGateExecutionBoundary",
    "DefaultDimensionalCausalAnalyzer",
    "ParetoModelDiscoverySelector",
    "VvuqTransformationReceiptChain",
]
