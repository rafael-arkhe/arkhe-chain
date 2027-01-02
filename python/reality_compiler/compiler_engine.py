"""Contratos e motor do Reality Compiler — Onda 1 (PR 2/3).

Especificação: REALITY-COMPILER-ARCHITECTURE-v0.1-draft
Módulos cobertos:
- RC-M05 (RC-I07): HypothesisGenerator & HypothesisSpec
- RC-M07 (RC-I03, RC-I15): CausalGraph, CausalQueryKind & CausalAnalyzer
- RC-M08 (RC-I06, RC-I14): SymbolicModelDiscovery & PySRAdapter
- RC-M09 (RC-I06, RC-I14, RC-I16): VerifiedCompiler, CompilationTarget, VVUQReport & TransformationReceipt
- RC-M10 (RC-I11, RC-I15, RC-I16, RC-AC20): ExecutionEngine, ExecutionMode & ActionGateAuthorization
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import importlib.util
import itertools
import json
import math
import re
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum
from typing import Protocol, runtime_checkable

# =============================================================================
# Exceções Tipadas (Fail-Closed)
# =============================================================================


class RealityCompilerError(Exception):
    """Erro base fail-closed para os contratos do Reality Compiler."""


class NonFalsifiableHypothesisError(RealityCompilerError):
    """Lançada quando uma hipótese não declara critérios explícitos de falsificação (RC-I07/RC-T007)."""


class CausalCycleError(RealityCompilerError):
    """Lançada quando um grafo causal contém ciclos ou auto-laços (RC-M07/RC-I03)."""


class CausalConflationError(RealityCompilerError):
    """Lançada ao tratar P(Y|X) sob confundidor aberto como P(Y|do(X)) (RC-M07/RC-I15)."""


class CompilationVerificationError(RealityCompilerError):
    """Lançada quando um modelo falha na verificação estrutural ou VVUQ (RC-I06/RC-T006)."""

    def __init__(
        self,
        message: str,
        *,
        vvuq_report: VVUQReport | None = None,
    ) -> None:
        super().__init__(message)
        self.vvuq_report = vvuq_report


class UndeclaredApproximationError(CompilationVerificationError):
    """Lançada quando uma compilação/transformação usa aproximação não declarada (RC-I14/RC-T014)."""


class ScopeViolationError(RealityCompilerError):
    """Lançada quando uma predição ou afirmação ultrapassa o domínio/escopo declarado (RC-I15/RC-T015)."""


class MissingReproducibilityMetadataError(RealityCompilerError):
    """Lançada quando uma execução/recibo omite metadados obrigatórios de reprodução (RC-I16/RC-T016)."""


class UnauthorizedPhysicalExecutionError(RealityCompilerError):
    """Lançada quando execução física carece de ActionGateAuthorization válido (RC-I11/RC-AC20)."""


class PixelOnlyMechanismAmbiguityError(RealityCompilerError):
    """Lançada quando preditor puramente em pixels ou sem intervenção contrafactual tenta atribuição mecanística (RC-M08/RC-I07)."""


class DiffPhysicsDiscoveryError(RealityCompilerError):
    """Erro base fail-closed para descoberta de física diferenciável 2D massa-mola (RC-M08)."""


class DiffPhysicsBackendUnavailableError(DiffPhysicsDiscoveryError):
    """Lançada quando o backend opcional de física diferenciável (ex.: PyTorch) não está instalado."""


class DiffPhysicsConvergenceError(DiffPhysicsDiscoveryError):
    """Lançada quando a otimização diferenciável não converge dentro da tolerância ou sob congelamento de tamanho."""

    def __init__(
        self,
        message: str,
        *,
        result: DiffPhysicsDiscoveryResult | None = None,
    ) -> None:
        super().__init__(message)
        self.result = result


# =============================================================================
# Enumerações Canônicas
# =============================================================================


class CausalQueryKind(Enum):
    """Separação epistêmica entre consulta observacional e intervencionista (RC-M07/RC-I15)."""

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
    """Estado de verificação, validação e quantificação de incerteza (RC-I06)."""

    VERIFIED_IN_SCOPE = "VERIFIED_IN_SCOPE"
    FAILED = "FAILED"


class ExecutionMode(Enum):
    """Modos de execução suportados pelo motor de experimentos (RC-M10)."""

    CLASSICAL_SIMULATION = "CLASSICAL_SIMULATION"
    QUANTUM_SIMULATION = "QUANTUM_SIMULATION"
    AUTHORIZED_PHYSICAL_EXECUTION = "AUTHORIZED_PHYSICAL_EXECUTION"


class EpistemicCategory(Enum):
    """Categoria epistêmica de saída de execução (RC-I01/RC-I02/RC-I11)."""

    PREDICTION = "PREDICTION"
    OBSERVATION = "OBSERVATION"


# =============================================================================
# Utilitários Internos Determinísticos (Stdlib)
# =============================================================================

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", flags=re.ASCII)
_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_]*\Z", flags=re.ASCII)
_UNICODE_LINE_BREAK_CHARS = frozenset("\u0085\u2028\u2029")


_SAFE_MATH_FUNCS: Mapping[str, Callable[[float], float]] = {
    "abs": abs,
    "cos": math.cos,
    "exp": math.exp,
    "log": math.log,
    "sin": math.sin,
    "sqrt": math.sqrt,
}


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(raw: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Timestamp UTC vazio.")
    normalized = raw.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    dt = datetime.fromisoformat(normalized)
    if dt.tzinfo is None:
        raise ValueError("Timestamp deve conter fuso horário UTC explícito.")
    return dt.astimezone(UTC)


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _contains_ascii_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in _UNICODE_LINE_BREAK_CHARS for ch in value)


def _is_finite_real_number(value: object) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_strict_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _format_coeff(value: float) -> str:
    if abs(value) < 1e-12:
        return "0.0"
    rounded = round(value, 6)
    if abs(rounded - round(rounded)) < 1e-9:
        return f"{float(round(rounded)):.1f}"
    return f"{rounded:.6g}"


def _evaluate_expression(expression: str, env: Mapping[str, float]) -> float:
    """Avalia uma expressão matemática via AST seguro (sem eval arbitrário)."""
    if not isinstance(expression, str) or not expression.strip():
        raise ValueError("Expressão simbólica vazia.")
    try:
        tree = ast.parse(expression.strip(), mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"Sintaxe inválida na expressão: {exc}") from exc

    def _eval_node(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _eval_node(node.body)
        if isinstance(node, ast.Constant):
            if isinstance(node.value, bool) or not isinstance(node.value, (int, float)):
                raise ValueError("Constante não numérica na expressão.")
            val = float(node.value)
            if not math.isfinite(val):
                raise ValueError("Constante não finita na expressão.")
            return val
        if isinstance(node, ast.Name):
            if node.id not in env:
                raise ValueError(f"Variável ou parâmetro desconhecido: {node.id}")
            val = float(env[node.id])
            if not math.isfinite(val):
                raise ValueError(f"Valor não finito para '{node.id}'.")
            return val
        if isinstance(node, ast.UnaryOp):
            operand = _eval_node(node.operand)
            if isinstance(node.op, ast.UAdd):
                return +operand
            if isinstance(node.op, ast.USub):
                return -operand
            raise ValueError("Operador unário não permitido.")
        if isinstance(node, ast.BinOp):
            left = _eval_node(node.left)
            right = _eval_node(node.right)
            if isinstance(node.op, ast.Add):
                result = left + right
            elif isinstance(node.op, ast.Sub):
                result = left - right
            elif isinstance(node.op, ast.Mult):
                result = left * right
            elif isinstance(node.op, ast.Div):
                if abs(right) < 1e-15:
                    raise ValueError("Divisão por zero na avaliação da expressão.")
                result = left / right
            elif isinstance(node.op, ast.Pow):
                if left < 0 and not float(right).is_integer():
                    raise ValueError("Potência fracionária de base negativa.")
                result = left**right
            else:
                raise ValueError("Operador binário não permitido.")
            if not math.isfinite(result):
                raise ValueError("Resultado numérico não finito.")
            return float(result)
        if isinstance(node, ast.Call):
            if not isinstance(node.func, ast.Name) or node.func.id not in _SAFE_MATH_FUNCS:
                raise ValueError("Chamada de função não permitida na expressão.")
            if len(node.args) != 1 or node.keywords:
                raise ValueError("Funções matemáticas devem receber exatamente 1 argumento.")
            arg_val = _eval_node(node.args[0])
            result = float(_SAFE_MATH_FUNCS[node.func.id](arg_val))
            if not math.isfinite(result):
                raise ValueError("Resultado de função matemática não finito.")
            return result
        raise ValueError(f"Nó AST não permitido na expressão: {type(node).__name__}")

    result = _eval_node(tree)
    if not math.isfinite(result):
        raise ValueError("Expressão produziu valor não finito.")
    return result


def _solve_linear_system(matrix: list[list[float]], rhs: list[float]) -> list[float] | None:
    """Resolve Ax = b via eliminação gaussiana com pivoteamento parcial."""
    n = len(rhs)
    aug = [row[:] + [rhs[i]] for i, row in enumerate(matrix)]
    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        if abs(aug[pivot_row][col]) < 1e-12:
            return None
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        pivot = aug[col][col]
        for j in range(col, n + 1):
            aug[col][j] /= pivot
        for row in range(n):
            if row == col:
                continue
            factor = aug[row][col]
            if factor != 0.0:
                for j in range(col, n + 1):
                    aug[row][j] -= factor * aug[col][j]
    solution = [aug[i][n] for i in range(n)]
    if any(not math.isfinite(val) for val in solution):
        return None
    return solution


def _fit_ols(design_rows: Sequence[Sequence[float]], ys: Sequence[float]) -> list[float] | None:
    """Ajusta mínimos quadrados ordinários determinísticos para matriz de projeto pequena."""
    if not design_rows or len(design_rows) != len(ys):
        return None
    p = len(design_rows[0])
    xtx = [[0.0 for _ in range(p)] for _ in range(p)]
    xty = [0.0 for _ in range(p)]
    for row, y in zip(design_rows, ys, strict=True):
        for i in range(p):
            xty[i] += row[i] * y
            for j in range(p):
                xtx[i][j] += row[i] * row[j]
    return _solve_linear_system(xtx, xty)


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

    def __post_init__(self) -> None:
        if not isinstance(self.hypothesis_id, str) or not self.hypothesis_id.strip():
            raise NonFalsifiableHypothesisError("hypothesis_id deve ser uma string não vazia.")
        if not isinstance(self.statement, str) or not self.statement.strip():
            raise NonFalsifiableHypothesisError("statement deve ser uma string não vazia.")
        if not isinstance(self.predicted_observable, str) or not self.predicted_observable.strip():
            raise NonFalsifiableHypothesisError(
                "predicted_observable deve declarar observável predito não vazio."
            )
        if not self.falsification_criteria:
            raise NonFalsifiableHypothesisError(
                f"Hipótese '{self.hypothesis_id}' rejeitada fail-closed: "
                "falsification_criteria explícito e não vazio é obrigatório (RC-I07/RC-T007)."
            )
        for criterion in self.falsification_criteria:
            if not isinstance(criterion, str) or not criterion.strip():
                raise NonFalsifiableHypothesisError(
                    f"Hipótese '{self.hypothesis_id}' rejeitada fail-closed: "
                    "critério de falsificação vazio não é permitido (RC-I07/RC-T007)."
                )
        for var_name, low, high in self.domain_bounds:
            if not var_name.strip() or not math.isfinite(low) or not math.isfinite(high):
                raise NonFalsifiableHypothesisError("domain_bounds contém valores inválidos.")
            if low >= high:
                raise NonFalsifiableHypothesisError(
                    f"domain_bounds inválido para '{var_name}': limite inferior >= superior."
                )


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

    def __post_init__(self) -> None:
        if not self.nodes:
            raise CausalCycleError("Grafo causal deve conter ao menos um nó.")
        for node in self.nodes:
            if not isinstance(node, str) or not node.strip():
                raise CausalCycleError("Todos os nós do grafo causal devem ser strings não vazias.")
        for src, dst in self.edges:
            if src not in self.nodes or dst not in self.nodes:
                raise CausalCycleError(
                    f"Aresta ({src!r} -> {dst!r}) referencia nó ausente em nodes."
                )
            if src == dst:
                raise CausalCycleError(f"Auto-laço detectado no nó '{src}' (viola DAG acíclico).")

        # Validação de aciclicidade via ordenação topológica de Kahn
        indegree: dict[str, int] = {node: 0 for node in self.nodes}
        adjacency: dict[str, list[str]] = {node: [] for node in self.nodes}
        for src, dst in self.edges:
            adjacency[src].append(dst)
            indegree[dst] += 1

        queue = deque(sorted(node for node, deg in indegree.items() if deg == 0))
        visited = 0
        while queue:
            current = queue.popleft()
            visited += 1
            for nxt in sorted(adjacency[current]):
                indegree[nxt] -= 1
                if indegree[nxt] == 0:
                    queue.append(nxt)

        if visited != len(self.nodes):
            raise CausalCycleError(
                "Ciclo detectado no grafo causal: apenas DAGs acíclicos são aceitos (RC-M07/RC-I03)."
            )

    def parents(self, node: str) -> frozenset[str]:
        return frozenset(src for src, dst in self.edges if dst == node)

    def children(self, node: str) -> frozenset[str]:
        return frozenset(dst for src, dst in self.edges if src == node)

    def descendants(self, node: str) -> frozenset[str]:
        found: set[str] = set()
        stack = list(self.children(node))
        while stack:
            current = stack.pop()
            if current not in found:
                found.add(current)
                stack.extend(self.children(current))
        return frozenset(found)

    def ancestors(self, node: str) -> frozenset[str]:
        found: set[str] = set()
        stack = list(self.parents(node))
        while stack:
            current = stack.pop()
            if current not in found:
                found.add(current)
                stack.extend(self.parents(current))
        return frozenset(found)

    def backdoor_paths(self, treatment: str, outcome: str) -> tuple[tuple[str, ...], ...]:
        """Retorna todos os caminhos simples não-direcionados iniciados por seta em treatment."""
        undirected: dict[str, list[str]] = {node: [] for node in self.nodes}
        for src, dst in self.edges:
            undirected[src].append(dst)
            undirected[dst].append(src)
        for node in undirected:
            undirected[node].sort()

        paths: list[tuple[str, ...]] = []
        # Um caminho backdoor entre X e Y começa necessariamente por X <- p (p é pai de X)
        for parent in sorted(self.parents(treatment)):
            stack: list[tuple[str, list[str]]] = [(parent, [treatment, parent])]
            while stack:
                current, path = stack.pop()
                if current == outcome:
                    paths.append(tuple(path))
                    continue
                for neighbor in undirected[current]:
                    if neighbor not in path:
                        stack.append((neighbor, path + [neighbor]))
        paths.sort()
        return tuple(paths)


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

    def predict(self, x: float) -> float:
        """Avalia o modelo candidato no ponto x usando o avaliador AST seguro."""
        return _evaluate_expression(self.expression, {"x": float(x)})


@dataclass(frozen=True)
class DiscoveryResult:
    """Resultado auditável de descoberta simbólica com fronteira de Pareto (RC-M08)."""

    backend: str
    all_candidates: tuple[CandidateModel, ...]
    pareto_frontier: tuple[CandidateModel, ...]
    best_model: CandidateModel


MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE = "MECHANISTIC_DIFFERENTIABLE"
MODEL_CLASS_PIXEL_ONLY_PREDICTOR = "PIXEL_ONLY_PREDICTOR"
REQUIRED_DIFFERENTIABLE_PARAMETERS: frozenset[str] = frozenset(
    {"mass", "stiffness", "size", "connectivity"}
)
ALLOWED_MECHANISM_ATTRIBUTIONS: frozenset[str] = frozenset({"GROWTH", "MOTILITY", "MIXED"})


@dataclass(frozen=True)
class DifferentiablePhysicsModelSpec:
    """Especificação de modelo físico diferenciável para materiais biológicos não fixos (RC-M08)."""

    model_id: str
    model_class: str
    specimen_type: str
    differentiable_parameters: tuple[tuple[str, float], ...]
    growth_rate_m_s: float = 0.0
    motility_velocity_m_s: float = 0.0
    stiffness_coupling: float = 1.0
    connectivity_coupling: float = 1.0
    parameter_uncertainties: tuple[tuple[str, float], ...] = ()
    falsification_criteria: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.model_id, str) or not self.model_id.strip():
            raise ValueError("model_id deve ser uma string não vazia.")
        if not isinstance(self.model_class, str) or not self.model_class.strip():
            raise ValueError("model_class deve ser uma string não vazia.")
        if not isinstance(self.specimen_type, str) or not self.specimen_type.strip():
            raise ValueError("specimen_type deve ser uma string não vazia.")
        for fname, fval in (
            ("growth_rate_m_s", self.growth_rate_m_s),
            ("motility_velocity_m_s", self.motility_velocity_m_s),
            ("stiffness_coupling", self.stiffness_coupling),
            ("connectivity_coupling", self.connectivity_coupling),
        ):
            if isinstance(fval, bool) or not isinstance(fval, (int, float)):
                raise ValueError(f"{fname} deve ser numérico.")
            if not math.isfinite(float(fval)):
                raise ValueError(f"{fname} deve ser finito.")
        if float(self.growth_rate_m_s) < 0.0:
            raise ValueError("growth_rate_m_s deve ser >= 0.")
        if float(self.motility_velocity_m_s) < 0.0:
            raise ValueError("motility_velocity_m_s deve ser >= 0.")
        if float(self.stiffness_coupling) <= 0.0:
            raise ValueError("stiffness_coupling deve ser > 0.")
        if float(self.connectivity_coupling) <= 0.0:
            raise ValueError("connectivity_coupling deve ser > 0.")
        for pname, pval in self.differentiable_parameters:
            if not isinstance(pname, str) or not pname.strip():
                raise ValueError("Nome de parâmetro diferenciável deve ser string não vazia.")
            if isinstance(pval, bool) or not isinstance(pval, (int, float)):
                raise ValueError(f"Parâmetro diferenciável '{pname}' deve ser numérico.")
            if not math.isfinite(float(pval)):
                raise ValueError(f"Parâmetro diferenciável '{pname}' deve ser finito.")
        for uname, uval in self.parameter_uncertainties:
            if not isinstance(uname, str) or not uname.strip():
                raise ValueError("Nome de incerteza de parâmetro deve ser string não vazia.")
            if isinstance(uval, bool) or not isinstance(uval, (int, float)):
                raise ValueError(f"Incerteza de '{uname}' deve ser numérica.")
            if not math.isfinite(float(uval)) or float(uval) < 0.0:
                raise ValueError(f"Incerteza de '{uname}' deve ser finita e >= 0.")

    def parameter_map(self) -> dict[str, float]:
        """Retorna mapa determinístico de parâmetros diferenciáveis."""
        return {name: float(val) for name, val in self.differentiable_parameters}

    def uncertainty_map(self) -> dict[str, float]:
        """Retorna mapa determinístico de incertezas dos parâmetros."""
        return {name: float(val) for name, val in self.parameter_uncertainties}


@dataclass(frozen=True)
class CounterfactualInterventionProbe:
    """Sonda de intervenção contrafactual explícita (ex.: do(size=size_t0)) (RC-M08)."""

    probe_id: str
    intervention_variable: str
    frozen_value: float
    duration_s: float
    steps: int = 10
    dominant_threshold_ratio: float = 0.75

    def __post_init__(self) -> None:
        if not isinstance(self.probe_id, str) or not self.probe_id.strip():
            raise ValueError("probe_id deve ser uma string não vazia.")
        if (
            not isinstance(self.intervention_variable, str)
            or not self.intervention_variable.strip()
        ):
            raise ValueError("intervention_variable deve ser uma string não vazia.")
        if isinstance(self.frozen_value, bool) or not isinstance(self.frozen_value, (int, float)):
            raise ValueError("frozen_value deve ser numérico.")
        if not math.isfinite(float(self.frozen_value)) or float(self.frozen_value) <= 0.0:
            raise ValueError("frozen_value deve ser finito e > 0.")
        if isinstance(self.duration_s, bool) or not isinstance(self.duration_s, (int, float)):
            raise ValueError("duration_s deve ser numérico.")
        if not math.isfinite(float(self.duration_s)) or float(self.duration_s) <= 0.0:
            raise ValueError("duration_s deve ser finito e > 0.")
        if isinstance(self.steps, bool) or not isinstance(self.steps, int) or self.steps < 1:
            raise ValueError("steps deve ser inteiro >= 1.")
        if isinstance(self.dominant_threshold_ratio, bool) or not isinstance(
            self.dominant_threshold_ratio, (int, float)
        ):
            raise ValueError("dominant_threshold_ratio deve ser numérico.")
        ratio = float(self.dominant_threshold_ratio)
        if not math.isfinite(ratio) or ratio <= 0.5 or ratio > 1.0:
            raise ValueError("dominant_threshold_ratio deve estar no intervalo (0.5, 1.0].")


@dataclass(frozen=True)
class CounterfactualMechanismAttribution:
    """Resultado auditável de atribuição contrafactual de mecanismo físico (RC-M08)."""

    model_id: str
    model_class: str
    specimen_type: str
    intervention_expression: str
    free_trajectory_positions_m: tuple[float, ...]
    frozen_size_trajectory_positions_m: tuple[float, ...]
    total_displacement_m: float
    motility_displacement_m: float
    growth_displacement_m: float
    growth_fraction: float
    motility_fraction: float
    attributed_mechanism: str
    parameter_sensitivities: tuple[tuple[str, float], ...]
    attribution_uncertainty_m: float
    receipt_sha256: str

    def to_biological_payload(self) -> dict[str, object]:
        """Serializa atribuição para payload compatível com o shape SHACL biológico fechado."""
        return {
            "model_id": self.model_id,
            "model_class": self.model_class,
            "attributed_mechanism": self.attributed_mechanism,
            "growth_displacement_m": float(self.growth_displacement_m),
            "motility_displacement_m": float(self.motility_displacement_m),
            "total_displacement_m": float(self.total_displacement_m),
            "attribution_uncertainty_m": float(self.attribution_uncertainty_m),
            "receipt_sha256": self.receipt_sha256,
        }


@dataclass(frozen=True)
class MassSpringFrame:
    """Frame 2D sintético representando a densidade espacial de partículas massa-mola (RC-M08)."""

    time_step: int
    pixels: tuple[tuple[float, ...], ...]

    def __post_init__(self) -> None:
        if (
            isinstance(self.time_step, bool)
            or not isinstance(self.time_step, int)
            or self.time_step < 0
        ):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: time_step do frame sintético deve ser inteiro >= 0."
            )
        if not self.pixels or not self.pixels[0]:
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: frame sintético 2D não pode ser vazio.")
        width = len(self.pixels[0])
        for row in self.pixels:
            if len(row) != width:
                raise DiffPhysicsDiscoveryError(
                    "FAIL_CLOSED: frame sintético 2D deve ser retangular (todas as linhas com a mesma largura)."
                )
            for pixel in row:
                if (
                    isinstance(pixel, bool)
                    or not isinstance(pixel, (int, float))
                    or not math.isfinite(float(pixel))
                ):
                    raise DiffPhysicsDiscoveryError(
                        "FAIL_CLOSED: frame sintético 2D contém valor de pixel não finito ou inválido."
                    )

    @property
    def height(self) -> int:
        return len(self.pixels)

    @property
    def width(self) -> int:
        return len(self.pixels[0])


@dataclass(frozen=True)
class MassSpringTrajectorySpec:
    """Especificação auditável de sequência de frames sintéticos 2D massa-mola (RC-M08/RC-I02)."""

    frames: tuple[MassSpringFrame, ...]
    initial_positions: tuple[tuple[float, float], ...]
    initial_velocities: tuple[tuple[float, float], ...]
    masses: tuple[float, ...]
    dt: float
    damping: float = 0.05
    grid_min: float = -2.0
    grid_max: float = 2.0
    is_synthetic: bool = True

    def __post_init__(self) -> None:
        if not self.is_synthetic:
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: sequência de frames do backend diferenciável deve declarar is_synthetic=True (RC-I02/RC-T002)."
            )
        if len(self.frames) < 3:
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: sequência de frames sintéticos exige ao menos 3 frames para otimização de trajetória."
            )
        expected_h = self.frames[0].height
        expected_w = self.frames[0].width
        for expected_idx, frame in enumerate(self.frames):
            if not isinstance(frame, MassSpringFrame):
                raise DiffPhysicsDiscoveryError(
                    "FAIL_CLOSED: todos os frames devem ser instâncias de MassSpringFrame."
                )
            if frame.height != expected_h or frame.width != expected_w:
                raise DiffPhysicsDiscoveryError(
                    "FAIL_CLOSED: todos os frames da sequência devem possuir as mesmas dimensões (H, W)."
                )
            if frame.time_step != expected_idx:
                raise DiffPhysicsDiscoveryError(
                    f"FAIL_CLOSED: time_step fora de ordem sequencial (esperado {expected_idx}, obtido {frame.time_step})."
                )
        n_particles = len(self.initial_positions)
        if n_particles < 2:
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: sistema massa-mola 2D exige ao menos 2 partículas."
            )
        if len(self.initial_velocities) != n_particles or len(self.masses) != n_particles:
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: initial_positions, initial_velocities e masses devem ter o mesmo número de partículas."
            )
        for pair in (*self.initial_positions, *self.initial_velocities):
            if len(pair) != 2 or any(
                isinstance(coord, bool) or not math.isfinite(float(coord)) for coord in pair
            ):
                raise DiffPhysicsDiscoveryError(
                    "FAIL_CLOSED: posições e velocidades 2D devem conter pares finitos (x, y)."
                )
        for mass in self.masses:
            if isinstance(mass, bool) or not math.isfinite(float(mass)) or float(mass) <= 0.0:
                raise DiffPhysicsDiscoveryError(
                    "FAIL_CLOSED: todas as massas devem ser finitas e estritamente positivas."
                )
        if isinstance(self.dt, bool) or not math.isfinite(float(self.dt)) or float(self.dt) <= 0.0:
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: dt deve ser finito e estritamente positivo."
            )
        if (
            isinstance(self.damping, bool)
            or not math.isfinite(float(self.damping))
            or float(self.damping) < 0.0
        ):
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: damping deve ser finito e >= 0.")
        if (
            not math.isfinite(float(self.grid_min))
            or not math.isfinite(float(self.grid_max))
            or float(self.grid_min) >= float(self.grid_max)
        ):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: grid_min deve ser finito e estritamente menor que grid_max."
            )

    @property
    def num_particles(self) -> int:
        return len(self.initial_positions)

    @property
    def frame_shape(self) -> tuple[int, int]:
        return (self.frames[0].height, self.frames[0].width)


@dataclass(frozen=True)
class DiffPhysicsDiscoveryConfig:
    """Hiperparâmetros auditáveis de otimização diferenciável 2D massa-mola (RC-M08)."""

    steps: int = 200
    learning_rate: float = 0.08
    l1_sparsity: float = 1e-4
    connectivity_threshold: float = 1.0
    max_frame_mse: float = 1e-3
    initial_stiffness: float = 3.0
    initial_rest_length: float = 1.0
    initial_particle_radius: float = 0.22
    freeze_size: bool = False
    fail_on_non_convergence: bool = True
    seed: int = 42

    def __post_init__(self) -> None:
        if isinstance(self.steps, bool) or not isinstance(self.steps, int) or self.steps < 1:
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: steps deve ser inteiro >= 1.")
        if (
            isinstance(self.learning_rate, bool)
            or not math.isfinite(float(self.learning_rate))
            or float(self.learning_rate) <= 0.0
        ):
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: learning_rate deve ser finito e > 0.")
        if (
            isinstance(self.l1_sparsity, bool)
            or not math.isfinite(float(self.l1_sparsity))
            or float(self.l1_sparsity) < 0.0
        ):
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: l1_sparsity deve ser finito e >= 0.")
        if (
            isinstance(self.connectivity_threshold, bool)
            or not math.isfinite(float(self.connectivity_threshold))
            or float(self.connectivity_threshold) < 0.0
        ):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: connectivity_threshold deve ser finito e >= 0."
            )
        if (
            isinstance(self.max_frame_mse, bool)
            or not math.isfinite(float(self.max_frame_mse))
            or float(self.max_frame_mse) <= 0.0
        ):
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: max_frame_mse deve ser finito e > 0.")
        if (
            isinstance(self.initial_stiffness, bool)
            or not math.isfinite(float(self.initial_stiffness))
            or float(self.initial_stiffness) < 0.0
        ):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: initial_stiffness deve ser finito e >= 0."
            )
        if (
            isinstance(self.initial_rest_length, bool)
            or not math.isfinite(float(self.initial_rest_length))
            or float(self.initial_rest_length) <= 0.0
        ):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: initial_rest_length deve ser finito e > 0."
            )
        if (
            isinstance(self.initial_particle_radius, bool)
            or not math.isfinite(float(self.initial_particle_radius))
            or float(self.initial_particle_radius) <= 0.0
        ):
            raise DiffPhysicsDiscoveryError(
                "FAIL_CLOSED: initial_particle_radius deve ser finito e > 0."
            )
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise DiffPhysicsDiscoveryError("FAIL_CLOSED: seed deve ser inteiro válido.")


@dataclass(frozen=True)
class MassSpringSpringEstimate:
    """Estimativa de rigidez e conectividade para um par não-ordenado de partículas (i < j)."""

    particle_i: int
    particle_j: int
    stiffness: float
    connected: bool
    rest_length: float


@dataclass(frozen=True)
class DiffPhysicsDiscoveryResult:
    """Resultado auditável da descoberta diferenciável de rigidez/conectividade 2D massa-mola (RC-M08)."""

    backend: str
    converged: bool
    steps_executed: int
    initial_frame_mse: float
    final_frame_mse: float
    estimated_rest_length: float
    estimated_particle_radius: float
    freeze_size: bool
    size_grad_norm: float
    springs: tuple[MassSpringSpringEstimate, ...]
    stiffness_matrix: tuple[tuple[float, ...], ...]
    adjacency_matrix: tuple[tuple[bool, ...], ...]
    is_synthetic: bool
    epistemic_category: str
    reproducibility_metadata: ReproducibilityMetadata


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
    uses_approximation: bool = False
    declared_approximations: tuple[str, ...] = ()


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
    declared_approximations: tuple[str, ...] = ()


@dataclass(frozen=True)
class ReproducibilityMetadata:
    """Metadados obrigatórios de reprodutibilidade de execução (RC-I16/RC-T016)."""

    seed: int
    model_version: str
    parameters: tuple[tuple[str, float], ...]
    input_digest_sha256: str

    def __post_init__(self) -> None:
        if isinstance(self.seed, bool) or not isinstance(self.seed, int):
            raise MissingReproducibilityMetadataError(
                "FAIL_CLOSED: metadados de reprodução exigem 'seed' inteiro válido (RC-I16/RC-T016)."
            )
        if not isinstance(self.model_version, str) or not self.model_version.strip():
            raise MissingReproducibilityMetadataError(
                "FAIL_CLOSED: metadados de reprodução exigem 'model_version' não vazio (RC-I16/RC-T016)."
            )
        if not isinstance(self.parameters, tuple):
            raise MissingReproducibilityMetadataError(
                "FAIL_CLOSED: metadados de reprodução exigem 'parameters' como tupla imutável (RC-I16/RC-T016)."
            )
        for pname, pval in self.parameters:
            if not isinstance(pname, str) or not pname.strip() or not math.isfinite(float(pval)):
                raise MissingReproducibilityMetadataError(
                    f"FAIL_CLOSED: parâmetro inválido em metadados de reprodução: {pname!r}={pval!r} (RC-I16/RC-T016)."
                )
        if (
            not isinstance(self.input_digest_sha256, str)
            or self.input_digest_sha256 != self.input_digest_sha256.strip()
        ):
            raise MissingReproducibilityMetadataError(
                "FAIL_CLOSED: metadados de reprodução exigem 'input_digest_sha256' SHA-256 hex de 64 caracteres não-zero (RC-I16/RC-T016)."
            )
        digest = self.input_digest_sha256.lower()
        if not _HEX64_RE.fullmatch(digest) or all(ch == "0" for ch in digest):
            raise MissingReproducibilityMetadataError(
                "FAIL_CLOSED: metadados de reprodução exigem 'input_digest_sha256' SHA-256 hex de 64 caracteres não-zero (RC-I16/RC-T016)."
            )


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
    reproducibility_metadata: ReproducibilityMetadata | None = None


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
class DifferentiablePhysicsDiscoveryProtocol(Protocol):
    """Interface pública de descoberta física diferenciável e atribuição contrafactual (RC-M08)."""

    def freeze_size_intervention(
        self,
        model_spec: DifferentiablePhysicsModelSpec,
        probe: CounterfactualInterventionProbe | None,
    ) -> CounterfactualMechanismAttribution: ...

    def attribute_mechanism(
        self,
        model_spec: DifferentiablePhysicsModelSpec,
        probe: CounterfactualInterventionProbe | None,
    ) -> CounterfactualMechanismAttribution: ...

    def promote_causal_hypothesis(
        self,
        model_spec: DifferentiablePhysicsModelSpec,
        probe: CounterfactualInterventionProbe | None,
        *,
        hypothesis_generator: HypothesisGenerator | None = None,
    ) -> tuple[HypothesisSpec, CounterfactualMechanismAttribution]: ...


@runtime_checkable
class DiffPhysicsBackendProtocol(Protocol):
    """Interface pública para backends opcionais de física diferenciável 2D massa-mola (RC-M08)."""

    def is_available(self) -> bool: ...

    @property
    def backend_name(self) -> str: ...

    def render_synthetic_frames(
        self,
        *,
        initial_positions: Sequence[tuple[float, float]],
        initial_velocities: Sequence[tuple[float, float]],
        masses: Sequence[float],
        stiffness_matrix: Sequence[Sequence[float]],
        rest_length: float,
        particle_radius: float,
        num_frames: int,
        dt: float,
        damping: float = 0.05,
        frame_size: int = 16,
        grid_min: float = -2.0,
        grid_max: float = 2.0,
    ) -> MassSpringTrajectorySpec: ...

    def discover_mass_spring(
        self,
        spec: MassSpringTrajectorySpec,
        config: DiffPhysicsDiscoveryConfig | None = None,
    ) -> DiffPhysicsDiscoveryResult: ...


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
# RC-M05: Hypothesis Generator (RC-I07)
# =============================================================================


class HypothesisGenerator:
    """Gerador e registro auditável de hipóteses concorrentes falsificáveis (RC-M05)."""

    def __init__(self) -> None:
        self._hypotheses: dict[str, HypothesisSpec] = {}

    def register(self, spec: HypothesisSpec) -> HypothesisSpec:
        if not isinstance(spec, HypothesisSpec):
            raise NonFalsifiableHypothesisError("spec deve ser uma instância de HypothesisSpec.")
        if not spec.falsification_criteria or any(
            not c.strip() for c in spec.falsification_criteria
        ):
            raise NonFalsifiableHypothesisError(
                f"Hipótese '{spec.hypothesis_id}' sem falsification_criteria válido (RC-I07/RC-T007)."
            )
        if spec.hypothesis_id in self._hypotheses:
            raise NonFalsifiableHypothesisError(
                f"Hipótese duplicada '{spec.hypothesis_id}' não permitida no registro auditável."
            )
        self._hypotheses[spec.hypothesis_id] = spec
        return spec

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
        spec = HypothesisSpec(
            hypothesis_id=hypothesis_id,
            statement=statement,
            variables=tuple(variables),
            falsification_criteria=tuple(falsification_criteria),
            predicted_observable=predicted_observable,
            prior_rationale=prior_rationale,
            domain_bounds=tuple(domain_bounds),
        )
        return self.register(spec)

    def generate_competing(
        self,
        specs: Sequence[HypothesisSpec],
    ) -> tuple[HypothesisSpec, ...]:
        if not specs:
            raise NonFalsifiableHypothesisError(
                "É necessário fornecer ao menos uma hipótese falsificável."
            )
        # Valida todas antes de registrar qualquer uma (atomicidade fail-closed)
        seen_ids: set[str] = set()
        for spec in specs:
            if not isinstance(spec, HypothesisSpec):
                raise NonFalsifiableHypothesisError("Todas as entradas devem ser HypothesisSpec.")
            if spec.hypothesis_id in self._hypotheses or spec.hypothesis_id in seen_ids:
                raise NonFalsifiableHypothesisError(
                    f"Hipótese duplicada detectada no lote: '{spec.hypothesis_id}'."
                )
            seen_ids.add(spec.hypothesis_id)

        registered = tuple(self.register(spec) for spec in specs)
        return registered

    def list_hypotheses(self) -> tuple[HypothesisSpec, ...]:
        return tuple(self._hypotheses.values())

    def evaluate_competing(
        self,
        observations: Sequence[tuple[float, float]],
        evaluators: Mapping[str, Callable[[float], float]],
        *,
        tolerance: float = 0.1,
    ) -> tuple[HypothesisEvaluation, ...]:
        if not observations:
            raise ValueError("observations não pode ser vazio.")
        if tolerance < 0.0 or not math.isfinite(tolerance):
            raise ValueError("tolerance deve ser finito e não negativo.")

        results: list[HypothesisEvaluation] = []
        for hypothesis_id, spec in self._hypotheses.items():
            if hypothesis_id not in evaluators:
                continue
            fn = evaluators[hypothesis_id]
            sq_errors: list[float] = []
            for x_val, y_obs in observations:
                y_pred = float(fn(float(x_val)))
                if not math.isfinite(y_pred):
                    raise ValueError(f"Avaliador da hipótese '{hypothesis_id}' gerou não finito.")
                sq_errors.append((y_pred - float(y_obs)) ** 2)
            rmse = math.sqrt(sum(sq_errors) / len(sq_errors))
            falsified = rmse > tolerance
            summary = (
                f"RMSE={rmse:.6g} {'>' if falsified else '<='} tolerância={tolerance:.6g}; "
                f"critérios={len(spec.falsification_criteria)}"
            )
            results.append(
                HypothesisEvaluation(
                    hypothesis_id=hypothesis_id,
                    falsified=falsified,
                    rmse=rmse,
                    evidence_summary=summary,
                )
            )
        results.sort(key=lambda item: (item.falsified, item.rmse, item.hypothesis_id))
        return tuple(results)


# =============================================================================
# RC-M07: Semantic & Causal Analyzer (RC-I03, RC-I15)
# =============================================================================


class CausalAnalyzer:
    """Analisador semântico e causal com verificação do critério backdoor (RC-M07)."""

    @staticmethod
    def _is_path_blocked(
        graph: CausalGraph,
        path: tuple[str, ...],
        adjustment_set: frozenset[str],
    ) -> bool:
        """Verifica se um caminho simples está d-separado (bloqueado) por adjustment_set."""
        if len(path) < 3:
            return False
        edges = graph.edges
        for idx in range(1, len(path) - 1):
            left = path[idx - 1]
            mid = path[idx]
            right = path[idx + 1]
            is_collider = (left, mid) in edges and (right, mid) in edges
            if is_collider:
                # Colisor bloqueia o caminho sse nem o nó nem seus descendentes estiverem em Z
                mid_and_desc = graph.descendants(mid) | {mid}
                if adjustment_set.isdisjoint(mid_and_desc):
                    return True
            else:
                # Cadeia ou garfo bloqueia o caminho sse mid estiver em Z
                if mid in adjustment_set:
                    return True
        return False

    @staticmethod
    def detect_collider_bias(
        graph: CausalGraph,
        treatment: str,
        outcome: str,
        adjustment_set: frozenset[str],
        *,
        open_paths: Sequence[tuple[str, ...]] | None = None,
    ) -> tuple[str, ...]:
        """Retorna colisores em caminhos backdoor abertos pelo condicionamento (M-bias)."""
        if not adjustment_set:
            return ()
        paths = (
            tuple(open_paths)
            if open_paths is not None
            else tuple(
                path
                for path in graph.backdoor_paths(treatment, outcome)
                if not CausalAnalyzer._is_path_blocked(graph, path, adjustment_set)
            )
        )
        edges = graph.edges
        opened_colliders: list[str] = []
        for path in paths:
            if len(path) < 3:
                continue
            for idx in range(1, len(path) - 1):
                left, mid, right = path[idx - 1], path[idx], path[idx + 1]
                if (left, mid) in edges and (right, mid) in edges:
                    mid_and_desc = graph.descendants(mid) | {mid}
                    if not adjustment_set.isdisjoint(mid_and_desc):
                        opened_colliders.append(mid)
        return tuple(dict.fromkeys(opened_colliders))

    def analyze(self, graph: CausalGraph, query: CausalQuery) -> CausalAnalysisResult:
        treatment = query.treatment
        outcome = query.outcome
        if treatment not in graph.nodes or outcome not in graph.nodes:
            raise CausalConflationError(
                f"Nós da consulta ({treatment!r}, {outcome!r}) devem existir no grafo causal."
            )
        if treatment == outcome:
            raise CausalConflationError("treatment e outcome devem ser nós distintos.")

        unknown_adj = query.adjustment_set - graph.nodes
        if unknown_adj:
            raise CausalConflationError(
                f"adjustment_set contém nós inexistentes no grafo: {sorted(unknown_adj)}."
            )

        backdoor_paths = graph.backdoor_paths(treatment, outcome)
        open_paths = tuple(
            path
            for path in backdoor_paths
            if not self._is_path_blocked(graph, path, query.adjustment_set)
        )

        if query.kind is CausalQueryKind.OBSERVATIONAL:
            cond_vars = [treatment, *sorted(query.adjustment_set)]
            estimand = f"P({outcome}|{','.join(cond_vars)})"
            rationale = (
                "Consulta observacional P(Y|X) aceita sem alegação causal intervencionista."
                if not open_paths
                else (
                    "Consulta observacional P(Y|X) registrada com "
                    f"{len(open_paths)} caminho(s) backdoor aberto(s); "
                    "não equivalente a P(Y|do(X))."
                )
            )
            return CausalAnalysisResult(
                query=query,
                identifiable=True,
                valid_adjustment_set=query.adjustment_set,
                open_backdoor_paths=open_paths,
                estimand=estimand,
                rationale=rationale,
            )

        # Consulta INTERVENTIONAL: P(Y|do(X)) — aplica critério backdoor estrito fail-closed
        if treatment in query.adjustment_set or outcome in query.adjustment_set:
            raise CausalConflationError(
                "Conjunto de ajuste inválido: treatment e outcome não podem integrar adjustment_set."
            )

        descendants_of_x = graph.descendants(treatment)
        forbidden_descendants = query.adjustment_set & descendants_of_x
        if forbidden_descendants:
            raise CausalConflationError(
                "Conjunto de ajuste viola critério backdoor por conter descendente(s) "
                f"de '{treatment}': {sorted(forbidden_descendants)}."
            )

        if open_paths:
            opened_colliders = self.detect_collider_bias(
                graph,
                treatment,
                outcome,
                query.adjustment_set,
                open_paths=open_paths,
            )
            formatted_paths = "; ".join(" - ".join(p) for p in open_paths)
            if opened_colliders:
                raise CausalConflationError(
                    f"Conflação causal bloqueada fail-closed (collider_bias, RC-M07): "
                    f"condicionar em colisor(es) {list(opened_colliders)} abriu caminho(s) "
                    f"backdoor espúrio(s) entre {treatment} e {outcome}: {formatted_paths}."
                )
            raise CausalConflationError(
                f"Conflação causal bloqueada fail-closed (RC-M07): P({outcome}|{treatment}) "
                f"não identifica P({outcome}|do({treatment})) devido a caminho(s) backdoor "
                f"aberto(s): {formatted_paths}."
            )

        if query.adjustment_set:
            adj_str = ",".join(sorted(query.adjustment_set))
            estimand = (
                f"P({outcome}|do({treatment})) = "
                f"sum_{{{adj_str}}} P({outcome}|{treatment},{adj_str})P({adj_str})"
            )
            rationale = (
                f"Efeito intervencionista identificável pelo critério backdoor "
                f"ajustando por {{{adj_str}}}."
            )
        else:
            estimand = f"P({outcome}|do({treatment})) = P({outcome}|{treatment})"
            rationale = (
                "Nenhum caminho backdoor aberto; efeito intervencionista identificável "
                "sem ajuste adicional."
            )

        return CausalAnalysisResult(
            query=query,
            identifiable=True,
            valid_adjustment_set=query.adjustment_set,
            open_backdoor_paths=(),
            estimand=estimand,
            rationale=rationale,
        )

    def assert_interventional_identifiable(
        self,
        graph: CausalGraph,
        treatment: str,
        outcome: str,
        *,
        adjustment_set: frozenset[str] = frozenset(),
    ) -> CausalAnalysisResult:
        query = CausalQuery(
            treatment=treatment,
            outcome=outcome,
            kind=CausalQueryKind.INTERVENTIONAL,
            adjustment_set=adjustment_set,
        )
        return self.analyze(graph, query)

    def find_minimal_backdoor_sets(
        self,
        graph: CausalGraph,
        treatment: str,
        outcome: str,
    ) -> tuple[frozenset[str], ...]:
        if treatment not in graph.nodes or outcome not in graph.nodes or treatment == outcome:
            raise CausalConflationError("treatment e outcome inválidos para busca backdoor.")
        forbidden = graph.descendants(treatment) | {treatment, outcome}
        candidates = sorted(graph.nodes - forbidden)
        backdoor_paths = graph.backdoor_paths(treatment, outcome)

        minimal_sets: list[frozenset[str]] = []
        for size in range(len(candidates) + 1):
            for combo in itertools.combinations(candidates, size):
                z_set = frozenset(combo)
                if any(existing < z_set for existing in minimal_sets):
                    continue
                if all(self._is_path_blocked(graph, path, z_set) for path in backdoor_paths):
                    minimal_sets.append(z_set)
        return tuple(minimal_sets)


# =============================================================================
# RC-M08: Model Discovery & Optimization (RC-I06, RC-I14)
# =============================================================================


class PySRAdapter:
    """Adaptador opcional lazy para PySR com fallback determinístico em stdlib (RC-M08)."""

    def __init__(self, *, prefer_pysr: bool = True) -> None:
        self._prefer_pysr = prefer_pysr

    def is_available(self) -> bool:
        return importlib.util.find_spec("pysr") is not None

    @property
    def backend_name(self) -> str:
        if self._prefer_pysr and self.is_available():
            return "pysr"
        return "deterministic_symbolic"

    def discover_candidates(
        self,
        dataset: Sequence[tuple[float, float]],
    ) -> tuple[CandidateModel, ...]:
        if self.backend_name != "pysr":
            return ()
        # Importação lazy apenas quando pysr está efetivamente instalado e habilitado
        import pysr  # type: ignore[import-not-found]

        xs = [[float(x)] for x, _ in dataset]
        ys = [float(y) for _, y in dataset]
        regressor = pysr.PySRRegressor(
            niterations=5,
            binary_operators=["+", "-", "*", "/"],
            progress=False,
            verbosity=0,
            random_state=42,
            deterministic=True,
            parallelism="serial",
        )
        regressor.fit(xs, ys)
        candidates: list[CandidateModel] = []
        equations = getattr(regressor, "equations_", None)
        if equations is not None:
            for idx, row in equations.iterrows():
                expr = str(row["equation"]).replace("x0", "x")
                loss = float(row["loss"])
                complexity = int(row["complexity"])
                candidates.append(
                    CandidateModel(
                        model_id=f"pysr_{idx}",
                        family="pysr",
                        expression=expr,
                        parameters=(),
                        mse=loss,
                        complexity=complexity,
                        backend="pysr",
                    )
                )
        return tuple(candidates)


class SymbolicModelDiscovery:
    """Motor de descoberta simbólica determinística com fronteira de Pareto (RC-M08)."""

    def __init__(self, *, pysr_adapter: PySRAdapter | None = None) -> None:
        self._pysr_adapter = pysr_adapter if pysr_adapter is not None else PySRAdapter()

    @staticmethod
    def _validate_dataset(
        dataset: Sequence[tuple[float, float]],
    ) -> tuple[list[float], list[float]]:
        if len(dataset) < 2:
            raise ValueError("dataset deve conter pelo menos 2 pares (x, y).")
        xs: list[float] = []
        ys: list[float] = []
        for x_val, y_val in dataset:
            xf = float(x_val)
            yf = float(y_val)
            if not math.isfinite(xf) or not math.isfinite(yf):
                raise ValueError("dataset contém valores não finitos.")
            xs.append(xf)
            ys.append(yf)
        return xs, ys

    @staticmethod
    def _compute_mse(xs: Sequence[float], ys: Sequence[float], expression: str) -> float:
        errors = [
            (_evaluate_expression(expression, {"x": x}) - y) ** 2
            for x, y in zip(xs, ys, strict=True)
        ]
        return sum(errors) / len(errors)

    @staticmethod
    def _build_poly_expression(terms: Sequence[tuple[float, str]]) -> tuple[str, int]:
        """Formata expressão polinomial canônica e retorna (expressão, complexidade)."""
        parts: list[str] = []
        complexity = 0
        for coeff, basis in terms:
            if abs(coeff) < 1e-9:
                continue
            c_str = _format_coeff(abs(coeff))
            sign = "-" if coeff < 0 else "+"
            if basis == "1":
                term_text = c_str
                term_cost = 1
            elif basis == "x":
                term_text = f"{c_str} * x"
                term_cost = 2
            elif basis == "x**2":
                term_text = f"{c_str} * x**2"
                term_cost = 3
            elif basis == "x**3":
                term_text = f"{c_str} * x**3"
                term_cost = 4
            elif basis == "1/x":
                term_text = f"{c_str} / x"
                term_cost = 3
            else:
                term_text = f"{c_str} * {basis}"
                term_cost = 3

            if not parts:
                parts.append(f"-{term_text}" if sign == "-" else term_text)
                complexity += term_cost
            else:
                parts.append(f"{sign} {term_text}")
                complexity += term_cost + 1

        if not parts:
            return "0.0", 1
        return " ".join(parts), complexity

    @staticmethod
    def _compute_pareto_frontier(
        candidates: Sequence[CandidateModel],
    ) -> tuple[CandidateModel, ...]:
        """Seleciona fronteira de Pareto não-dominada (minimiza complexity e mse)."""
        ordered = sorted(candidates, key=lambda c: (c.complexity, c.mse, c.model_id))
        frontier: list[CandidateModel] = []
        best_mse_so_far = math.inf
        eps = 1e-12
        for candidate in ordered:
            if candidate.mse < best_mse_so_far - eps:
                frontier.append(candidate)
                best_mse_so_far = candidate.mse
        return tuple(frontier)

    def _fit_deterministic_candidates(
        self,
        xs: Sequence[float],
        ys: Sequence[float],
    ) -> list[CandidateModel]:
        candidates: list[CandidateModel] = []
        backend = "deterministic_symbolic"

        # 1. Constante: y = c0
        mean_y = sum(ys) / len(ys)
        expr_const = _format_coeff(mean_y)
        candidates.append(
            CandidateModel(
                model_id="cand_constant",
                family="constant",
                expression=expr_const,
                parameters=(("c0", mean_y),),
                mse=self._compute_mse(xs, ys, expr_const),
                complexity=1,
                backend=backend,
            )
        )

        # 2. Linear: y = a * x + b
        linear_coeffs = _fit_ols([[x, 1.0] for x in xs], ys)
        if linear_coeffs is not None:
            a_val, b_val = linear_coeffs
            expr_lin, comp_lin = self._build_poly_expression([(a_val, "x"), (b_val, "1")])
            candidates.append(
                CandidateModel(
                    model_id="cand_linear",
                    family="linear",
                    expression=expr_lin,
                    parameters=(("a", a_val), ("b", b_val)),
                    mse=self._compute_mse(xs, ys, expr_lin),
                    complexity=max(comp_lin, 2),
                    backend=backend,
                )
            )

        # 3. Quadrática pura: y = a * x**2 + c
        quad_pure_coeffs = _fit_ols([[x * x, 1.0] for x in xs], ys)
        if quad_pure_coeffs is not None:
            a_val, c_val = quad_pure_coeffs
            expr_qp, comp_qp = self._build_poly_expression([(a_val, "x**2"), (c_val, "1")])
            candidates.append(
                CandidateModel(
                    model_id="cand_quadratic_pure",
                    family="quadratic_pure",
                    expression=expr_qp,
                    parameters=(("a", a_val), ("c", c_val)),
                    mse=self._compute_mse(xs, ys, expr_qp),
                    complexity=max(comp_qp, 3),
                    backend=backend,
                )
            )

        # 4. Quadrática completa: y = a * x**2 + b * x + c
        quad_coeffs = _fit_ols([[x * x, x, 1.0] for x in xs], ys)
        if quad_coeffs is not None:
            a_val, b_val, c_val = quad_coeffs
            expr_q, comp_q = self._build_poly_expression(
                [(a_val, "x**2"), (b_val, "x"), (c_val, "1")]
            )
            candidates.append(
                CandidateModel(
                    model_id="cand_quadratic_full",
                    family="quadratic",
                    expression=expr_q,
                    parameters=(("a", a_val), ("b", b_val), ("c", c_val)),
                    mse=self._compute_mse(xs, ys, expr_q),
                    complexity=max(comp_q, 6),
                    backend=backend,
                )
            )

        # 5. Cúbica: y = a * x**3 + b * x**2 + c * x + d
        if len(xs) >= 4:
            cubic_coeffs = _fit_ols([[x**3, x * x, x, 1.0] for x in xs], ys)
            if cubic_coeffs is not None:
                a_val, b_val, c_val, d_val = cubic_coeffs
                expr_c, comp_c = self._build_poly_expression(
                    [(a_val, "x**3"), (b_val, "x**2"), (c_val, "x"), (d_val, "1")]
                )
                candidates.append(
                    CandidateModel(
                        model_id="cand_cubic",
                        family="cubic",
                        expression=expr_c,
                        parameters=(("a", a_val), ("b", b_val), ("c", c_val), ("d", d_val)),
                        mse=self._compute_mse(xs, ys, expr_c),
                        complexity=max(comp_c, 8),
                        backend=backend,
                    )
                )

        # 6. Razão inversa: y = a / x + b (quando x != 0)
        if all(abs(x) > 1e-12 for x in xs):
            inv_coeffs = _fit_ols([[1.0 / x, 1.0] for x in xs], ys)
            if inv_coeffs is not None:
                a_val, b_val = inv_coeffs
                expr_inv, comp_inv = self._build_poly_expression([(a_val, "1/x"), (b_val, "1")])
                candidates.append(
                    CandidateModel(
                        model_id="cand_inverse",
                        family="inverse",
                        expression=expr_inv,
                        parameters=(("a", a_val), ("b", b_val)),
                        mse=self._compute_mse(xs, ys, expr_inv),
                        complexity=max(comp_inv, 4),
                        backend=backend,
                    )
                )

        # 7. Lei de potência: y = a * x**p (quando x > 0 e y > 0)
        if all(x > 0.0 for x in xs) and all(y > 0.0 for y in ys):
            log_xs = [math.log(x) for x in xs]
            log_ys = [math.log(y) for y in ys]
            pow_coeffs = _fit_ols([[lx, 1.0] for lx in log_xs], log_ys)
            if pow_coeffs is not None:
                exponent, log_a = pow_coeffs
                a_val = math.exp(log_a)
                if math.isfinite(a_val) and math.isfinite(exponent):
                    expr_pow = f"{_format_coeff(a_val)} * x**{_format_coeff(exponent)}"
                    candidates.append(
                        CandidateModel(
                            model_id="cand_power_law",
                            family="power_law",
                            expression=expr_pow,
                            parameters=(("a", a_val), ("p", exponent)),
                            mse=self._compute_mse(xs, ys, expr_pow),
                            complexity=4,
                            backend=backend,
                        )
                    )

        return candidates

    def discover(self, dataset: Sequence[tuple[float, float]]) -> DiscoveryResult:
        xs, ys = self._validate_dataset(dataset)
        backend = self._pysr_adapter.backend_name
        candidates: list[CandidateModel] = []
        if backend == "pysr":
            candidates.extend(self._pysr_adapter.discover_candidates(dataset))
        candidates.extend(self._fit_deterministic_candidates(xs, ys))

        if not candidates:
            raise RealityCompilerError("Nenhuma candidata simbólica pôde ser ajustada.")

        frontier = self._compute_pareto_frontier(candidates)
        best_model = min(frontier, key=lambda c: (c.mse, c.complexity, c.model_id))
        return DiscoveryResult(
            backend=backend,
            all_candidates=tuple(candidates),
            pareto_frontier=frontier,
            best_model=best_model,
        )


class DifferentiablePhysicsDiscoveryEngine:
    """Motor stdlib-only de descoberta física diferenciável com atribuição contrafactual (RC-M08).

    Separa crescimento morfológico de motilidade ativa via intervenção contrafactual
    ``do(size=size_t0)`` (congelamento de tamanho) e bloqueia fail-closed modelos
    ``PIXEL_ONLY_PREDICTOR`` ou sem intervenção contrafactual explícita.
    """

    @staticmethod
    def _validate_mechanistic_contract(
        model_spec: DifferentiablePhysicsModelSpec,
        probe: CounterfactualInterventionProbe | None,
    ) -> tuple[dict[str, float], CounterfactualInterventionProbe]:
        if not isinstance(model_spec, DifferentiablePhysicsModelSpec):
            raise PixelOnlyMechanismAmbiguityError(
                "FAIL_CLOSED: model_spec deve ser uma instância de DifferentiablePhysicsModelSpec."
            )
        if model_spec.model_class == MODEL_CLASS_PIXEL_ONLY_PREDICTOR:
            raise PixelOnlyMechanismAmbiguityError(
                f"FAIL_CLOSED: modelo '{model_spec.model_id}' classificado como "
                f"{MODEL_CLASS_PIXEL_ONLY_PREDICTOR} é rejeitado para atribuição mecanística "
                "ou promoção de hipótese causal devido a ambiguidade de mecanismo em pixels (RC-M08)."
            )
        if model_spec.model_class != MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE:
            raise PixelOnlyMechanismAmbiguityError(
                f"FAIL_CLOSED: model_class {model_spec.model_class!r} não suportado para "
                f"atribuição mecanística; exigido {MODEL_CLASS_MECHANISTIC_DIFFERENTIABLE!r}."
            )
        if probe is None:
            raise PixelOnlyMechanismAmbiguityError(
                f"FAIL_CLOSED: modelo '{model_spec.model_id}' sem intervenção contrafactual "
                "explícita (do(size=const)) não pode emitir atribuição mecanística (RC-M08)."
            )
        if not isinstance(probe, CounterfactualInterventionProbe):
            raise PixelOnlyMechanismAmbiguityError(
                "FAIL_CLOSED: probe deve ser uma instância de CounterfactualInterventionProbe."
            )
        if probe.intervention_variable != "size":
            raise PixelOnlyMechanismAmbiguityError(
                f"FAIL_CLOSED: atribuição crescimento vs. motilidade exige intervenção "
                f"do(size=const); recebido do({probe.intervention_variable}={probe.frozen_value})."
            )

        params = model_spec.parameter_map()
        missing = sorted(REQUIRED_DIFFERENTIABLE_PARAMETERS - set(params.keys()))
        if missing:
            raise PixelOnlyMechanismAmbiguityError(
                f"FAIL_CLOSED: modelo '{model_spec.model_id}' omitiu parâmetros diferenciáveis "
                f"obrigatórios: {missing} (RC-M08)."
            )
        for req_name in sorted(REQUIRED_DIFFERENTIABLE_PARAMETERS):
            val = params[req_name]
            if not math.isfinite(val) or val <= 0.0:
                raise PixelOnlyMechanismAmbiguityError(
                    f"FAIL_CLOSED: parâmetro diferenciável '{req_name}' deve ser finito e > 0; "
                    f"recebido {val!r}."
                )
        return params, probe

    @staticmethod
    def _effective_mobility(
        mass: float,
        stiffness: float,
        size: float,
        connectivity: float,
        stiffness_coupling: float,
        connectivity_coupling: float,
    ) -> float:
        """Fator suave e diferenciável de mobilidade mecânica em (mass, stiffness, size, connectivity)."""
        eff_stiffness = stiffness * stiffness_coupling
        eff_connectivity = connectivity * connectivity_coupling
        denom = eff_stiffness * size + mass
        if denom <= 0.0 or not math.isfinite(denom):
            raise PixelOnlyMechanismAmbiguityError(
                "FAIL_CLOSED: denominador mecânico não positivo na dinâmica diferenciável."
            )
        return (eff_connectivity * eff_stiffness * size) / denom

    @classmethod
    def _simulate_trajectory(
        cls,
        params: Mapping[str, float],
        *,
        growth_rate_m_s: float,
        motility_velocity_m_s: float,
        stiffness_coupling: float,
        connectivity_coupling: float,
        duration_s: float,
        steps: int,
        frozen_size_m: float | None = None,
    ) -> tuple[float, ...]:
        """Integra deterministicamente a posição da frente/centroide em trajetória livre ou do(size=const)."""
        dt = duration_s / float(steps)
        mass = params["mass"]
        stiffness = params["stiffness"]
        size_t0 = params["size"]
        connectivity = params["connectivity"]

        positions: list[float] = [0.0]
        pos = 0.0
        for step_idx in range(steps):
            t_cur = step_idx * dt
            if frozen_size_m is not None:
                size_cur = frozen_size_m
                growth_step = 0.0
            else:
                size_cur = size_t0 + growth_rate_m_s * t_cur
                growth_step = growth_rate_m_s * dt
            mobility = cls._effective_mobility(
                mass=mass,
                stiffness=stiffness,
                size=size_cur,
                connectivity=connectivity,
                stiffness_coupling=stiffness_coupling,
                connectivity_coupling=connectivity_coupling,
            )
            motility_step = motility_velocity_m_s * mobility * dt
            pos += motility_step + growth_step
            positions.append(round(pos, 12))
        return tuple(positions)

    def freeze_size_intervention(
        self,
        model_spec: DifferentiablePhysicsModelSpec,
        probe: CounterfactualInterventionProbe | None,
    ) -> CounterfactualMechanismAttribution:
        """Executa intervenção contrafactual do(size=frozen_value) isolando growth vs. motility."""
        params, resolved_probe = self._validate_mechanistic_contract(model_spec, probe)

        free_traj = self._simulate_trajectory(
            params,
            growth_rate_m_s=float(model_spec.growth_rate_m_s),
            motility_velocity_m_s=float(model_spec.motility_velocity_m_s),
            stiffness_coupling=float(model_spec.stiffness_coupling),
            connectivity_coupling=float(model_spec.connectivity_coupling),
            duration_s=float(resolved_probe.duration_s),
            steps=resolved_probe.steps,
            frozen_size_m=None,
        )
        frozen_traj = self._simulate_trajectory(
            params,
            growth_rate_m_s=float(model_spec.growth_rate_m_s),
            motility_velocity_m_s=float(model_spec.motility_velocity_m_s),
            stiffness_coupling=float(model_spec.stiffness_coupling),
            connectivity_coupling=float(model_spec.connectivity_coupling),
            duration_s=float(resolved_probe.duration_s),
            steps=resolved_probe.steps,
            frozen_size_m=float(resolved_probe.frozen_value),
        )

        total_disp = max(0.0, free_traj[-1] - free_traj[0])
        motility_disp = max(0.0, frozen_traj[-1] - frozen_traj[0])
        growth_disp = max(0.0, total_disp - motility_disp)

        if total_disp <= 1e-15:
            growth_fraction = 0.0
            motility_fraction = 0.0
            attributed = "MIXED"
        else:
            growth_fraction = min(1.0, max(0.0, growth_disp / total_disp))
            motility_fraction = min(1.0, max(0.0, motility_disp / total_disp))
            threshold = float(resolved_probe.dominant_threshold_ratio)
            if growth_fraction >= threshold:
                attributed = "GROWTH"
            elif motility_fraction >= threshold:
                attributed = "MOTILITY"
            else:
                attributed = "MIXED"

        # Sensibilidades diferenciáveis determinísticas por diferença finita central
        sensitivities: list[tuple[str, float]] = []
        for pname in ("mass", "stiffness", "size", "connectivity"):
            base_val = params[pname]
            eps = min(base_val * 0.1, 1e-6 * max(1.0, abs(base_val)))
            plus_params = dict(params)
            minus_params = dict(params)
            plus_params[pname] = base_val + eps
            minus_params[pname] = max(1e-12, base_val - eps)
            delta = plus_params[pname] - minus_params[pname]
            disp_plus = self._simulate_trajectory(
                plus_params,
                growth_rate_m_s=float(model_spec.growth_rate_m_s),
                motility_velocity_m_s=float(model_spec.motility_velocity_m_s),
                stiffness_coupling=float(model_spec.stiffness_coupling),
                connectivity_coupling=float(model_spec.connectivity_coupling),
                duration_s=float(resolved_probe.duration_s),
                steps=resolved_probe.steps,
                frozen_size_m=None,
            )[-1]
            disp_minus = self._simulate_trajectory(
                minus_params,
                growth_rate_m_s=float(model_spec.growth_rate_m_s),
                motility_velocity_m_s=float(model_spec.motility_velocity_m_s),
                stiffness_coupling=float(model_spec.stiffness_coupling),
                connectivity_coupling=float(model_spec.connectivity_coupling),
                duration_s=float(resolved_probe.duration_s),
                steps=resolved_probe.steps,
                frozen_size_m=None,
            )[-1]
            grad = (disp_plus - disp_minus) / delta
            sensitivities.append((pname, round(grad, 12)))

        unc_map = model_spec.uncertainty_map()
        variance = 0.0
        for pname, grad in sensitivities:
            sigma_p = unc_map.get(pname, 0.0)
            variance += (grad * sigma_p) ** 2
        attribution_uncertainty = math.sqrt(variance) if variance > 0.0 else 0.0

        intervention_expr = (
            f"do({resolved_probe.intervention_variable}={resolved_probe.frozen_value:g})"
        )
        canonical_receipt_body = {
            "attributed_mechanism": attributed,
            "attribution_uncertainty_m": round(attribution_uncertainty, 12),
            "free_trajectory_positions_m": list(free_traj),
            "frozen_size_trajectory_positions_m": list(frozen_traj),
            "growth_displacement_m": round(growth_disp, 12),
            "growth_fraction": round(growth_fraction, 12),
            "intervention_expression": intervention_expr,
            "model_class": model_spec.model_class,
            "model_id": model_spec.model_id,
            "motility_displacement_m": round(motility_disp, 12),
            "motility_fraction": round(motility_fraction, 12),
            "parameter_sensitivities": [[k, v] for k, v in sensitivities],
            "probe_id": resolved_probe.probe_id,
            "specimen_type": model_spec.specimen_type,
            "total_displacement_m": round(total_disp, 12),
        }
        receipt_sha256 = _sha256_text(
            json.dumps(
                canonical_receipt_body,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
        )
        return CounterfactualMechanismAttribution(
            model_id=model_spec.model_id,
            model_class=model_spec.model_class,
            specimen_type=model_spec.specimen_type,
            intervention_expression=intervention_expr,
            free_trajectory_positions_m=free_traj,
            frozen_size_trajectory_positions_m=frozen_traj,
            total_displacement_m=round(total_disp, 12),
            motility_displacement_m=round(motility_disp, 12),
            growth_displacement_m=round(growth_disp, 12),
            growth_fraction=round(growth_fraction, 12),
            motility_fraction=round(motility_fraction, 12),
            attributed_mechanism=attributed,
            parameter_sensitivities=tuple(sensitivities),
            attribution_uncertainty_m=round(attribution_uncertainty, 12),
            receipt_sha256=receipt_sha256,
        )

    def attribute_mechanism(
        self,
        model_spec: DifferentiablePhysicsModelSpec,
        probe: CounterfactualInterventionProbe | None,
    ) -> CounterfactualMechanismAttribution:
        """Atribui mecanismo físico via intervenção contrafactual explícita (fail-closed)."""
        return self.freeze_size_intervention(model_spec, probe)

    def promote_causal_hypothesis(
        self,
        model_spec: DifferentiablePhysicsModelSpec,
        probe: CounterfactualInterventionProbe | None,
        *,
        hypothesis_generator: HypothesisGenerator | None = None,
    ) -> tuple[HypothesisSpec, CounterfactualMechanismAttribution]:
        """Promove hipótese causal falsificável somente após atribuição contrafactual verificada."""
        attribution = self.attribute_mechanism(model_spec, probe)
        spec = HypothesisSpec(
            hypothesis_id=f"causal-{model_spec.model_id}-{attribution.receipt_sha256[:12]}",
            statement=(
                f"Espécime '{model_spec.specimen_type}' sob {attribution.intervention_expression} "
                f"atribuído ao mecanismo {attribution.attributed_mechanism} "
                f"(recibo={attribution.receipt_sha256[:16]})"
            ),
            variables=("mass", "stiffness", "size", "connectivity", "displacement_m"),
            falsification_criteria=model_spec.falsification_criteria,
            predicted_observable="displacement_m",
            prior_rationale=(
                f"Atribuição contrafactual diferenciável ({attribution.attributed_mechanism}; "
                f"growth={attribution.growth_fraction:.3f}, motility={attribution.motility_fraction:.3f})"
            ),
        )
        if hypothesis_generator is not None:
            hypothesis_generator.register(spec)
        return spec, attribution


# =============================================================================
# RC-M09: Verified Compilation Engine (RC-I06, RC-I14, RC-I16)
# =============================================================================


class VerifiedCompiler:
    """Compilador verificado com relatório VVUQ e recibos criptográficos (RC-M09)."""

    @staticmethod
    def _validate_model_spec(model_spec: ModelSpec, target: CompilationTarget) -> None:
        if not isinstance(model_spec.model_id, str) or not model_spec.model_id.strip():
            raise CompilationVerificationError("model_id deve ser não vazio.")
        if _contains_ascii_control_chars(model_spec.model_id):
            raise CompilationVerificationError(
                "model_id não pode conter caracteres de controle ASCII ou quebras de linha."
            )
        if not isinstance(model_spec.name, str) or not _IDENT_RE.fullmatch(model_spec.name):
            raise CompilationVerificationError(
                f"Nome de modelo inválido '{model_spec.name}': use identificador válido."
            )
        if not isinstance(model_spec.expression, str) or not model_spec.expression.strip():
            raise CompilationVerificationError("expression deve ser não vazia.")
        if _contains_ascii_control_chars(model_spec.expression):
            raise CompilationVerificationError(
                "expression não pode conter caracteres de controle ASCII ou quebras de linha."
            )
        if (
            not isinstance(model_spec.input_var, str)
            or not isinstance(model_spec.output_var, str)
            or not _IDENT_RE.fullmatch(model_spec.input_var)
            or not _IDENT_RE.fullmatch(model_spec.output_var)
        ):
            raise CompilationVerificationError("input_var e output_var devem ser identificadores.")
        if model_spec.input_var == model_spec.output_var:
            raise CompilationVerificationError("input_var e output_var devem ser distintos.")
        if not _is_finite_real_number(model_spec.domain_min) or not _is_finite_real_number(
            model_spec.domain_max
        ):
            raise CompilationVerificationError(
                "Limites de domínio devem ser numéricos reais finitos (bool proibido)."
            )
        if model_spec.domain_min >= model_spec.domain_max:
            raise CompilationVerificationError(
                "domain_min deve ser estritamente menor que domain_max."
            )
        if (
            not _is_finite_real_number(model_spec.max_verification_error)
            or model_spec.max_verification_error < 0.0
        ):
            raise CompilationVerificationError(
                "max_verification_error deve ser numérico real finito (bool proibido) e >= 0."
            )
        if not _is_finite_real_number(model_spec.min_validation_coverage) or not (
            0.0 <= model_spec.min_validation_coverage <= 1.0
        ):
            raise CompilationVerificationError(
                "min_validation_coverage deve ser numérico real finito (bool proibido) em [0.0, 1.0]."
            )
        if (
            not _is_finite_real_number(model_spec.uncertainty_band)
            or model_spec.uncertainty_band < 0.0
        ):
            raise CompilationVerificationError(
                "uncertainty_band deve ser numérico real finito (bool proibido) e >= 0."
            )
        if not _is_strict_int(model_spec.qubits) or model_spec.qubits < 0:
            raise CompilationVerificationError(
                "qubits deve ser inteiro estrito >= 0 (bool proibido)."
            )
        if (
            target in {CompilationTarget.OPENQASM_3, CompilationTarget.QIR}
            and model_spec.qubits < 1
        ):
            raise CompilationVerificationError("Alvos quânticos exigem qubits >= 1.")
        for pname, pval in model_spec.parameters:
            if (
                not isinstance(pname, str)
                or not _IDENT_RE.fullmatch(pname)
                or not _is_finite_real_number(pval)
            ):
                raise CompilationVerificationError(f"Parâmetro inválido: {pname!r}={pval!r}.")
        for x_ref, y_ref in model_spec.reference_samples:
            if not _is_finite_real_number(x_ref) or not _is_finite_real_number(y_ref):
                raise CompilationVerificationError(
                    "Amostra de referência deve conter valores numéricos reais finitos (bool proibido)."
                )
        if not isinstance(model_spec.uses_approximation, bool):
            raise CompilationVerificationError("uses_approximation deve ser booleano.")
        if any(
            not isinstance(item, str) or not item.strip() or _contains_ascii_control_chars(item)
            for item in model_spec.declared_approximations
        ):
            raise UndeclaredApproximationError(
                "FAIL_CLOSED: declared_approximations contém entrada vazia, inválida ou com "
                "caractere de controle ASCII (RC-I14/RC-T014)."
            )
        if model_spec.uses_approximation and not model_spec.declared_approximations:
            raise UndeclaredApproximationError(
                f"FAIL_CLOSED: compilação do modelo '{model_spec.model_id}' bloqueada por "
                "aproximação não declarada (uses_approximation=True sem declared_approximations, "
                "RC-I14/RC-T014)."
            )

    @staticmethod
    def _eval_model(model_spec: ModelSpec, x_val: float) -> float:
        env: dict[str, float] = {pname: float(pval) for pname, pval in model_spec.parameters}
        env[model_spec.input_var] = float(x_val)
        return _evaluate_expression(model_spec.expression, env)

    def _run_vvuq(self, model_spec: ModelSpec) -> VVUQReport:
        # 1. Verificação numérica em grade determinística dentro do domínio
        steps = 11
        span = model_spec.domain_max - model_spec.domain_min
        grid = [model_spec.domain_min + (span * i) / (steps - 1) for i in range(steps)]
        try:
            grid_vals = [self._eval_model(model_spec, x_val) for x_val in grid]
        except ValueError as exc:
            failed = VVUQReport(
                verification_error=math.inf,
                validation_coverage=0.0,
                uncertainty_band=model_spec.uncertainty_band,
                status=VVUQStatus.FAILED,
                details=f"Falha na avaliação numérica da expressão: {exc}",
            )
            raise CompilationVerificationError(failed.details, vvuq_report=failed) from exc

        if any(not math.isfinite(v) for v in grid_vals):
            failed = VVUQReport(
                verification_error=math.inf,
                validation_coverage=0.0,
                uncertainty_band=model_spec.uncertainty_band,
                status=VVUQStatus.FAILED,
                details="Modelo produziu valores não finitos na grade de verificação.",
            )
            raise CompilationVerificationError(failed.details, vvuq_report=failed)

        # 2. Validação frente a amostras de referência (quando fornecidas)
        if model_spec.reference_samples:
            sq_errors: list[float] = []
            covered = 0
            in_domain_total = 0
            bound = model_spec.max_verification_error + model_spec.uncertainty_band
            for x_ref, y_ref in model_spec.reference_samples:
                if not math.isfinite(x_ref) or not math.isfinite(y_ref):
                    failed = VVUQReport(
                        verification_error=math.inf,
                        validation_coverage=0.0,
                        uncertainty_band=model_spec.uncertainty_band,
                        status=VVUQStatus.FAILED,
                        details="Amostra de referência contém valores não finitos.",
                    )
                    raise CompilationVerificationError(failed.details, vvuq_report=failed)
                try:
                    y_pred = self._eval_model(model_spec, x_ref)
                except ValueError as exc:
                    failed = VVUQReport(
                        verification_error=math.inf,
                        validation_coverage=0.0,
                        uncertainty_band=model_spec.uncertainty_band,
                        status=VVUQStatus.FAILED,
                        details=f"Falha ao avaliar amostra de referência x={x_ref}: {exc}",
                    )
                    raise CompilationVerificationError(failed.details, vvuq_report=failed) from exc
                abs_err = abs(y_pred - y_ref)
                sq_errors.append(abs_err * abs_err)
                in_domain = model_spec.domain_min <= x_ref <= model_spec.domain_max
                if in_domain:
                    in_domain_total += 1
                    if abs_err <= bound:
                        covered += 1
            verification_error = math.sqrt(sum(sq_errors) / len(sq_errors))
            validation_coverage = (
                covered / len(model_spec.reference_samples) if in_domain_total > 0 else 0.0
            )
        else:
            verification_error = 0.0
            validation_coverage = 1.0

        within_error = verification_error <= model_spec.max_verification_error
        within_coverage = validation_coverage >= model_spec.min_validation_coverage
        if not within_error or not within_coverage:
            failed = VVUQReport(
                verification_error=verification_error,
                validation_coverage=validation_coverage,
                uncertainty_band=model_spec.uncertainty_band,
                status=VVUQStatus.FAILED,
                details=(
                    f"VVUQ fora de escopo: erro={verification_error:.6g} "
                    f"(limite={model_spec.max_verification_error:.6g}), "
                    f"cobertura={validation_coverage:.4f} "
                    f"(mínimo={model_spec.min_validation_coverage:.4f})."
                ),
            )
            raise CompilationVerificationError(failed.details, vvuq_report=failed)

        if verification_error > 1e-12 and not model_spec.declared_approximations:
            failed = VVUQReport(
                verification_error=verification_error,
                validation_coverage=validation_coverage,
                uncertainty_band=model_spec.uncertainty_band,
                status=VVUQStatus.FAILED,
                details=(
                    f"FAIL_CLOSED: aproximação não declarada detectada (erro={verification_error:.6g} > 0 "
                    "sem declared_approximations, RC-I14/RC-T014)."
                ),
            )
            raise UndeclaredApproximationError(failed.details, vvuq_report=failed)

        return VVUQReport(
            verification_error=verification_error,
            validation_coverage=validation_coverage,
            uncertainty_band=model_spec.uncertainty_band,
            status=VVUQStatus.VERIFIED_IN_SCOPE,
            details=(
                f"VVUQ verificado no escopo [{model_spec.domain_min}, {model_spec.domain_max}]: "
                f"erro={verification_error:.6g}, cobertura={validation_coverage:.4f}, "
                f"banda_incerteza=+/-{model_spec.uncertainty_band:.6g}."
            ),
        )

    @staticmethod
    def _canonical_source_digest(model_spec: ModelSpec) -> str:
        canonical = json.dumps(
            {
                "model_id": model_spec.model_id,
                "name": model_spec.name,
                "expression": model_spec.expression,
                "input_var": model_spec.input_var,
                "output_var": model_spec.output_var,
                "parameters": [[k, v] for k, v in model_spec.parameters],
                "domain_min": model_spec.domain_min,
                "domain_max": model_spec.domain_max,
                "reference_samples": [[x, y] for x, y in model_spec.reference_samples],
                "max_verification_error": model_spec.max_verification_error,
                "min_validation_coverage": model_spec.min_validation_coverage,
                "uncertainty_band": model_spec.uncertainty_band,
                "qubits": model_spec.qubits,
                "uses_approximation": bool(model_spec.uses_approximation),
                "declared_approximations": list(model_spec.declared_approximations),
            },
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
        return _sha256_text(canonical)

    def _emit_fmi_3_0_2(self, model_spec: ModelSpec, source_digest: str) -> tuple[str, str]:
        root = ET.Element(
            "fmiModelDescription",
            attrib={
                "fmiVersion": "3.0",
                "modelName": model_spec.name,
                "instantiationToken": source_digest[:32],
                "description": f"Reality Compiler FMI 3.0.2 artifact for {model_spec.model_id}",
            },
        )
        ET.SubElement(
            root,
            "CoSimulation",
            attrib={
                "modelIdentifier": model_spec.name,
                "canHandleVariableCommunicationStepSize": "true",
            },
        )
        mv = ET.SubElement(root, "ModelVariables")
        ET.SubElement(
            mv,
            "Float64",
            attrib={
                "name": model_spec.input_var,
                "valueReference": "1",
                "causality": "input",
                "variability": "continuous",
                "start": str(model_spec.domain_min),
            },
        )
        ET.SubElement(
            mv,
            "Float64",
            attrib={
                "name": model_spec.output_var,
                "valueReference": "2",
                "causality": "output",
                "variability": "continuous",
            },
        )
        for idx, (pname, pval) in enumerate(model_spec.parameters, start=3):
            ET.SubElement(
                mv,
                "Float64",
                attrib={
                    "name": pname,
                    "valueReference": str(idx),
                    "causality": "parameter",
                    "variability": "fixed",
                    "start": str(pval),
                },
            )
        ms = ET.SubElement(root, "ModelStructure")
        ET.SubElement(ms, "Output", attrib={"valueReference": "2"})
        xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        payload = xml_bytes.decode("utf-8")
        # Valida integridade estrutural XML antes de retornar
        ET.fromstring(payload)
        return "modelDescription.xml", payload

    def _emit_sed_ml(self, model_spec: ModelSpec) -> tuple[str, str]:
        ns = "http://sed-ml.org/sed-ml/level1/version4"
        root = ET.Element("sedML", attrib={"xmlns": ns, "level": "1", "version": "4"})
        models = ET.SubElement(root, "listOfModels")
        ET.SubElement(
            models,
            "model",
            attrib={
                "id": model_spec.model_id,
                "name": model_spec.name,
                "language": "urn:sedml:language:modelica",
                "source": f"{model_spec.name}.mo",
            },
        )
        sims = ET.SubElement(root, "listOfSimulations")
        ET.SubElement(
            sims,
            "uniformTimeCourse",
            attrib={
                "id": "sim_1",
                "initialTime": str(model_spec.domain_min),
                "outputStartTime": str(model_spec.domain_min),
                "outputEndTime": str(model_spec.domain_max),
                "numberOfSteps": "100",
            },
        )
        tasks = ET.SubElement(root, "listOfTasks")
        ET.SubElement(
            tasks,
            "task",
            attrib={
                "id": "task_1",
                "modelReference": model_spec.model_id,
                "simulationReference": "sim_1",
            },
        )
        dgs = ET.SubElement(root, "listOfDataGenerators")
        dg = ET.SubElement(dgs, "dataGenerator", attrib={"id": f"dg_{model_spec.output_var}"})
        lv = ET.SubElement(dg, "listOfVariables")
        ET.SubElement(
            lv,
            "variable",
            attrib={
                "id": model_spec.output_var,
                "taskReference": "task_1",
                "target": model_spec.output_var,
            },
        )
        outputs = ET.SubElement(root, "listOfOutputs")
        report = ET.SubElement(outputs, "report", attrib={"id": "report_1"})
        lds = ET.SubElement(report, "listOfDataSets")
        ET.SubElement(
            lds,
            "dataSet",
            attrib={
                "id": f"ds_{model_spec.output_var}",
                "label": model_spec.output_var,
                "dataReference": f"dg_{model_spec.output_var}",
            },
        )
        xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)
        payload = xml_bytes.decode("utf-8")
        ET.fromstring(payload)
        return "simulation.sedml", payload

    def _emit_modelica(self, model_spec: ModelSpec) -> tuple[str, str]:
        modelica_expr = model_spec.expression.replace("**", "^")
        lines = [f"model {model_spec.name}"]
        for pname, pval in model_spec.parameters:
            lines.append(f"  parameter Real {pname} = {pval};")
        lines.append(f"  input Real {model_spec.input_var};")
        lines.append(f"  output Real {model_spec.output_var};")
        lines.append("equation")
        lines.append(f"  {model_spec.output_var} = {modelica_expr};")
        lines.append(f"end {model_spec.name};")
        return f"{model_spec.name}.mo", "\n".join(lines) + "\n"

    def _emit_openqasm_3(self, model_spec: ModelSpec) -> tuple[str, str]:
        midpoint = (model_spec.domain_min + model_spec.domain_max) / 2.0
        angle = self._eval_model(model_spec, midpoint)
        lines = [
            "OPENQASM 3.0;",
            'include "stdgates.inc";',
            f"// Modelo verificado: {model_spec.model_id} ({model_spec.output_var} = {model_spec.expression})",
            f"qubit[{model_spec.qubits}] q;",
            f"bit[{model_spec.qubits}] c;",
            f"ry({angle:.6f}) q[0];",
        ]
        if model_spec.qubits >= 2:
            lines.append("cx q[0], q[1];")
        lines.append("c = measure q;")
        return f"{model_spec.name}.qasm", "\n".join(lines) + "\n"

    def _emit_qir(self, model_spec: ModelSpec) -> tuple[str, str]:
        midpoint = (model_spec.domain_min + model_spec.domain_max) / 2.0
        angle = self._eval_model(model_spec, midpoint)
        lines = [
            f"; ModuleID = '{model_spec.name}'",
            "%Qubit = type opaque",
            "declare void @__quantum__qis__ry__body(double, %Qubit*)",
            f"define void @{model_spec.name}() {{",
            "entry:",
            f"  call void @__quantum__qis__ry__body(double {angle:.6f}, %Qubit* null)",
            "  ret void",
            "}",
        ]
        return f"{model_spec.name}.ll", "\n".join(lines) + "\n"

    def compile(
        self,
        model_spec: ModelSpec,
        target: CompilationTarget,
    ) -> CompiledArtifact:
        self._validate_model_spec(model_spec, target)
        vvuq_report = self._run_vvuq(model_spec)
        source_digest = self._canonical_source_digest(model_spec)

        if target is CompilationTarget.FMI_3_0_2:
            filename, payload = self._emit_fmi_3_0_2(model_spec, source_digest)
        elif target is CompilationTarget.SED_ML:
            filename, payload = self._emit_sed_ml(model_spec)
        elif target is CompilationTarget.MODELICA:
            filename, payload = self._emit_modelica(model_spec)
        elif target is CompilationTarget.OPENQASM_3:
            filename, payload = self._emit_openqasm_3(model_spec)
        elif target is CompilationTarget.QIR:
            filename, payload = self._emit_qir(model_spec)
        else:
            raise CompilationVerificationError(f"Alvo de compilação não suportado: {target!r}")

        artifact_digest = _sha256_text(payload)
        receipt = TransformationReceipt(
            model_id=model_spec.model_id,
            target=target,
            source_digest_sha256=source_digest,
            artifact_digest_sha256=artifact_digest,
            vvuq_report=vvuq_report,
            compiled_at_utc=_utc_now_iso(),
            declared_approximations=model_spec.declared_approximations,
        )
        return CompiledArtifact(
            target=target,
            filename=filename,
            payload=payload,
            receipt=receipt,
        )


# =============================================================================
# RC-M10: Execution & Experiment Engine (RC-I11, RC-AC20)
# =============================================================================


class ExecutionEngine:
    """Motor de simulação sintética e execução física controlada por ActionGate (RC-M10)."""

    ACTION_GATE_ROLE: str = (
        "ActionGate autoriza ou rejeita segurança operacional sem arbitrar verdade científica."
    )

    AUTHORIZATION_SIGNATURE_DOMAIN: str = "arkhe.rc.action_gate_auth.v1"

    def __init__(self, *, signing_secret: str | None = None) -> None:
        self._signing_secret = signing_secret

    @staticmethod
    def compute_authorization_signature(
        *,
        token_id: str,
        scope: str,
        expires_at_utc: str,
        approved_by: str,
        signing_secret: str | None = None,
    ) -> str:
        """Gera assinatura SHA-256 (ou HMAC-SHA256) determinística para ActionGateAuthorization."""
        for field_name, value in (
            ("token_id", token_id),
            ("scope", scope),
            ("expires_at_utc", expires_at_utc),
            ("approved_by", approved_by),
        ):
            if not isinstance(value, str) or _contains_ascii_control_chars(value):
                raise UnauthorizedPhysicalExecutionError(
                    f"ActionGateAuthorization inválido: campo '{field_name}' deve ser string "
                    "sem caracteres de controle ASCII."
                )
        canonical = json.dumps(
            [
                ExecutionEngine.AUTHORIZATION_SIGNATURE_DOMAIN,
                token_id,
                scope,
                expires_at_utc,
                approved_by,
            ],
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        if signing_secret is not None:
            return hmac.new(signing_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
        return hashlib.sha256(canonical).hexdigest()

    def verify_authorization(
        self,
        authorization: ActionGateAuthorization | None,
        required_scope: str,
        *,
        now_utc: datetime | None = None,
    ) -> None:
        if authorization is None:
            raise UnauthorizedPhysicalExecutionError(
                "Execução física bloqueada fail-closed: ActionGateAuthorization ausente (RC-AC20)."
            )
        if (
            not isinstance(required_scope, str)
            or not required_scope.strip()
            or required_scope != required_scope.strip()
            or _contains_ascii_control_chars(required_scope)
        ):
            raise UnauthorizedPhysicalExecutionError(
                "Execução física bloqueada fail-closed: required_scope não informado ou inválido."
            )
        for field_name in (
            "token_id",
            "scope",
            "expires_at_utc",
            "signature_sha256",
            "approved_by",
        ):
            val = getattr(authorization, field_name, "")
            if not isinstance(val, str) or not val.strip() or _contains_ascii_control_chars(val):
                raise UnauthorizedPhysicalExecutionError(
                    f"ActionGateAuthorization inválido: campo obrigatório '{field_name}' vazio "
                    "ou com caracteres de controle ASCII."
                )

        if authorization.scope != authorization.scope.strip():
            raise UnauthorizedPhysicalExecutionError(
                "ActionGateAuthorization inválido: campo 'scope' não pode conter espaços nas bordas."
            )

        if authorization.signature_sha256 != authorization.signature_sha256.strip():
            raise UnauthorizedPhysicalExecutionError(
                "ActionGateAuthorization inválido: signature_sha256 deve ser SHA-256 hex de 64 caracteres."
            )
        sig = authorization.signature_sha256.lower()
        if not _HEX64_RE.fullmatch(sig):
            raise UnauthorizedPhysicalExecutionError(
                "ActionGateAuthorization inválido: signature_sha256 deve ser SHA-256 hex de 64 caracteres."
            )

        if self._signing_secret is not None:
            expected_sig = self.compute_authorization_signature(
                token_id=authorization.token_id,
                scope=authorization.scope,
                expires_at_utc=authorization.expires_at_utc,
                approved_by=authorization.approved_by,
                signing_secret=self._signing_secret,
            )
            if not hmac.compare_digest(sig, expected_sig):
                raise UnauthorizedPhysicalExecutionError(
                    "ActionGateAuthorization inválido: assinatura criptográfica rejeitada."
                )

        try:
            expires_at = _parse_utc_iso(authorization.expires_at_utc)
        except ValueError as exc:
            raise UnauthorizedPhysicalExecutionError(
                f"ActionGateAuthorization com expires_at_utc inválido: {exc}"
            ) from exc

        current_time = now_utc.astimezone(UTC) if now_utc is not None else datetime.now(UTC)
        if expires_at <= current_time:
            raise UnauthorizedPhysicalExecutionError(
                "Execução física bloqueada fail-closed: ActionGateAuthorization expirado."
            )

        if authorization.scope != required_scope:
            raise UnauthorizedPhysicalExecutionError(
                "Execução física bloqueada fail-closed: escopo autorizado "
                f"'{authorization.scope}' incompatível com '{required_scope}'."
            )

    @staticmethod
    def _eval_model(model_spec: ModelSpec, x_val: float) -> float:
        env: dict[str, float] = {pname: float(pval) for pname, pval in model_spec.parameters}
        env[model_spec.input_var] = float(x_val)
        return _evaluate_expression(model_spec.expression, env)

    @staticmethod
    def validate_reproducibility_metadata(
        metadata: ReproducibilityMetadata | None,
    ) -> ReproducibilityMetadata:
        """Valida metadados obrigatórios de reprodutibilidade (RC-I16/RC-T016)."""
        if metadata is None or not isinstance(metadata, ReproducibilityMetadata):
            raise MissingReproducibilityMetadataError(
                "FAIL_CLOSED: execução/recibo rejeitado por ausência de ReproducibilityMetadata "
                "(seed, model_version, parameters, input_digest_sha256, RC-I16/RC-T016)."
            )
        return metadata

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
        reproducibility_metadata: ReproducibilityMetadata | None = None,
        require_reproducibility_metadata: bool = False,
    ) -> ExecutionResult:
        if not inputs:
            raise ValueError("inputs não pode ser vazio.")
        xs = [float(x) for x in inputs]
        if any(not math.isfinite(x) for x in xs):
            raise ValueError("inputs contém valores não finitos.")
        out_of_scope = [x for x in xs if x < model_spec.domain_min or x > model_spec.domain_max]
        if out_of_scope:
            raise ScopeViolationError(
                f"FAIL_CLOSED: predição/execução fora do escopo declarado "
                f"[{model_spec.domain_min}, {model_spec.domain_max}] para '{model_spec.model_id}': "
                f"entradas inválidas={out_of_scope} (RC-I15/RC-T015)."
            )
        validated_metadata: ReproducibilityMetadata | None = None
        if require_reproducibility_metadata or reproducibility_metadata is not None:
            validated_metadata = self.validate_reproducibility_metadata(reproducibility_metadata)

        if mode is ExecutionMode.CLASSICAL_SIMULATION:
            outputs = tuple((x, self._eval_model(model_spec, x)) for x in xs)
            exec_id = _sha256_text(f"{model_spec.model_id}|{mode.value}|{xs}")[:16]
            return ExecutionResult(
                execution_id=f"sim-{exec_id}",
                mode=mode,
                epistemic_category=EpistemicCategory.PREDICTION.value,
                is_synthetic=True,
                outputs=outputs,
                authorization_token_id=None,
                action_gate_role=self.ACTION_GATE_ROLE,
                executed_at_utc=_utc_now_iso(),
                reproducibility_metadata=validated_metadata,
            )

        if mode is ExecutionMode.QUANTUM_SIMULATION:
            # Simulação determinística de probabilidade de medição |1> após Ry(theta)|0>
            outputs = tuple((x, math.sin(self._eval_model(model_spec, x) / 2.0) ** 2) for x in xs)
            exec_id = _sha256_text(f"{model_spec.model_id}|{mode.value}|{xs}")[:16]
            return ExecutionResult(
                execution_id=f"qsim-{exec_id}",
                mode=mode,
                epistemic_category=EpistemicCategory.PREDICTION.value,
                is_synthetic=True,
                outputs=outputs,
                authorization_token_id=None,
                action_gate_role=self.ACTION_GATE_ROLE,
                executed_at_utc=_utc_now_iso(),
                reproducibility_metadata=validated_metadata,
            )

        if mode is ExecutionMode.AUTHORIZED_PHYSICAL_EXECUTION:
            scope_to_check = required_scope or f"physical:{model_spec.model_id}"
            self.verify_authorization(authorization, scope_to_check, now_utc=now_utc)
            if authorization is None:
                raise UnauthorizedPhysicalExecutionError(
                    "Execução física bloqueada fail-closed: ActionGateAuthorization ausente (RC-AC20)."
                )

            if artifact is not None and (
                artifact.receipt.vvuq_report.status is not VVUQStatus.VERIFIED_IN_SCOPE
            ):
                raise UnauthorizedPhysicalExecutionError(
                    "Execução física bloqueada fail-closed: artefato sem VVUQ VERIFIED_IN_SCOPE."
                )

            if physical_executor is not None:
                outputs = tuple((float(x), float(y)) for x, y in physical_executor(model_spec, xs))
            else:
                outputs = tuple((x, self._eval_model(model_spec, x)) for x in xs)

            exec_id = _sha256_text(
                f"{model_spec.model_id}|{mode.value}|{authorization.token_id}|{xs}"
            )[:16]
            return ExecutionResult(
                execution_id=f"phys-{exec_id}",
                mode=mode,
                epistemic_category=EpistemicCategory.OBSERVATION.value,
                is_synthetic=False,
                outputs=outputs,
                authorization_token_id=authorization.token_id,
                action_gate_role=self.ACTION_GATE_ROLE,
                executed_at_utc=_utc_now_iso(),
                reproducibility_metadata=validated_metadata,
            )

        raise RealityCompilerError(f"Modo de execução não suportado: {mode!r}")
