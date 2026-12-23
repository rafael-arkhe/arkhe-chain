"""Contrato canônico `AlgorithmCard v1` (`arkhe.aaca.algorithm-card.v1`) e Grafo de Competência A1–A23.

Define as interfaces imutáveis, protocolos de validação e erros fail-closed da
Arquitetura de Competência Algorítmica AGI-Grade (AACA) para as famílias `F1..F7`
e algoritmos `A1..A23`, ancorados sobre as primitivas canônicas de
`eval_receipt.py` e `experiment_contract.py`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import DependencyGraph, ExperimentContractError

ALGORITHM_CARD_SCHEMA_VERSION = "arkhe.aaca.algorithm-card.v1"
COMPETENCE_GRAPH_SCHEMA_VERSION = "arkhe.aaca.competence-graph.v1"

CANONICAL_ALGORITHM_IDS: tuple[str, ...] = tuple(f"A{idx}" for idx in range(1, 24))

REASON_UNTESTED_MECHANISM = "REJECTED_UNTESTED_MECHANISM"
REASON_UNLABELED_CLAIM = "REJECTED_UNLABELED_CLAIM"
REASON_GATE_INFERENCE = "REJECTED_GATE_INFERENCE"


class AlgorithmFamily(str, Enum):
    """Sete famílias algorítmicas canônicas da AACA (`F1..F7`)."""

    F1 = "F1"  # Lineares
    F2 = "F2"  # Instância, probabilístico, estrutura e incerteza
    F3 = "F3"  # Árvores e ensembles
    F4 = "F4"  # Margem
    F5 = "F5"  # Não supervisionado e latente
    F6 = "F6"  # Neurais
    F7 = "F7"  # Deep RL


class ImpossibilityBoundKind(str, Enum):
    """Classes tipadas de limites de impossibilidade algorítmica (AACA-I3 / AACA-I8)."""

    VC = "VC"
    PAC = "PAC"
    IDENTIFIABILITY = "IDENTIFIABILITY"
    NFL = "NFL"


class AdmissionGateId(str, Enum):
    """Portões de admissão algorítmica AACA (`A-G0..A-G8`)."""

    A_G0 = "A-G0"
    A_G1 = "A-G1"
    A_G2 = "A-G2"
    A_G3 = "A-G3"
    A_G4 = "A-G4"
    A_G5 = "A-G5"
    A_G6 = "A-G6"
    A_G7 = "A-G7"
    A_G8 = "A-G8"


class EpistemicState(str, Enum):
    """Estado epistêmico derivado exclusivamente de artefatos verificáveis (AACA-I9)."""

    UNVERIFIED = "UNVERIFIED"
    EMPIRICALLY_VALIDATED = "EMPIRICALLY_VALIDATED"
    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"


CANONICAL_FAMILY_BY_ALGORITHM: Mapping[str, AlgorithmFamily] = {
    "A1": AlgorithmFamily.F1,
    "A2": AlgorithmFamily.F1,
    "A3": AlgorithmFamily.F1,
    "A4": AlgorithmFamily.F2,
    "A5": AlgorithmFamily.F2,
    "A6": AlgorithmFamily.F1,
    "A7": AlgorithmFamily.F1,
    "A8": AlgorithmFamily.F3,
    "A9": AlgorithmFamily.F3,
    "A10": AlgorithmFamily.F4,
    "A11": AlgorithmFamily.F3,
    "A12": AlgorithmFamily.F3,
    "A13": AlgorithmFamily.F5,
    "A14": AlgorithmFamily.F5,
    "A15": AlgorithmFamily.F5,
    "A16": AlgorithmFamily.F5,
    "A17": AlgorithmFamily.F2,
    "A18": AlgorithmFamily.F2,
    "A19": AlgorithmFamily.F6,
    "A20": AlgorithmFamily.F6,
    "A21": AlgorithmFamily.F6,
    "A22": AlgorithmFamily.F6,
    "A23": AlgorithmFamily.F7,
}

CANONICAL_GATE_BY_ALGORITHM: Mapping[str, AdmissionGateId] = {
    "A1": AdmissionGateId.A_G1,
    "A2": AdmissionGateId.A_G1,
    "A3": AdmissionGateId.A_G2,
    "A4": AdmissionGateId.A_G3,
    "A5": AdmissionGateId.A_G3,
    "A6": AdmissionGateId.A_G1,
    "A7": AdmissionGateId.A_G1,
    "A8": AdmissionGateId.A_G5,
    "A9": AdmissionGateId.A_G5,
    "A10": AdmissionGateId.A_G6,
    "A11": AdmissionGateId.A_G5,
    "A12": AdmissionGateId.A_G5,
    "A13": AdmissionGateId.A_G7,
    "A14": AdmissionGateId.A_G7,
    "A15": AdmissionGateId.A_G7,
    "A16": AdmissionGateId.A_G7,
    "A17": AdmissionGateId.A_G4,
    "A18": AdmissionGateId.A_G4,
    "A19": AdmissionGateId.A_G8,
    "A20": AdmissionGateId.A_G8,
    "A21": AdmissionGateId.A_G8,
    "A22": AdmissionGateId.A_G8,
    "A23": AdmissionGateId.A_G8,
}


class AlgorithmCardError(ExperimentContractError):
    """Erro fail-closed de violação do contrato `AlgorithmCard v1`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "algorithm_card_violation",
        invariant: str = "AACA-I1",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class UntestedMechanismError(AlgorithmCardError):
    """Rejeição fail-closed por teste adversarial sem `mechanism_removed` (Seam S1 / AACA-I2)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = REASON_UNTESTED_MECHANISM,
    ) -> None:
        super().__init__(message, reason=reason, invariant="AACA-I2")


class CompetenceGraphError(AlgorithmCardError):
    """Rejeição fail-closed por violação estrutural ou cíclica no `CompetenceGraph` A1–A23."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "competence_graph_violation",
        invariant: str = "AACA-GRAPH",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


@dataclass(frozen=True)
class ImpossibilityBound:
    """Limite de impossibilidade tipado (`VC | PAC | IDENTIFIABILITY | NFL`) vinculado a `n`."""

    kind: ImpossibilityBoundKind
    statement: str
    sample_complexity_condition: str
    min_samples_n: int | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o limite de impossibilidade em dicionário canônico determinístico."""
        raise NotImplementedError


@dataclass(frozen=True)
class AdversarialMechanismTest:
    """Contrato de teste adversarial que falha quando o mecanismo específico é removido (Seam S1)."""

    test_name: str
    mechanism_removed: str
    expected_failure: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o teste adversarial em dicionário canônico determinístico."""
        raise NotImplementedError


@dataclass(frozen=True)
class AlgorithmCardV1:
    """Cartão canônico imutável `AlgorithmCard v1` (`arkhe.aaca.algorithm-card.v1`)."""

    algorithm_id: str
    family: AlgorithmFamily
    problem_class: str
    inductive_bias: str
    invariant_derivation: str
    failure_modes: tuple[str, ...]
    adversarial_test: AdversarialMechanismTest
    impossibility_bound: ImpossibilityBound
    admission_gate: AdmissionGateId = AdmissionGateId.A_G0
    name: str = ""
    evidence_digests: tuple[str, ...] = ()
    formal_proof_digest: str | None = None
    schema_version: str = ALGORITHM_CARD_SCHEMA_VERSION

    def derived_epistemic_state(self) -> EpistemicState:
        """Deriva o estado epistêmico exclusivamente a partir dos artefatos presentes (AACA-I9)."""
        raise NotImplementedError

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o cartão validado em dicionário canônico determinístico."""
        raise NotImplementedError

    def canonical_bytes(self) -> bytes:
        """Retorna bytes JSON canônicos UTF-8 via `canonical_json_bytes` (`eval_receipt.py`)."""
        raise NotImplementedError

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico via `sha256_canonical` (`eval_receipt.py`)."""
        raise NotImplementedError

    def jcs_digest(self) -> str:
        """Retorna o digest SHA-256 JCS (RFC 8785) via `sha256_jcs_canonical`."""
        raise NotImplementedError


@dataclass(frozen=True)
class CompetenceGraph:
    """Grafo acíclico verificável de competência cobrindo os algoritmos `A1..A23` (`F1..F7`)."""

    cards: tuple[AlgorithmCardV1, ...]
    edges: tuple[tuple[str, str], ...]
    schema_version: str = COMPETENCE_GRAPH_SCHEMA_VERSION

    def card_by_id(self, algorithm_id: str) -> AlgorithmCardV1:
        """Recupera um cartão pelo identificador canônico `A1..A23`."""
        raise NotImplementedError

    def prerequisites_of(self, algorithm_id: str) -> tuple[str, ...]:
        """Retorna os pré-requisitos diretos ordenados de um algoritmo no grafo."""
        raise NotImplementedError

    def topological_order(self) -> tuple[str, ...]:
        """Retorna a ordenação topológica determinística do grafo acíclico."""
        raise NotImplementedError

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o grafo validado em dicionário canônico determinístico."""
        raise NotImplementedError

    def canonical_bytes(self) -> bytes:
        """Retorna bytes JSON canônicos UTF-8 do grafo de competência."""
        raise NotImplementedError

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico do grafo de competência."""
        raise NotImplementedError

    def jcs_digest(self) -> str:
        """Retorna o digest SHA-256 JCS (RFC 8785) do grafo de competência."""
        raise NotImplementedError

    def bind_dependency_graph(self, dependency_graph: DependencyGraph) -> str:
        """Ancora o digest do grafo de competência ao `DependencyGraph` de `experiment_contract.py`."""
        raise NotImplementedError


@runtime_checkable
class AlgorithmCardValidator(Protocol):
    """Protocolo de validação fail-closed de um `AlgorithmCardV1`."""

    def __call__(
        self,
        card: AlgorithmCardV1,
        *,
        expected_family: AlgorithmFamily | None = None,
        expected_gate: AdmissionGateId | None = None,
    ) -> AlgorithmCardV1: ...


@runtime_checkable
class CompetenceGraphVerifier(Protocol):
    """Protocolo de verificação fail-closed de um `CompetenceGraph` acíclico."""

    def __call__(
        self,
        graph: CompetenceGraph,
        *,
        require_full_catalog: bool = True,
        dependency_graph: DependencyGraph | None = None,
    ) -> tuple[str, ...]: ...


def validate_algorithm_card(
    card: AlgorithmCardV1,
    *,
    expected_family: AlgorithmFamily | None = None,
    expected_gate: AdmissionGateId | None = None,
) -> AlgorithmCardV1:
    """Valida em modo fail-closed um `AlgorithmCardV1` segundo os invariantes AACA."""
    raise NotImplementedError


def verify_claimed_epistemic_state(
    card: AlgorithmCardV1,
    claimed_state: EpistemicState,
) -> EpistemicState:
    """Verifica que o estado epistêmico declarado coincide com o derivado de artefatos (AACA-I9)."""
    raise NotImplementedError


def verify_competence_graph(
    graph: CompetenceGraph,
    *,
    require_full_catalog: bool = True,
    dependency_graph: DependencyGraph | None = None,
) -> tuple[str, ...]:
    """Verifica fail-closed todos os cartões, aciclicidade e cobertura `A1..A23` do grafo."""
    raise NotImplementedError


def build_canonical_competence_graph() -> CompetenceGraph:
    """Constrói e verifica o grafo acíclico canônico inicial cobrindo `A1..A23` (`F1..F7`)."""
    raise NotImplementedError
