"""Contrato canônico `AlgorithmCard v1` (`arkhe.aaca.algorithm-card.v1`) e Grafo de Competência A1–A23.

Implementa as interfaces imutáveis, validação fail-closed, derivação de estado
epistêmico a partir de artefatos e o grafo acíclico verificável de competência
da Arquitetura de Competência Algorítmica AGI-Grade (AACA) para as famílias
`F1..F7` e algoritmos `A1..A23`, ancorados sobre as primitivas canônicas de
`eval_receipt.py` (`canonical_json_bytes`, `sha256_canonical`) e
`experiment_contract.py` (`sha256_jcs_canonical`, `DependencyGraph`).
"""

from __future__ import annotations

import hashlib
import heapq
from collections.abc import Mapping
from dataclasses import InitVar, dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.eval_receipt import canonical_json_bytes, sha256_canonical
from arkhe_runtime.experiment_contract import (
    DependencyGraph,
    ExperimentContractError,
    sha256_jcs_canonical,
)
from arkhe_runtime.f01_jcs_core import is_strict_sha256_hex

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
    # Aliases explícitos de compatibilidade (mesmo valor e identidade `is`).
    F1_LINEAR = "F1"
    F2_INSTANCE_PROBABILISTIC = "F2"
    F3_TREES_ENSEMBLES = "F3"
    F4_MARGIN = "F4"
    F5_UNSUPERVISED_LATENT = "F5"
    F6_NEURAL = "F6"
    F7_DEEP_RL = "F7"


class ImpossibilityBoundKind(str, Enum):
    """Classes tipadas de limites de impossibilidade algorítmica (AACA-I3 / AACA-I8)."""

    VC = "VC"
    PAC = "PAC"
    IDENTIFIABILITY = "IDENTIFIABILITY"
    NFL = "NFL"


class AdmissionGateId(str, Enum):
    """Identificadores canônicos dos nove gates de admissão algorítmica AACA (`A-G0..A-G8`)."""

    A_G0 = "A-G0"
    A_G1 = "A-G1"
    A_G2 = "A-G2"
    A_G3 = "A-G3"
    A_G4 = "A-G4"
    A_G5 = "A-G5"
    A_G6 = "A-G6"
    A_G7 = "A-G7"
    A_G8 = "A-G8"

    # Aliases explícitos de compatibilidade (mesmo valor e identidade `is`,
    # preservando `len(AdmissionGateId) == 9` e `tuple(AdmissionGateId)`).
    AG0 = "A-G0"
    AG1 = "A-G1"
    AG2 = "A-G2"
    AG3 = "A-G3"
    AG4 = "A-G4"
    AG5 = "A-G5"
    AG6 = "A-G6"
    AG7 = "A-G7"
    AG8 = "A-G8"


AacaGateId = AdmissionGateId


class EpistemicState(str, Enum):
    """Estado epistêmico canônico único derivado exclusivamente de artefatos verificáveis (AACA-I9 / Seam S4).

    Fonte única de verdade compartilhada por todos os planos e seams (`S1–S6`) da AACA,
    com ordenação monotônica de força epistêmica (`.rank`) e mapeamento alinhado à
    disciplina `τ` de `AcalEpistemic.lean` (`.tau_label`).
    """

    # Rank 0 — não verificado / hipótese / rejeitado fail-closed
    UNVERIFIED = "UNVERIFIED"
    HYPOTHESIS = "HYPOTHESIS"
    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    REJECTED = "REJECTED"
    # Rank 1 — validação empírica básica (satisfaz contenção L0–L1)
    EMPIRICALLY_TESTED = "EMPIRICALLY_TESTED"
    EMPIRICALLY_MEASURED = "EMPIRICALLY_MEASURED"
    EMPIRICALLY_VALIDATED = "EMPIRICALLY_VALIDATED"
    # Rank 2 — calibração ECE e cobertura conformal sob shift (satisfaz contenção L2)
    EMPIRICALLY_CALIBRATED = "EMPIRICALLY_CALIBRATED"
    CALIBRATED_AND_CONFORMAL = "CALIBRATED_AND_CONFORMAL"
    CALIBRATED_UNDER_SHIFT = "CALIBRATED_UNDER_SHIFT"
    # Rank 3 — verificação limitada / probabilística (satisfaz contenção L3)
    EMPIRICALLY_BOUNDED = "EMPIRICALLY_BOUNDED"
    BOUNDED_VERIFIED = "BOUNDED_VERIFIED"
    PROBABILISTICALLY_VERIFIED = "PROBABILISTICALLY_VERIFIED"
    # Rank 4 — prova formal verificada independentemente sem sorry (satisfaz contenção L4–L5)
    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"
    # Rank 5 — contido em produção com atestação de hardware e reconciliação S6
    PRODUCTION_CONTAINED = "PRODUCTION_CONTAINED"

    @property
    def rank(self) -> int:
        """Retorna a ordem estrita de força epistêmica (`0..5`)."""
        return EPISTEMIC_STATE_RANK[self]

    @property
    def tau_label(self) -> str:
        """Retorna o rótulo canônico alinhado à disciplina `τ` de `AcalEpistemic.lean`."""
        return _AACA_TAU_LABEL_BY_STATE[self]

    @classmethod
    def parse(cls, value: EpistemicState | str) -> EpistemicState:
        """Normaliza `EpistemicState` em modo estritamente fail-closed.

        Rejeita enums divergentes (mesmo subclasses de `str, Enum`) e strings desconhecidas.
        """
        if isinstance(value, cls):
            return value
        if isinstance(value, Enum):
            raise AlgorithmCardError(
                "Enum epistêmico divergente rejeitado (esperado EpistemicState canônico): "
                f"{type(value).__name__}.{value.name}.",
                reason=REASON_UNLABELED_CLAIM,
                invariant="AACA-I9",
            )
        if isinstance(value, str):
            normalized = value.strip().upper()
            if normalized in _EPISTEMIC_STATE_BY_VALUE:
                return _EPISTEMIC_STATE_BY_VALUE[normalized]
        raise AlgorithmCardError(
            f"Estado epistêmico AACA inválido: {value!r}.",
            reason=REASON_UNLABELED_CLAIM,
            invariant="AACA-I9",
        )


EPISTEMIC_STATE_RANK: Mapping[EpistemicState, int] = {
    EpistemicState.UNVERIFIED: 0,
    EpistemicState.HYPOTHESIS: 0,
    EpistemicState.NOT_DEMONSTRATED: 0,
    EpistemicState.REJECTED: 0,
    EpistemicState.EMPIRICALLY_TESTED: 1,
    EpistemicState.EMPIRICALLY_MEASURED: 1,
    EpistemicState.EMPIRICALLY_VALIDATED: 1,
    EpistemicState.EMPIRICALLY_CALIBRATED: 2,
    EpistemicState.CALIBRATED_AND_CONFORMAL: 2,
    EpistemicState.CALIBRATED_UNDER_SHIFT: 2,
    EpistemicState.EMPIRICALLY_BOUNDED: 3,
    EpistemicState.BOUNDED_VERIFIED: 3,
    EpistemicState.PROBABILISTICALLY_VERIFIED: 3,
    EpistemicState.FORMALLY_VERIFIED: 4,
    EpistemicState.PRODUCTION_CONTAINED: 5,
}

_AACA_EPISTEMIC_STATE_RANK = EPISTEMIC_STATE_RANK

# Mapeamento alinhado à disciplina `τ` de `AcalEpistemic.lean`:
# `CONFIRMADO` só é emitido em `PRODUCTION_CONTAINED` com atestação de hardware.
_AACA_TAU_LABEL_BY_STATE: Mapping[EpistemicState, str] = {
    EpistemicState.UNVERIFIED: "HIPÓTESE",
    EpistemicState.HYPOTHESIS: "HIPÓTESE",
    EpistemicState.NOT_DEMONSTRATED: "HIPÓTESE",
    EpistemicState.REJECTED: "HIPÓTESE",
    EpistemicState.EMPIRICALLY_TESTED: "DERIVADO",
    EpistemicState.EMPIRICALLY_MEASURED: "DERIVADO",
    EpistemicState.EMPIRICALLY_VALIDATED: "DERIVADO",
    EpistemicState.EMPIRICALLY_CALIBRATED: "REPORTADO",
    EpistemicState.CALIBRATED_AND_CONFORMAL: "REPORTADO",
    EpistemicState.CALIBRATED_UNDER_SHIFT: "REPORTADO",
    EpistemicState.EMPIRICALLY_BOUNDED: "DERIVADO",
    EpistemicState.BOUNDED_VERIFIED: "DERIVADO",
    EpistemicState.PROBABILISTICALLY_VERIFIED: "DERIVADO",
    EpistemicState.FORMALLY_VERIFIED: "DERIVADO",
    EpistemicState.PRODUCTION_CONTAINED: "CONFIRMADO",
}

_EPISTEMIC_STATE_BY_VALUE: Mapping[str, EpistemicState] = {
    state.value: state for state in EpistemicState
}

AacaEpistemicState = EpistemicState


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


def _require_non_empty_text(
    value: Any,
    field_name: str,
    *,
    reason: str | None = None,
    invariant: str = "AACA-I1",
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise AlgorithmCardError(
            f"Campo obrigatório '{field_name}' ausente ou vazio em AlgorithmCard v1.",
            reason=reason or f"invalid_{field_name}",
            invariant=invariant,
        )
    return value.strip()


def _require_sha256_hex(
    value: Any,
    field_name: str,
    *,
    invariant: str = "AACA-I9",
) -> str:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        raise AlgorithmCardError(
            f"Campo '{field_name}' deve ser digest SHA-256 hexadecimal minúsculo de 64 caracteres.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    if value == "0" * 64:
        raise AlgorithmCardError(
            f"Campo '{field_name}' não pode ser digest nulo (64 zeros).",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    if not is_strict_sha256_hex(value, allow_zero=False):
        raise AlgorithmCardError(
            f"Campo '{field_name}' contém caracteres hexadecimais inválidos.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value


def _algorithm_sort_key(algorithm_id: str) -> tuple[int, str]:
    if algorithm_id.startswith("A") and algorithm_id[1:].isdigit():
        return (int(algorithm_id[1:]), algorithm_id)
    return (10_000, algorithm_id)


def _coerce_exact_decimal(value: Decimal | int | str, *, field_name: str) -> Decimal:
    """Converte entrada exata para `Decimal`, rejeitando `bool`, `float` ou não finitos."""
    if isinstance(value, bool):
        raise AlgorithmCardError(
            f"Campo '{field_name}' não aceita booleano.",
            reason=f"invalid_{field_name}",
            invariant="AACA-I5",
        )
    if isinstance(value, float):
        raise AlgorithmCardError(
            f"Campo '{field_name}' deve usar Decimal, int ou str exata (float proibido).",
            reason=f"invalid_{field_name}_float_forbidden",
            invariant="AACA-I5",
        )
    try:
        parsed = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise AlgorithmCardError(
            f"Campo '{field_name}' possui valor decimal inválido: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant="AACA-I5",
        ) from exc
    if not parsed.is_finite():
        raise AlgorithmCardError(
            f"Campo '{field_name}' deve ser um número decimal finito.",
            reason=f"non_finite_{field_name}",
            invariant="AACA-I5",
        )
    return parsed


@dataclass(frozen=True)
class VanillaGapReport:
    """Contrato canônico único de relato obrigatório de `vanilla_gap` para modelos robustos (AACA-I5).

    Unifica:
    - modo de ponte formal (`clean_metric`, `robust_metric`, `vanilla_gap`,
      `verified_formal_cert_digest`);
    - modo exato de robustez `A-G8` (`vanilla_clean_accuracy`, `robust_clean_accuracy`,
      `robust_adversarial_accuracy`, `vanilla_gap`, `perturbation_norm`,
      `perturbation_epsilon`, `benchmark_name`, `evaluated_samples`, `explicitly_reported`).
    """

    clean_metric: float | Decimal | None = None
    robust_metric: float | Decimal | None = None
    vanilla_gap: float | Decimal | None = None
    verified_formal_cert_digest: str = ""
    vanilla_clean_accuracy: Decimal | None = None
    robust_clean_accuracy: Decimal | None = None
    robust_adversarial_accuracy: Decimal | None = None
    perturbation_norm: str | None = None
    perturbation_epsilon: Decimal | None = None
    benchmark_name: str | None = None
    evaluated_samples: int | None = None
    explicitly_reported: bool = True

    def __post_init__(self) -> None:
        uses_legacy_accuracy_fields = (
            self.vanilla_clean_accuracy is not None or self.robust_clean_accuracy is not None
        )
        if not uses_legacy_accuracy_fields:
            return

        if (
            self.vanilla_clean_accuracy is None
            or self.robust_clean_accuracy is None
            or self.robust_adversarial_accuracy is None
            or self.vanilla_gap is None
            or self.perturbation_epsilon is None
            or self.perturbation_norm is None
            or self.benchmark_name is None
            or self.evaluated_samples is None
        ):
            raise AlgorithmCardError(
                "VanillaGapReport em modo robustez A-G8 exige todos os campos de acurácia, "
                "perturbação, benchmark e evaluated_samples.",
                reason="incomplete_vanilla_gap_report",
                invariant="AACA-I5",
            )

        v_clean = _coerce_exact_decimal(
            self.vanilla_clean_accuracy,
            field_name="vanilla_clean_accuracy",
        )
        r_clean = _coerce_exact_decimal(
            self.robust_clean_accuracy,
            field_name="robust_clean_accuracy",
        )
        r_adv = _coerce_exact_decimal(
            self.robust_adversarial_accuracy,
            field_name="robust_adversarial_accuracy",
        )
        v_gap = _coerce_exact_decimal(
            self.vanilla_gap,  # type: ignore[arg-type]
            field_name="vanilla_gap",
        )
        eps = _coerce_exact_decimal(
            self.perturbation_epsilon,
            field_name="perturbation_epsilon",
        )

        for metric_name, metric_val in (
            ("vanilla_clean_accuracy", v_clean),
            ("robust_clean_accuracy", r_clean),
            ("robust_adversarial_accuracy", r_adv),
        ):
            if metric_val < Decimal("0") or metric_val > Decimal("1"):
                raise AlgorithmCardError(
                    f"Campo '{metric_name}' deve estar no intervalo [0, 1].",
                    reason=f"out_of_range_{metric_name}",
                    invariant="AACA-I5",
                )
        if eps <= Decimal("0"):
            raise AlgorithmCardError(
                "perturbation_epsilon deve ser estritamente positivo.",
                reason="invalid_perturbation_epsilon",
                invariant="AACA-I5",
            )
        if isinstance(self.evaluated_samples, bool) or self.evaluated_samples <= 0:
            raise AlgorithmCardError(
                "evaluated_samples deve ser um inteiro estritamente positivo.",
                reason="invalid_evaluated_samples",
                invariant="AACA-I5",
            )
        if not isinstance(self.explicitly_reported, bool):
            raise AlgorithmCardError(
                "explicitly_reported deve ser booleano.",
                reason="invalid_explicitly_reported",
                invariant="AACA-I5",
            )
        norm = _require_non_empty_text(
            self.perturbation_norm,
            "perturbation_norm",
            reason="invalid_perturbation_norm",
            invariant="AACA-I5",
        )
        bench = _require_non_empty_text(
            self.benchmark_name,
            "benchmark_name",
            reason="invalid_benchmark_name",
            invariant="AACA-I5",
        )

        object.__setattr__(self, "vanilla_clean_accuracy", v_clean)
        object.__setattr__(self, "robust_clean_accuracy", r_clean)
        object.__setattr__(self, "robust_adversarial_accuracy", r_adv)
        object.__setattr__(self, "vanilla_gap", v_gap)
        object.__setattr__(self, "perturbation_epsilon", eps)
        object.__setattr__(self, "perturbation_norm", norm)
        object.__setattr__(self, "benchmark_name", bench)
        if self.clean_metric is None:
            object.__setattr__(self, "clean_metric", v_clean)
        if self.robust_metric is None:
            object.__setattr__(self, "robust_metric", r_clean)


@dataclass(frozen=True)
class ImpossibilityBound:
    """Limite de impossibilidade tipado (`VC | PAC | IDENTIFIABILITY | NFL`) vinculado a `n`."""

    kind: ImpossibilityBoundKind
    statement: str
    sample_complexity_condition: str
    min_samples_n: int | None = None
    observed_samples_n: int | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o limite de impossibilidade em dicionário canônico determinístico."""
        if not isinstance(self.kind, ImpossibilityBoundKind):
            raise AlgorithmCardError(
                f"impossibility_bound.kind inválido: {self.kind!r}. "
                "Esperado VC | PAC | IDENTIFIABILITY | NFL.",
                reason="invalid_impossibility_bound_kind",
                invariant="AACA-I3",
            )
        statement = _require_non_empty_text(
            self.statement,
            "impossibility_bound.statement",
            reason="invalid_impossibility_bound_statement",
            invariant="AACA-I3",
        )
        condition = _require_non_empty_text(
            self.sample_complexity_condition,
            "impossibility_bound.sample_complexity_condition",
            reason="invalid_sample_complexity_condition",
            invariant="AACA-I3",
        )
        canonical: dict[str, Any] = {
            "kind": self.kind.value,
            "sample_complexity_condition": condition,
            "statement": statement,
        }
        if self.min_samples_n is not None:
            if (
                isinstance(self.min_samples_n, bool)
                or not isinstance(self.min_samples_n, int)
                or self.min_samples_n < 1
            ):
                raise AlgorithmCardError(
                    f"impossibility_bound.min_samples_n deve ser inteiro >= 1: "
                    f"{self.min_samples_n!r}.",
                    reason="invalid_impossibility_bound_min_samples_n",
                    invariant="AACA-I3",
                )
            canonical["min_samples_n"] = int(self.min_samples_n)
        if self.observed_samples_n is not None:
            if (
                isinstance(self.observed_samples_n, bool)
                or not isinstance(self.observed_samples_n, int)
                or self.observed_samples_n < 0
            ):
                raise AlgorithmCardError(
                    f"impossibility_bound.observed_samples_n deve ser inteiro >= 0: "
                    f"{self.observed_samples_n!r}.",
                    reason="invalid_impossibility_bound_observed_samples_n",
                    invariant="AACA-I3",
                )
            canonical["observed_samples_n"] = int(self.observed_samples_n)
        return canonical


@dataclass(frozen=True)
class AdversarialMechanismTest:
    """Contrato de teste adversarial que falha quando o mecanismo específico é removido (Seam S1)."""

    test_name: str
    mechanism_removed: str
    expected_failure: str

    @property
    def name(self) -> str:
        """Alias compatível com consumidores AACA (`name` -> `test_name`)."""
        return self.test_name

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o teste adversarial em dicionário canônico determinístico."""
        if not isinstance(self.mechanism_removed, str) or not self.mechanism_removed.strip():
            raise UntestedMechanismError(
                "AdversarialMechanismTest exige 'mechanism_removed' não vazio (Seam S1 / AACA-I2).",
                reason=REASON_UNTESTED_MECHANISM,
            )
        test_name = _require_non_empty_text(
            self.test_name,
            "adversarial_test.test_name",
            reason="invalid_adversarial_test_name",
            invariant="AACA-I2",
        )
        expected_failure = _require_non_empty_text(
            self.expected_failure,
            "adversarial_test.expected_failure",
            reason="invalid_adversarial_expected_failure",
            invariant="AACA-I2",
        )
        return {
            "expected_failure": expected_failure,
            "mechanism_removed": self.mechanism_removed.strip(),
            "test_name": test_name,
        }


@dataclass(frozen=True)
class AlgorithmCardV1:
    """Cartão canônico imutável `AlgorithmCard v1` (`arkhe.aaca.algorithm-card.v1`)."""

    algorithm_id: str
    family: AlgorithmFamily | None = None
    problem_class: str = ""
    inductive_bias: str = ""
    invariant_derivation: str = ""
    failure_modes: tuple[str, ...] = ()
    adversarial_test: AdversarialMechanismTest | Any | None = None
    impossibility_bound: ImpossibilityBound | Any | None = None
    admission_gate: AdmissionGateId | None = None
    name: str = ""
    evidence_digests: tuple[str, ...] = ()
    formal_proof_digest: str | None = None
    schema_version: str = ALGORITHM_CARD_SCHEMA_VERSION
    invariant_statement: str = ""
    claimed_epistemic_state: EpistemicState | None = None
    formal_proof_ref: str | None = None
    inferred_from_gate: str | None = None
    invariant: Any = None
    evidence: Any = None
    family_id: InitVar[AlgorithmFamily | None] = None
    gate_id: InitVar[AdmissionGateId | None] = None
    gate: InitVar[AdmissionGateId | None] = None
    epistemic_state: InitVar[EpistemicState | None] = None

    def __post_init__(
        self,
        family_id: AlgorithmFamily | None,
        gate_id: AdmissionGateId | None,
        gate: AdmissionGateId | None,
        epistemic_state: EpistemicState | None,
    ) -> None:
        if family_id is not None and self.family is None:
            resolved_family = (
                family_id
                if isinstance(family_id, AlgorithmFamily)
                else AlgorithmFamily(family_id.value if isinstance(family_id, Enum) else family_id)
            )
            object.__setattr__(self, "family", resolved_family)
        if self.admission_gate is None:
            effective_gate = gate_id if gate_id is not None else gate
            if effective_gate is not None:
                resolved_gate = (
                    effective_gate
                    if isinstance(effective_gate, AdmissionGateId)
                    else AdmissionGateId(
                        effective_gate.value if isinstance(effective_gate, Enum) else effective_gate
                    )
                )
                object.__setattr__(self, "admission_gate", resolved_gate)
            else:
                object.__setattr__(self, "admission_gate", AdmissionGateId.A_G0)
        if (
            epistemic_state is not None
            and epistemic_state is not EpistemicState.UNVERIFIED
            and self.claimed_epistemic_state is None
            and self.formal_proof_digest is None
            and not self.evidence_digests
        ):
            object.__setattr__(
                self,
                "claimed_epistemic_state",
                EpistemicState.parse(epistemic_state),
            )
        if self.invariant is not None:
            if not self.invariant_statement and isinstance(
                getattr(self.invariant, "statement", None), str
            ):
                object.__setattr__(self, "invariant_statement", self.invariant.statement)
            if not self.invariant_derivation and isinstance(
                getattr(self.invariant, "derivation", None), str
            ):
                object.__setattr__(self, "invariant_derivation", self.invariant.derivation)

    def _resolve_epistemic_state(self) -> EpistemicState:
        """Deriva `epistemic_state` exclusivamente dos artefatos de evidência."""
        if self.evidence is not None and hasattr(self.evidence, "empirical_passed"):
            formal_proof = getattr(self.evidence, "formal_proof", None)
            if isinstance(formal_proof, str) and formal_proof.strip():
                return EpistemicState.FORMALLY_VERIFIED
            ece_report = getattr(self.evidence, "ece_report", None)
            has_ece = ece_report is not None and bool(getattr(ece_report, "calibrated", False))
            conformal_cov = getattr(self.evidence, "conformal_coverage", None)
            has_conformal = conformal_cov is not None and bool(
                getattr(conformal_cov, "coverage_preserved", False)
            )
            if getattr(self.evidence, "empirical_passed", False) and (has_ece or has_conformal):
                return EpistemicState.CALIBRATED_AND_CONFORMAL
            if getattr(self.evidence, "empirical_passed", False):
                return EpistemicState.EMPIRICALLY_VALIDATED
            return EpistemicState.UNVERIFIED
        if self.claimed_epistemic_state is not None:
            return self.claimed_epistemic_state
        return self.derived_epistemic_state()

    def derived_epistemic_state(self) -> AacaEpistemicState:
        """Deriva o estado epistêmico exclusivamente a partir dos artefatos presentes (AACA-I9)."""
        if self.formal_proof_digest is not None:
            _require_sha256_hex(self.formal_proof_digest, "formal_proof_digest")
            return AacaEpistemicState.FORMALLY_VERIFIED
        if self.evidence_digests:
            for digest in self.evidence_digests:
                _require_sha256_hex(digest, "evidence_digests")
            return AacaEpistemicState.EMPIRICALLY_VALIDATED
        return AacaEpistemicState.UNVERIFIED

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o cartão validado em dicionário canônico determinístico."""
        validate_algorithm_card(self)
        canonical: dict[str, Any] = {
            "admission_gate": self.admission_gate.value,
            "adversarial_test": self.adversarial_test.to_canonical_dict(),
            "algorithm_id": self.algorithm_id.strip(),
            "epistemic_state": self.derived_epistemic_state().value,
            "evidence_digests": sorted(self.evidence_digests),
            "failure_modes": sorted(fm.strip() for fm in self.failure_modes),
            "family": self.family.value,
            "impossibility_bound": self.impossibility_bound.to_canonical_dict(),
            "inductive_bias": self.inductive_bias.strip(),
            "invariant_derivation": self.invariant_derivation.strip(),
            "problem_class": self.problem_class.strip(),
            "schema_version": self.schema_version,
        }
        if self.name.strip():
            canonical["name"] = self.name.strip()
        if self.formal_proof_digest is not None:
            canonical["formal_proof_digest"] = self.formal_proof_digest
        return canonical

    def canonical_bytes(self) -> bytes:
        """Retorna bytes JSON canônicos UTF-8 via `canonical_json_bytes` (`eval_receipt.py`)."""
        return canonical_json_bytes(self.to_canonical_dict())

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico via `sha256_canonical` (`eval_receipt.py`)."""
        return sha256_canonical(self.to_canonical_dict())

    def jcs_digest(self) -> str:
        """Retorna o digest SHA-256 JCS (RFC 8785) via `sha256_jcs_canonical`."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    def card_digest_sha256(self) -> str:
        """Calcula o digest SHA-256 canônico (64 hex minúsculos) do `AlgorithmCardV1`."""
        algo_val = (
            self.algorithm_id.value if isinstance(self.algorithm_id, Enum) else self.algorithm_id
        )
        family_val = self.family.value if isinstance(self.family, Enum) else self.family
        gate_val = (
            self.admission_gate.value
            if isinstance(self.admission_gate, Enum)
            else self.admission_gate
        )
        adv_val = (
            self.adversarial_test.to_canonical_dict()
            if hasattr(self.adversarial_test, "to_canonical_dict")
            else self.adversarial_test
        )
        imp_val = (
            self.impossibility_bound.to_canonical_dict()
            if hasattr(self.impossibility_bound, "to_canonical_dict")
            else self.impossibility_bound
        )
        inv_val = (
            self.invariant.to_canonical_dict()
            if hasattr(self.invariant, "to_canonical_dict")
            else (
                {
                    "derivation": self.invariant_derivation,
                    "statement": self.invariant_statement,
                }
                if self.invariant is None
                else self.invariant
            )
        )
        ev_val = (
            self.evidence.to_canonical_dict()
            if hasattr(self.evidence, "to_canonical_dict")
            else None
        )
        payload = {
            "adversarial_test": adv_val,
            "algorithm_id": algo_val,
            "epistemic_state": self.epistemic_state.value,
            "evidence": ev_val,
            "failure_modes": list(self.failure_modes),
            "family": family_val,
            "gate": gate_val,
            "impossibility_bound": imp_val,
            "inductive_bias": self.inductive_bias,
            "invariant": inv_val,
            "problem_class": self.problem_class,
            "schema_version": self.schema_version,
        }
        raw = b"ARKHE:AACA:ALGORITHM_CARD:v1\x00" + canonical_json_bytes(payload)
        return hashlib.sha256(raw).hexdigest()


AlgorithmCardV1.gate = property(lambda self: self.admission_gate)  # type: ignore[assignment]
AlgorithmCardV1.epistemic_state = property(AlgorithmCardV1._resolve_epistemic_state)  # type: ignore[assignment]


@dataclass(frozen=True)
class CompetenceGraph:
    """Grafo acíclico verificável de competência cobrindo os algoritmos `A1..A23` (`F1..F7`)."""

    cards: tuple[AlgorithmCardV1, ...]
    edges: tuple[tuple[str, str], ...]
    schema_version: str = COMPETENCE_GRAPH_SCHEMA_VERSION

    def card_by_id(self, algorithm_id: str) -> AlgorithmCardV1:
        """Recupera um cartão pelo identificador canônico `A1..A23`."""
        target = _require_non_empty_text(
            algorithm_id, "algorithm_id", reason="invalid_algorithm_id"
        )
        for card in self.cards:
            if card.algorithm_id == target:
                return card
        raise CompetenceGraphError(
            f"Algoritmo '{target}' não encontrado no CompetenceGraph.",
            reason="unknown_algorithm_in_graph",
        )

    def prerequisites_of(self, algorithm_id: str) -> tuple[str, ...]:
        """Retorna os pré-requisitos diretos ordenados de um algoritmo no grafo."""
        self.card_by_id(algorithm_id)
        prereqs = [src for src, dst in self.edges if dst == algorithm_id]
        return tuple(sorted(set(prereqs), key=_algorithm_sort_key))

    def topological_order(self) -> tuple[str, ...]:
        """Retorna a ordenação topológica determinística do grafo acíclico."""
        return verify_competence_graph(self, require_full_catalog=False)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o grafo validado em dicionário canônico determinístico."""
        topo_order = verify_competence_graph(self, require_full_catalog=False)
        ordered_cards = sorted(self.cards, key=lambda c: _algorithm_sort_key(c.algorithm_id))
        ordered_edges = sorted(
            self.edges,
            key=lambda pair: (_algorithm_sort_key(pair[0]), _algorithm_sort_key(pair[1])),
        )
        return {
            "cards": [card.to_canonical_dict() for card in ordered_cards],
            "edges": [[src, dst] for src, dst in ordered_edges],
            "schema_version": self.schema_version,
            "topological_order": list(topo_order),
        }

    def canonical_bytes(self) -> bytes:
        """Retorna bytes JSON canônicos UTF-8 do grafo de competência."""
        return canonical_json_bytes(self.to_canonical_dict())

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico do grafo de competência."""
        return sha256_canonical(self.to_canonical_dict())

    def jcs_digest(self) -> str:
        """Retorna o digest SHA-256 JCS (RFC 8785) do grafo de competência."""
        return sha256_jcs_canonical(self.to_canonical_dict())

    def bind_dependency_graph(self, dependency_graph: DependencyGraph) -> str:
        """Ancora o digest do grafo de competência ao `DependencyGraph` de `experiment_contract.py`."""
        if not isinstance(dependency_graph, DependencyGraph):
            raise CompetenceGraphError(
                "bind_dependency_graph exige instância válida de DependencyGraph.",
                reason="invalid_dependency_graph",
            )
        verify_competence_graph(self, require_full_catalog=False, dependency_graph=dependency_graph)
        return sha256_canonical(
            {
                "competence_graph_digest": self.canonical_digest(),
                "dependency_root_digest": dependency_graph.root_digest(),
                "schema_version": self.schema_version,
            }
        )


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
    if not isinstance(card, AlgorithmCardV1):
        raise AlgorithmCardError(
            f"Esperado AlgorithmCardV1, recebido {type(card).__name__}.",
            reason="invalid_algorithm_card_type",
            invariant="AACA-I1",
        )
    if card.schema_version != ALGORITHM_CARD_SCHEMA_VERSION:
        raise AlgorithmCardError(
            f"schema_version não suportada em AlgorithmCardV1: {card.schema_version!r}.",
            reason="unsupported_algorithm_card_schema_version",
            invariant="AACA-I1",
        )
    algo_id = _require_non_empty_text(
        card.algorithm_id,
        "algorithm_id",
        reason="invalid_algorithm_id",
        invariant="AACA-I1",
    )
    if algo_id not in CANONICAL_FAMILY_BY_ALGORITHM:
        raise AlgorithmCardError(
            f"algorithm_id '{algo_id}' fora do catálogo canônico A1..A23.",
            reason="unknown_algorithm_id",
            invariant="AACA-I1",
        )
    if not isinstance(card.family, AlgorithmFamily):
        raise AlgorithmCardError(
            f"family inválida em AlgorithmCardV1: {card.family!r}. Esperado F1..F7.",
            reason="invalid_algorithm_family",
            invariant="AACA-I1",
        )
    canonical_family = CANONICAL_FAMILY_BY_ALGORITHM[algo_id]
    if card.family is not canonical_family:
        raise AlgorithmCardError(
            f"Família incompatível para {algo_id}: recebido {card.family.value}, "
            f"esperado {canonical_family.value}.",
            reason="algorithm_family_mismatch",
            invariant="AACA-I1",
        )
    if expected_family is not None and card.family is not expected_family:
        raise AlgorithmCardError(
            f"Família de {algo_id} ({card.family.value}) diverge da esperada "
            f"({expected_family.value}).",
            reason="expected_family_mismatch",
            invariant="AACA-I1",
        )
    if not isinstance(card.admission_gate, AdmissionGateId):
        raise AlgorithmCardError(
            f"admission_gate inválido em AlgorithmCardV1: {card.admission_gate!r}.",
            reason="invalid_admission_gate",
            invariant="AACA-I12",
        )
    canonical_gate = CANONICAL_GATE_BY_ALGORITHM[algo_id]
    if card.admission_gate is not canonical_gate:
        raise AlgorithmCardError(
            f"Gate de admissão incompatível para {algo_id}: recebido {card.admission_gate.value}, "
            f"esperado {canonical_gate.value} (proibida inferência entre gates).",
            reason=REASON_GATE_INFERENCE,
            invariant="AACA-I12",
        )
    if expected_gate is not None and card.admission_gate is not expected_gate:
        raise AlgorithmCardError(
            f"Gate de {algo_id} ({card.admission_gate.value}) diverge do esperado "
            f"({expected_gate.value}).",
            reason=REASON_GATE_INFERENCE,
            invariant="AACA-I12",
        )

    _require_non_empty_text(
        card.problem_class,
        "problem_class",
        reason="missing_problem_class",
        invariant="AACA-I8",
    )
    _require_non_empty_text(
        card.inductive_bias,
        "inductive_bias",
        reason="missing_inductive_bias",
        invariant="AACA-I8",
    )
    _require_non_empty_text(
        card.invariant_derivation,
        "invariant_derivation",
        reason="missing_invariant_derivation",
        invariant="AACA-I1",
    )

    if not isinstance(card.failure_modes, tuple) or not card.failure_modes:
        raise AlgorithmCardError(
            f"{algo_id} exige tuple não vazia de failure_modes nomeados.",
            reason="missing_failure_modes",
            invariant="AACA-I1",
        )
    seen_failures: set[str] = set()
    for raw_mode in card.failure_modes:
        clean_mode = _require_non_empty_text(
            raw_mode,
            "failure_modes",
            reason="invalid_failure_mode",
            invariant="AACA-I1",
        )
        if clean_mode in seen_failures:
            raise AlgorithmCardError(
                f"Modo de falha duplicado '{clean_mode}' em {algo_id}.",
                reason="duplicate_failure_mode",
                invariant="AACA-I1",
            )
        seen_failures.add(clean_mode)

    if not isinstance(card.adversarial_test, AdversarialMechanismTest):
        raise UntestedMechanismError(
            f"{algo_id} exige AdversarialMechanismTest válido (Seam S1 / AACA-I2).",
            reason=REASON_UNTESTED_MECHANISM,
        )
    card.adversarial_test.to_canonical_dict()

    if not isinstance(card.impossibility_bound, ImpossibilityBound):
        raise AlgorithmCardError(
            f"{algo_id} exige ImpossibilityBound tipado (VC | PAC | IDENTIFIABILITY | NFL).",
            reason="missing_impossibility_bound",
            invariant="AACA-I3",
        )
    card.impossibility_bound.to_canonical_dict()

    if not isinstance(card.evidence_digests, tuple):
        raise AlgorithmCardError(
            f"{algo_id}.evidence_digests deve ser tuple de digests SHA-256.",
            reason="invalid_evidence_digests",
            invariant="AACA-I9",
        )
    seen_digests: set[str] = set()
    for digest in card.evidence_digests:
        clean_digest = _require_sha256_hex(digest, "evidence_digests", invariant="AACA-I9")
        if clean_digest in seen_digests:
            raise AlgorithmCardError(
                f"Digest de evidência duplicado em {algo_id}: {clean_digest}.",
                reason="duplicate_evidence_digest",
                invariant="AACA-I9",
            )
        seen_digests.add(clean_digest)

    if card.formal_proof_digest is not None:
        _require_sha256_hex(card.formal_proof_digest, "formal_proof_digest", invariant="AACA-I9")

    if not isinstance(card.name, str):
        raise AlgorithmCardError(
            f"{algo_id}.name deve ser string.",
            reason="invalid_name",
            invariant="AACA-I1",
        )

    return card


def verify_claimed_epistemic_state(
    card: AlgorithmCardV1,
    claimed_state: AacaEpistemicState,
) -> AacaEpistemicState:
    """Verifica que o estado epistêmico declarado coincide com o derivado de artefatos (AACA-I9)."""
    validate_algorithm_card(card)
    if not isinstance(claimed_state, AacaEpistemicState):
        raise AlgorithmCardError(
            f"claimed_state inválido: {claimed_state!r}.",
            reason=REASON_UNLABELED_CLAIM,
            invariant="AACA-I9",
        )
    derived = card.derived_epistemic_state()
    if claimed_state is not derived:
        raise AlgorithmCardError(
            f"Estado epistêmico declarado ({claimed_state.value}) diverge do derivado de "
            f"artefatos ({derived.value}) para {card.algorithm_id}.",
            reason=REASON_UNLABELED_CLAIM,
            invariant="AACA-I9",
        )
    return derived


def verify_competence_graph(
    graph: CompetenceGraph,
    *,
    require_full_catalog: bool = True,
    dependency_graph: DependencyGraph | None = None,
) -> tuple[str, ...]:
    """Verifica fail-closed todos os cartões, aciclicidade e cobertura `A1..A23` do grafo."""
    if not isinstance(graph, CompetenceGraph):
        raise CompetenceGraphError(
            f"Esperado CompetenceGraph, recebido {type(graph).__name__}.",
            reason="invalid_competence_graph_type",
        )
    if graph.schema_version != COMPETENCE_GRAPH_SCHEMA_VERSION:
        raise CompetenceGraphError(
            f"schema_version não suportada no CompetenceGraph: {graph.schema_version!r}.",
            reason="unsupported_competence_graph_schema_version",
        )
    if not isinstance(graph.cards, tuple) or not graph.cards:
        raise CompetenceGraphError(
            "CompetenceGraph exige tuple não vazia de AlgorithmCardV1.",
            reason="empty_competence_graph",
        )
    if not isinstance(graph.edges, tuple):
        raise CompetenceGraphError(
            "CompetenceGraph.edges deve ser tuple de pares (prereq_id, target_id).",
            reason="invalid_competence_graph_edges",
        )

    if dependency_graph is not None:
        if not isinstance(dependency_graph, DependencyGraph):
            raise CompetenceGraphError(
                f"dependency_graph inválido: {type(dependency_graph).__name__}.",
                reason="invalid_dependency_graph",
            )
        dependency_graph.root_digest()

    cards_by_id: dict[str, AlgorithmCardV1] = {}
    families_present: set[AlgorithmFamily] = set()
    for card in graph.cards:
        validated = validate_algorithm_card(card)
        if validated.algorithm_id in cards_by_id:
            raise CompetenceGraphError(
                f"Cartão duplicado no CompetenceGraph: {validated.algorithm_id}.",
                reason="duplicate_algorithm_card",
            )
        cards_by_id[validated.algorithm_id] = validated
        families_present.add(validated.family)

    if require_full_catalog:
        missing_ids = [aid for aid in CANONICAL_ALGORITHM_IDS if aid not in cards_by_id]
        if missing_ids:
            raise CompetenceGraphError(
                f"CompetenceGraph incompleto: algoritmos ausentes {missing_ids}.",
                reason="incomplete_algorithm_catalog",
            )
        missing_families = [fam.value for fam in AlgorithmFamily if fam not in families_present]
        if missing_families:
            raise CompetenceGraphError(
                f"CompetenceGraph sem cobertura completa de famílias F1..F7: {missing_families}.",
                reason="incomplete_family_coverage",
            )

    adjacency: dict[str, list[str]] = {aid: [] for aid in cards_by_id}
    in_degree: dict[str, int] = {aid: 0 for aid in cards_by_id}
    seen_edges: set[tuple[str, str]] = set()

    for edge in graph.edges:
        if (
            not isinstance(edge, tuple)
            or len(edge) != 2
            or not isinstance(edge[0], str)
            or not isinstance(edge[1], str)
        ):
            raise CompetenceGraphError(
                f"Aresta malformada no CompetenceGraph: {edge!r}.",
                reason="invalid_competence_graph_edge",
            )
        src, dst = edge[0].strip(), edge[1].strip()
        if src not in cards_by_id or dst not in cards_by_id:
            raise CompetenceGraphError(
                f"Aresta referencia nó ausente no CompetenceGraph: ({src!r}, {dst!r}).",
                reason="dangling_competence_graph_edge",
            )
        if src == dst:
            raise CompetenceGraphError(
                f"Auto-laço proibido no CompetenceGraph em '{src}'.",
                reason="self_loop_detected",
            )
        if (src, dst) in seen_edges:
            raise CompetenceGraphError(
                f"Aresta duplicada no CompetenceGraph: ({src!r}, {dst!r}).",
                reason="duplicate_competence_graph_edge",
            )
        seen_edges.add((src, dst))
        adjacency[src].append(dst)
        in_degree[dst] += 1

    # Ordenação topológica determinística (algoritmo de Kahn com heap por ordem canônica).
    heap: list[tuple[int, str]] = [
        _algorithm_sort_key(aid) for aid, deg in in_degree.items() if deg == 0
    ]
    heapq.heapify(heap)
    order: list[str] = []
    while heap:
        _, current = heapq.heappop(heap)
        order.append(current)
        for neighbor in sorted(adjacency[current], key=_algorithm_sort_key):
            in_degree[neighbor] -= 1
            if in_degree[neighbor] == 0:
                heapq.heappush(heap, _algorithm_sort_key(neighbor))

    if len(order) != len(cards_by_id):
        cycle_nodes = sorted(
            (aid for aid, deg in in_degree.items() if deg > 0),
            key=_algorithm_sort_key,
        )
        raise CompetenceGraphError(
            f"Ciclo detectado no CompetenceGraph envolvendo nós: {cycle_nodes}.",
            reason="cycle_detected_in_competence_graph",
        )

    return tuple(order)


CANONICAL_COMPETENCE_EDGES: tuple[tuple[str, str], ...] = (
    ("A1", "A2"),
    ("A1", "A3"),
    ("A1", "A15"),
    ("A2", "A3"),
    ("A2", "A6"),
    ("A2", "A7"),
    ("A2", "A10"),
    ("A2", "A18"),
    ("A3", "A5"),
    ("A3", "A8"),
    ("A3", "A10"),
    ("A3", "A19"),
    ("A5", "A17"),
    ("A6", "A4"),
    ("A6", "A7"),
    ("A6", "A10"),
    ("A6", "A13"),
    ("A6", "A15"),
    ("A8", "A9"),
    ("A8", "A11"),
    ("A9", "A11"),
    ("A9", "A12"),
    ("A11", "A12"),
    ("A13", "A14"),
    ("A14", "A16"),
    ("A15", "A19"),
    ("A16", "A21"),
    ("A17", "A16"),
    ("A17", "A18"),
    ("A18", "A23"),
    ("A19", "A20"),
    ("A19", "A21"),
    ("A19", "A22"),
    ("A19", "A23"),
    ("A21", "A22"),
    ("A22", "A23"),
)


def _build_canonical_cards() -> tuple[AlgorithmCardV1, ...]:
    return (
        AlgorithmCardV1(
            algorithm_id="A1",
            name="Linear Regression (OLS)",
            family=AlgorithmFamily.F1,
            admission_gate=AdmissionGateId.A_G1,
            problem_class="Regressão linear em espaço euclidiano com ruído homocedástico",
            inductive_bias="Relação afim global entre atributos e alvo sob perda quadrática",
            invariant_derivation=(
                "Condições normais X^T(y - Xw) = 0 implicam ortogonalidade do resíduo ao "
                "espaço coluna de X e projeção idempotente H = X(X^T X)^{-1}X^T."
            ),
            failure_modes=(
                "colinearidade_posto_deficiente",
                "extrapolacao_fora_do_suporte",
                "alavancagem_extrema_de_outliers",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a1_ols_leverage_and_projection_orthogonality",
                mechanism_removed="verificacao_de_posto_e_controle_de_leverage",
                expected_failure="Explosão de variância dos coeficientes sob pontos de alta alavancagem",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.VC,
                statement="Dimensão VC / pseudo-dimensão linear d + 1 exige n > d + 1 para identificabilidade OLS.",
                sample_complexity_condition="n >= O((d + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A2",
            name="Ridge Regression (L2)",
            family=AlgorithmFamily.F1,
            admission_gate=AdmissionGateId.A_G1,
            problem_class="Regressão linear mal-condicionada ou com multicolinearidade",
            inductive_bias="Penalização isotrópica L2 nos pesos priorizando soluções de norma mínima",
            invariant_derivation=(
                "Matriz (X^T X + lambda I) é estritamente definida positiva para lambda > 0, "
                "garantindo solução única w* = (X^T X + lambda I)^{-1} X^T y com número de condição limitado."
            ),
            failure_modes=(
                "vies_de_encolhimento_excessivo",
                "sensibilidade_a_escala_nao_padronizada",
                "nao_esparsidade_em_sinais_esparsos",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a2_ridge_collinearity_conditioning",
                mechanism_removed="regularizacao_tikhonov_l2",
                expected_failure="Singularidade numérica e divergência de w sob colunas colineares",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.PAC,
                statement="Erro de generalização limitado pela complexidade de Rademacher R_n <= B_x B_w / sqrt(n).",
                sample_complexity_condition="n >= O((B_x^2 B_w^2 + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A3",
            name="Logistic Regression (Walking Skeleton)",
            family=AlgorithmFamily.F1,
            admission_gate=AdmissionGateId.A_G2,
            problem_class="Classificação binária probabilística linearmente separável ou suave",
            inductive_bias="Log-odds lineares nos atributos com verossimilhança Bernoulli convexa",
            invariant_derivation=(
                "Equações de escore X^T(y - p) = 0 com Hessiana H = X^T W X >= 0 derivam "
                "convexidade estrita sob regularização L2 > 0 e calibração marginal no treino."
            ),
            failure_modes=(
                "separacao_perfeita_divergencia_norma",
                "descalibracao_sob_covariate_shift",
                "fronteira_nao_linear_subajustada",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a3_logistic_perfect_separation_regularization",
                mechanism_removed="regularizacao_l2_em_separacao_perfeita",
                expected_failure="Divergência ||w|| -> infinito e probabilidades saturadas com ECE elevado",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.VC,
                statement="Dimensão VC de hiperplanos em R^d é d + 1, limitando erro PAC e exigindo calibração ECE.",
                sample_complexity_condition="n >= O(((d + 1) + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A4",
            name="k-Nearest Neighbors (KNN)",
            family=AlgorithmFamily.F2,
            admission_gate=AdmissionGateId.A_G3,
            problem_class="Classificação e regressão não paramétrica em baixa dimensão intrínseca",
            inductive_bias="Suavidade local Lipschitz na métrica de distância escolhida",
            invariant_derivation=(
                "Consistência de Stone exige k -> infinito e k/n -> 0 para convergência ao risco de Bayes."
            ),
            failure_modes=(
                "maldicao_da_dimensionalidade",
                "dominancia_de_features_nao_normalizadas",
                "colapso_de_distancias_em_alta_dimensao",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a4_knn_high_dimensional_distance_concentration",
                mechanism_removed="reducao_ou_selecao_dimensional_e_normalizacao_metrica",
                expected_failure="Concentração de distâncias e erro degradando à taxa n^{-1/d}",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.PAC,
                statement="Taxa minimax não paramétrica para funções Lipschitz é Omega(n^{-1/(d+2)}), sofrendo maldição da dimensionalidade.",
                sample_complexity_condition="n >= Omega(eps^{-(d+2)})",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A5",
            name="Naive Bayes (MI-Weighted / HEB-NB)",
            family=AlgorithmFamily.F2,
            admission_gate=AdmissionGateId.A_G3,
            problem_class="Classificação probabilística com alta dimensionalidade e baixa amostra",
            inductive_bias="Independência condicional das features dada a classe modulada por ponderação de informação mútua",
            invariant_derivation=(
                "Regra de Bayes log P(y|x) = log P(y) + sum_j alpha_j log P(x_j|y) - Z preserva "
                "calibrabilidade quando pesos alpha_j atenuam redundância entre features duplicadas."
            ),
            failure_modes=(
                "superconfianca_por_features_duplicadas",
                "probabilidade_zero_sem_suavizacao_laplace",
                "violacao_severa_de_independencia_condicional",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a5_naive_bayes_duplicate_feature_ece",
                mechanism_removed="ponderacao_por_informacao_mutua_ou_heb_nb",
                expected_failure="Explosão de ECE e superconfiança extrema ao duplicar features correlacionadas",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.PAC,
                statement="Estimativa generativa converge em O(log d / n), mas sem ponderação de redundância o erro de calibração é irredutível sob colinearidade.",
                sample_complexity_condition="n >= O((log d + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A6",
            name="Standardized Regularized Linear Model",
            family=AlgorithmFamily.F1,
            admission_gate=AdmissionGateId.A_G1,
            problem_class="Modelagem linear regularizada com atributos em escalas heterogêneas",
            inductive_bias="Invariância de regularização após padronização estatística ajustada apenas no treino",
            invariant_derivation=(
                "Transformação z_j = (x_j - mu_j)/sigma_j ajustada estritamente no fold de treino "
                "torna a penalização ||w||_p equivariante à escala física das variáveis."
            ),
            failure_modes=(
                "vazamento_de_estatisticas_de_teste",
                "penalizacao_desigual_por_escala",
                "divisao_por_variancia_nula",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a6_linear_scale_invariance_and_no_leakage",
                mechanism_removed="padronizacao_ajustada_no_treino",
                expected_failure="Inversão de importância relativa e degradação de risco ao multiplicar uma feature por 1e4",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.PAC,
                statement="Sem normalização de norma, o raio efetivo B_x cresce arbitrariamente e invalida o limite de Rademacher.",
                sample_complexity_condition="n >= O((B_z^2 B_w^2 + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A7",
            name="Lasso / Elastic Net (L1 Support Stability)",
            family=AlgorithmFamily.F1,
            admission_gate=AdmissionGateId.A_G1,
            problem_class="Regressão esparsa em alta dimensão (p >= n) com seleção de variáveis",
            inductive_bias="Esparsidade L1 no vetor de coeficientes com estabilização L2 opcional",
            invariant_derivation=(
                "Condições KKT do subgradiente X_j^T(y - Xw) = lambda * sign(w_j) para j no suporte "
                "e |X_k^T(y - Xw)| <= lambda fora do suporte derivam recuperação sob condição irrepresentável."
            ),
            failure_modes=(
                "instabilidade_de_suporte_sob_correlacao",
                "vies_de_encolhimento_em_coeficientes_grandes",
                "falha_da_condicao_irrepresentavel",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a7_lasso_support_stability_under_correlation",
                mechanism_removed="estabilizacao_l2_elastic_net_ou_validacao_de_suporte",
                expected_failure="Troca errática de variáveis selecionadas entre resamples sob preditores correlacionados",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.IDENTIFIABILITY,
                statement="Recuperação exata do suporte s-esparso requer n = Omega(s log(p/s)) e condição RIP/irrepresentável.",
                sample_complexity_condition="n >= Omega(s * log(p / s))",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A8",
            name="Decision Trees (CART)",
            family=AlgorithmFamily.F3,
            admission_gate=AdmissionGateId.A_G5,
            problem_class="Particionamento tabular não linear interpretável por cortes eixo-alinhados",
            inductive_bias="Função constante por partes em hiper-retângulos recursivos com poda",
            invariant_derivation=(
                "Cada partição reduz estritamente a impureza ponderada (Gini/entropia/MSE) pela "
                "desigualdade de Jensen até atingir critério de parada ou poda por custo-complexidade."
            ),
            failure_modes=(
                "instabilidade_de_split_por_pequena_perturbacao",
                "sobreajuste_em_folhas_profundas",
                "incapacidade_de_extrapolacao_linear",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a8_tree_split_stability_and_pruning",
                mechanism_removed="poda_por_custo_complexidade_e_min_samples_leaf",
                expected_failure="Memorização de ruído com variância estrutural extrema entre splits",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.VC,
                statement="Árvore com L folhas possui dimensão VC O(L log(L d)), exigindo controle de profundidade/folhas.",
                sample_complexity_condition="n >= O((L * log(L * d) + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A9",
            name="Random Forests",
            family=AlgorithmFamily.F3,
            admission_gate=AdmissionGateId.A_G5,
            problem_class="Aprendizado tabular supervisionado com interações não lineares",
            inductive_bias="Média de árvores descorrelacionadas via bootstrap e subamostragem de atributos",
            invariant_derivation=(
                "Variância do ensemble rho * sigma^2 + ((1 - rho) / B) * sigma^2 diminui "
                "monotonicamente com B quando a correlação rho entre árvores é reduzida."
            ),
            failure_modes=(
                "falha_silenciosa_em_extrapolacao_ood",
                "vies_de_importancia_em_alta_cardinalidade",
                "subcalibracao_nas_caudas",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a9_random_forest_ood_extrapolation_guard",
                mechanism_removed="detector_ood_e_subamostragem_de_atributos",
                expected_failure="Predições saturadas com confiança indevida em entradas fora do fecho convexo",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.NFL,
                statement="Pelo teorema No Free Lunch, ensembles de árvores não extrapolam tendências monotônicas fora do suporte sem viés funcional explícito.",
                sample_complexity_condition="Suporte observado deve cobrir o domínio de inferência (OOD bloqueado)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A10",
            name="Support Vector Machines (SVM / KKT + Nyström)",
            family=AlgorithmFamily.F4,
            admission_gate=AdmissionGateId.A_G6,
            problem_class="Classificação de margem máxima em espaço linear ou RKHS",
            inductive_bias="Maximização de margem geométrica sob núcleo positivo-definido",
            invariant_derivation=(
                "Dualidade de Lagrange e condições KKT (alpha_i >= 0, y_i f(x_i) >= 1 - xi_i, "
                "folga complementar) caracterizam unicamente os vetores de suporte."
            ),
            failure_modes=(
                "degradacao_de_aproximacao_nystrom_posto_baixo",
                "vulnerabilidade_adversarial_l_inf",
                "descalibracao_de_escores_de_margem",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a10_svm_kkt_and_nystrom_decision_preservation",
                mechanism_removed="controle_de_margem_c_e_posto_nystrom",
                expected_failure="Violação de KKT e inversão de fronteira de decisão sob perturbações pequenas",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.VC,
                statement="Dimensão VC efetiva de classificadores com margem gamma em bola de raio R é limitada por min(d, ceil(R^2 / gamma^2)) + 1.",
                sample_complexity_condition="n >= O(((R^2 / gamma^2) + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A11",
            name="Gradient Boosted Decision Trees (GBDT)",
            family=AlgorithmFamily.F3,
            admission_gate=AdmissionGateId.A_G5,
            problem_class="Modelagem tabular aditiva de alta precisão com perdas diferenciáveis",
            inductive_bias="Descida de gradiente funcional sequencial com árvores rasas e shrinkage",
            invariant_derivation=(
                "Cada etapa ajusta o gradiente negativo -dL/dF(x_i) com taxa de aprendizado eta "
                "garantindo decréscimo monotônico da perda empírica regularizada."
            ),
            failure_modes=(
                "amplificacao_de_ruido_de_rotulo",
                "sobreajuste_por_numero_excessivo_de_arvores",
                "instabilidade_sob_perda_nao_robusta",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a11_gbdt_label_noise_robustness",
                mechanism_removed="shrinkage_early_stopping_e_perda_robusta",
                expected_failure="Ajuste catastrófico a rótulos corrompidos com explosão do erro em holdout",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.PAC,
                statement="Risco de generalização cresce com a norma L1 dos pesos de boosting e complexidade base das árvores.",
                sample_complexity_condition="n >= O((T_eff * d_tree + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A12",
            name="Calibrated Ensembles & Stacking",
            family=AlgorithmFamily.F3,
            admission_gate=AdmissionGateId.A_G5,
            problem_class="Combinação de modelos heterogêneos com garantias de calibração sob shift",
            inductive_bias="Meta-aprendizagem out-of-fold acoplada a recalibração pós-hoc e conformal prediction",
            invariant_derivation=(
                "Predições out-of-fold eliminam otimismo in-sample e conformal prediction garante "
                "cobertura marginal >= 1 - alpha sob permutabilidade (ou ponderada sob shift)."
            ),
            failure_modes=(
                "erosao_de_cobertura_sob_covariate_shift",
                "vazamento_entre_base_learners_e_meta_learner",
                "colapso_de_diversidade_do_ensemble",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a12_calibrated_ensemble_shift_coverage",
                mechanism_removed="recalibracao_out_of_fold_e_conformal_sob_shift",
                expected_failure="Erosão de cobertura conformal abaixo de 1 - alpha e aumento severo de ECE",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.NFL,
                statement="Nenhuma combinação de modelos preserva calibração sob shift arbitrário sem informação de razão de densidade ou monitoramento contínuo.",
                sample_complexity_condition="n_cal >= O(log(2/delta) / eps^2) no conjunto de calibração independente",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A13",
            name="K-Means (Multi-Restart + Hartigan)",
            family=AlgorithmFamily.F5,
            admission_gate=AdmissionGateId.A_G7,
            problem_class="Particionamento não supervisionado em clusters esféricos no espaço euclidiano",
            inductive_bias="Minimização da soma de distâncias quadráticas intra-cluster (WCSS)",
            invariant_derivation=(
                "Atualizações alternadas de atribuição e centroide (Lloyd/Hartigan) decrescem "
                "monotonicamente a função objetivo WCSS finita, garantindo convergência a ponto estacionário."
            ),
            failure_modes=(
                "minimo_local_ruim_por_inicializacao_unica",
                "sensibilidade_a_clusters_anisotropicos",
                "escolha_arbitraria_de_k_em_alta_dimensao",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a13_kmeans_multirestart_hartigan_high_dim",
                mechanism_removed="multiplos_restarts_kmeanspp_e_refinamento_hartigan",
                expected_failure="Aprisionamento em partições subótimas com WCSS significativamente maior",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.IDENTIFIABILITY,
                statement="Otimização global de K-Means é NP-difícil e a identificabilidade de clusters requer separação mínima entre centroides.",
                sample_complexity_condition="Separação entre centroides >= Omega(sqrt(d * log k / n))",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A14",
            name="Gaussian Mixture Models (GMM)",
            family=AlgorithmFamily.F5,
            admission_gate=AdmissionGateId.A_G7,
            problem_class="Estimação de densidade multimodal e agrupamento probabilístico suave",
            inductive_bias="Mistura finita de distribuições gaussianas estimada via EM regularizado",
            invariant_derivation=(
                "Desigualdade de Jensen no passo E-M garante acréscimo monotônico da "
                "log-verossimilhança penalizada com piso de covariância reg_covar > 0."
            ),
            failure_modes=(
                "singularidade_de_covariancia_colapso_de_componente",
                "label_switching_nao_identificavel",
                "sobreparametrizacao_em_alta_dimensao",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a14_gmm_covariance_regularization_singularity",
                mechanism_removed="regularizacao_de_covariancia_reg_covar",
                expected_failure="Log-verossimilhança divergindo para +infinito por colapso de componente em um único ponto",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.IDENTIFIABILITY,
                statement="Misturas gaussianas são identificáveis apenas a menos de permutação de rótulos e exigem n >> k d^2 para covariâncias completas.",
                sample_complexity_condition="n >= Omega(k * d^2 / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A15",
            name="Principal Component Analysis (PCA)",
            family=AlgorithmFamily.F5,
            admission_gate=AdmissionGateId.A_G7,
            problem_class="Redução de dimensionalidade linear e compressão por variância máxima",
            inductive_bias="Subespaço ortogonal de posto k que minimiza erro quadrático de reconstrução",
            invariant_derivation=(
                "Teorema de Eckart-Young-Mirsky prova que os k maiores autovetores da covariância "
                "centralizada minimizam ||X - X_k||_F sujeito a posto(X_k) <= k."
            ),
            failure_modes=(
                "rotacao_espuria_por_outliers",
                "colapso_de_eigengap_autovetores_instaveis",
                "nao_invariancia_a_escala_de_variaveis",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a15_pca_outlier_influence_diagnostics",
                mechanism_removed="diagnostico_de_influencia_de_outliers_e_centralizacao",
                expected_failure="Desvio angular severo da primeira componente principal sob único outlier extremo",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.IDENTIFIABILITY,
                statement="Teorema de Davis-Kahan limita estabilidade do subespaço inversamente ao eigengap (lambda_k - lambda_{k+1}).",
                sample_complexity_condition="n >= Omega(d / ((lambda_k - lambda_{k+1})^2 * eps^2))",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A16",
            name="Hidden Markov Models (HMM)",
            family=AlgorithmFamily.F5,
            admission_gate=AdmissionGateId.A_G7,
            problem_class="Modelagem sequencial latente discreta sob propriedade de Markov de primeira ordem",
            inductive_bias="Estados ocultos discretos com matriz de transição estacionária e emissões condicionalmente independentes",
            invariant_derivation=(
                "Algoritmo Forward-Backward e Baum-Welch maximizam monotonicamente a "
                "verossimilhança marginal; identificabilidade espectral exige posto cheio nas matrizes de transição e emissão."
            ),
            failure_modes=(
                "nao_identificabilidade_perto_da_fronteira_iid",
                "underflow_numerico_em_sequencias_longas",
                "especificacao_incorreta_do_numero_de_estados",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a16_hmm_identifiability_near_iid_boundary",
                mechanism_removed="teste_de_identificabilidade_de_posto_e_normalizacao_log",
                expected_failure="Recuperação espúria de matriz de transição quando colunas de emissão colapsam para i.i.d.",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.IDENTIFIABILITY,
                statement="Teorema de Kruskal/espectral exige posto completo da matriz de transição e emissões distintas; próximo à fronteira i.i.d. a complexidade explode.",
                sample_complexity_condition="n >= Omega(1 / (sigma_min(T)^2 * sigma_min(O)^2 * eps^2))",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A17",
            name="Bayesian Networks (DAG / d-Separation)",
            family=AlgorithmFamily.F2,
            admission_gate=AdmissionGateId.A_G4,
            problem_class="Inferência probabilística estruturada e raciocínio causal sob DAG",
            inductive_bias="Fatoração conjunta segundo independências condicionais de um grafo acíclico dirigido",
            invariant_derivation=(
                "Fatoração P(X_1..X_m) = prod_i P(X_i | Pa(X_i)) e critério de d-separação "
                "determinam exatamente as independências condicionais e conjuntos de ajuste."
            ),
            failure_modes=(
                "vies_de_confundidor_nao_observado",
                "vies_de_colisor_por_condicionamento_indevido",
                "equivalencia_de_markov_sem_intervencao",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a17_bayesian_network_d_separation_confounder",
                mechanism_removed="verificacao_de_d_separacao_e_ajuste_backdoor",
                expected_failure="Estimação causal invertida (paradoxo de Simpson) sob confundidor não ajustado",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.IDENTIFIABILITY,
                statement="Dados observacionais identificam apenas a classe de equivalência de Markov (CPDAG), nunca direção causal única sem intervenções ou restrições.",
                sample_complexity_condition="Identificabilidade causal exige critério backdoor/frontdoor ou dados intervencionais",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A18",
            name="Gaussian Processes (GP)",
            family=AlgorithmFamily.F2,
            admission_gate=AdmissionGateId.A_G4,
            problem_class="Regressão probabilística não paramétrica com quantificação explícita de incerteza",
            inductive_bias="Prior funcional gaussiano determinado por núcleo de covariância positivo-definido",
            invariant_derivation=(
                "Condicionamento gaussiano fechado fornece média e variância posteriores exatas "
                "com matriz de Gram K + sigma_n^2 I definida positiva."
            ),
            failure_modes=(
                "subcobertura_de_ic_em_dados_nao_estacionarios",
                "mal_condicionamento_numerico_sem_jitter",
                "especificacao_incorreta_do_kernel",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a18_gp_nonstationary_interval_coverage",
                mechanism_removed="calibracao_conformal_de_intervalos_e_jitter",
                expected_failure="Cobertura empírica de intervalos de credibilidade muito abaixo do nível nominal em regimes não estacionários",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.PAC,
                statement="Taxa de convergência depende do ganho de informação gamma_n do kernel no RKHS correspondente.",
                sample_complexity_condition="Erro médio limitado por O(sqrt(gamma_n / n)) sob kernel bem especificado",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A19",
            name="Multi-Layer Perceptron (MLP / TorchLean VJP)",
            family=AlgorithmFamily.F6,
            admission_gate=AdmissionGateId.A_G8,
            problem_class="Aproximação universal supervisionada em dados vetoriais não lineares",
            inductive_bias="Composição hierárquica de camadas afins e não linearidades diferenciáveis",
            invariant_derivation=(
                "Regra da cadeia via VJP (vector-Jacobian product) e limites intervalares/CROWN "
                "derivam gradientes exatos e envelopes verificáveis de saída."
            ),
            failure_modes=(
                "explosao_ou_desvanecimento_de_gradiente",
                "instabilidade_adversarial_local",
                "superconfianca_fora_da_distribuicao",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a19_mlp_vjp_and_bound_verification",
                mechanism_removed="verificacao_vjp_e_controle_de_norma_espectral",
                expected_failure="Divergência numérica de gradientes e violação de envelope de saída verificado",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.VC,
                statement="Redes ReLU com W pesos e profundidade L possuem dimensão VC O(W L log W) (Bartlett et al.).",
                sample_complexity_condition="n >= O((W * L * log W + log(1/delta)) / eps^2)",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A20",
            name="Convolutional / Robust Vision Networks",
            family=AlgorithmFamily.F6,
            admission_gate=AdmissionGateId.A_G8,
            problem_class="Percepção visual espacial sob perturbações limitadas em norma L_p",
            inductive_bias="Equivariância translacional local com compartilhamento de pesos e treino robusto",
            invariant_derivation=(
                "Certificação por interpretação abstrata (CROWN/LiRPA) deriva margem robusta "
                "e obriga relato explícito do vanilla_gap frente ao modelo padrão."
            ),
            failure_modes=(
                "vulnerabilidade_a_perturbacoes_l_inf",
                "vanilla_gap_oculto_em_modelos_robustos",
                "degradacao_sob_corrupcao_de_dominio",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a20_cnn_robustness_and_vanilla_gap_report",
                mechanism_removed="verificacao_robusta_e_relato_obrigatorio_de_vanilla_gap",
                expected_failure="Acurácia adversarial colapsando sob PGD ou ocultação de perda de acurácia limpa",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.PAC,
                statement="Acurácia robusta certificada sofre trade-off inevitável com acurácia limpa (vanilla_gap típico -7.7 a -29.5 pp) e maior complexidade amostral.",
                sample_complexity_condition="n_robusto >= Omega(sqrt(d) * n_padrao) sob perturbações L_inf",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A21",
            name="Recurrent & State-Space Sequence Models",
            family=AlgorithmFamily.F6,
            admission_gate=AdmissionGateId.A_G8,
            problem_class="Modelagem temporal e dependências de longo alcance em sequências",
            inductive_bias="Estado latente recorrente com controle de espectro (gates / parametrização estável)",
            invariant_derivation=(
                "Raio espectral controlado rho(A) <= 1 em transições de estado preserva "
                "estabilidade BIBO e impede explosão exponencial de gradientes em horizontes longos."
            ),
            failure_modes=(
                "esquecimento_em_sequencia_longa",
                "explosao_de_gradiente_bptt",
                "acumulo_de_deriva_autoregressiva",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a21_sequence_long_horizon_memory_retention",
                mechanism_removed="controle_espectral_e_gating_de_memoria",
                expected_failure="Perda completa de recuperação de token inicial além de horizonte curto",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.PAC,
                statement="Capacidade de memória finita de estado d_h limita informação mútua retida a O(d_h) bits sem acesso externo.",
                sample_complexity_condition="Dimensão de estado d_h deve escalar com a entropia da dependência de longo alcance",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A22",
            name="Transformers / Self-Attention",
            family=AlgorithmFamily.F6,
            admission_gate=AdmissionGateId.A_G8,
            problem_class="Roteamento contextual dinâmico em sequências estruturadas e linguagem",
            inductive_bias="Atenção escalada por produto interno com normalização residual e estabilidade QK",
            invariant_derivation=(
                "Escalonamento 1/sqrt(d_k), normalização QK e interpretação abstrata parametrizada "
                "de softmax limitam a constante de Lipschitz da camada de atenção."
            ),
            failure_modes=(
                "colapso_de_entropia_de_atencao",
                "instabilidade_de_logits_sem_qk_norm",
                "alucinacao_sob_extrapolacao_de_comprimento",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a22_transformer_attention_abstract_interpretation",
                mechanism_removed="normalizacao_qk_e_interpretacao_abstrata_de_atencao",
                expected_failure="Colapso de atenção para rank-1 e violação dos limites formais de perturbação",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.NFL,
                statement="Sem viés posicional e verificação de atenção, Transformers de profundidade fixa não generalizam algoritmos recursivos arbitrários fora do comprimento de treino.",
                sample_complexity_condition="Verificação por interpretação abstrata obrigatória no comprimento operacional alvo",
            ),
        ),
        AlgorithmCardV1(
            algorithm_id="A23",
            name="Deep Reinforcement Learning (Verified Policy)",
            family=AlgorithmFamily.F7,
            admission_gate=AdmissionGateId.A_G8,
            problem_class="Controle sequencial sob incerteza modelado como MDP com restrições de segurança",
            inductive_bias="Otimização de retorno acumulado sob escudo de verificação formal/probabilística",
            invariant_derivation=(
                "Equação de Bellman ótima acoplada a verificação probabilística/formal (escudo de "
                "invariantes de segurança) limita a probabilidade de transição para estados inseguros."
            ),
            failure_modes=(
                "exploracao_insegura_em_ambiente_real",
                "reward_hacking_por_especificacao_incompleta",
                "divergencia_off_policy_triade_mortal",
            ),
            adversarial_test=AdversarialMechanismTest(
                test_name="test_a23_deep_rl_policy_formal_shield_verification",
                mechanism_removed="verificacao_formal_probabilistica_da_politica_rl",
                expected_failure="Execução de ações que violam invariantes de segurança sob exploração ou shift de recompensa",
            ),
            impossibility_bound=ImpossibilityBound(
                kind=ImpossibilityBoundKind.NFL,
                statement="Em MDPs sem estrutura conhecida, nenhum algoritmo evita arrependimento Omega(sqrt(H S A T)) ou violações de segurança sem verificação pré-deploy.",
                sample_complexity_condition="n_episodios >= Omega(H^2 * S * A / eps^2) + verificação pré-deploy obrigatória",
            ),
        ),
    )


def build_canonical_competence_graph() -> CompetenceGraph:
    """Constrói e verifica o grafo acíclico canônico inicial cobrindo `A1..A23` (`F1..F7`)."""
    graph = CompetenceGraph(
        cards=_build_canonical_cards(),
        edges=CANONICAL_COMPETENCE_EDGES,
    )
    verify_competence_graph(graph, require_full_catalog=True)
    return graph
