"""Contratos e gates da Arquitetura de Competência Algorítmica AGI-Grade (AACA).

Define os contratos de `AlgorithmCard` v1, derivação automática de `epistemic_state`
a partir de artefatos (AACA-I9 / Seam S4), proibição de aprovação por inferência
entre gates (AACA-I12) e os portões fail-closed:

- `A-G1` (Família F1 Lineares — `A1, A2, A6, A7`):
  - `A1`: ortogonalidade de resíduo/projeção e detecção de alta alavancagem (leverage);
  - `A2`: verificação de posto numérico, colinearidade e regime subdeterminado (`p > n`);
  - `A6`: padronização de escala em regressão Ridge e invariância sob reescalonamento;
  - `A7`: estabilidade de suporte em regressão Lasso via reamostragem determinística.
- `A-G3` (Família F2 Instância / Probabilístico — `A4, A5`):
  - `A4`: maldição da dimensionalidade em KNN ($n^{-1/d}$) e concentração de distâncias;
  - `A5`: calibração ECE + ponderação por Informação Mútua (HEB-NB) para features duplicadas.
- `A-G4` (Família F2 Estrutura / Incerteza — `A17, A18`):
  - `A17`: d-separação exata em DAGs bayesianos contra confundidor oculto e viés de colisor;
  - `A18`: cobertura conformal em Processo Gaussiano (GP) sob dados não estacionários.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from statistics import NormalDist
from typing import Any, Protocol, runtime_checkable

AACA_SCHEMA_VERSION = "arkhe.aaca-gates.v1"
_AACA_PROOF_DOMAIN = "ARKHE:AACA:GATE_DECISION:v1:"


class AlgorithmId(str, Enum):
    """Identificadores canônicos dos algoritmos AACA cobertos pelos gates."""

    A1 = "A1"  # Regressão Linear (OLS / ortogonalidade e leverage)
    A2 = "A2"  # Posto / Colinearidade (incl. p > n)
    A4 = "A4"  # KNN (dimensionalidade n^{-1/d})
    A5 = "A5"  # Naive Bayes / HEB-NB (ECE + MI em features duplicadas)
    A6 = "A6"  # Ridge Regression (padronização de escala)
    A7 = "A7"  # Lasso Regression (estabilidade de suporte)
    A17 = "A17"  # Bayesian Networks (d-separação contra confundidor oculto)
    A18 = "A18"  # Gaussian Processes (cobertura conformal não estacionária)


class AlgorithmFamily(str, Enum):
    """Famílias algorítmicas canônicas da AACA."""

    F1_LINEAR = "F1"
    F2_INSTANCE_PROBABILISTIC = "F2"


class GateId(str, Enum):
    """Portões de admissão algorítmica AACA."""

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
    """Estado epistêmico derivado exclusivamente de artefatos de evidência (AACA-I9 / S4)."""

    UNVERIFIED = "UNVERIFIED"
    EMPIRICALLY_VALIDATED = "EMPIRICALLY_VALIDATED"
    CALIBRATED_AND_CONFORMAL = "CALIBRATED_AND_CONFORMAL"
    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"


class ImpossibilityBoundType(str, Enum):
    """Tipo de limite teórico de impossibilidade declarado no AlgorithmCard (AACA-I3)."""

    VC = "VC"
    PAC = "PAC"
    IDENTIFICATION = "identification"
    NFL = "NFL"


class AacaGateStatus(str, Enum):
    """Vereditos determinísticos e fail-closed dos gates AACA."""

    ADMITTED = "ADMITTED"
    REJECTED_INVALID_INPUT = "REJECTED_INVALID_INPUT"
    REJECTED_MISSING_ALGORITHM_CARD = "REJECTED_MISSING_ALGORITHM_CARD"
    REJECTED_MISSING_DERIVATION = "REJECTED_MISSING_DERIVATION"
    REJECTED_UNTESTED_MECHANISM = "REJECTED_UNTESTED_MECHANISM"
    REJECTED_MISSING_INDUCTIVE_BIAS = "REJECTED_MISSING_INDUCTIVE_BIAS"
    REJECTED_IMPOSSIBILITY_BOUND = "REJECTED_IMPOSSIBILITY_BOUND"
    REJECTED_UNLABELED_CLAIM = "REJECTED_UNLABELED_CLAIM"
    REJECTED_GATE_INFERENCE = "REJECTED_GATE_INFERENCE"
    REJECTED_ORTHOGONALITY_VIOLATION = "REJECTED_ORTHOGONALITY_VIOLATION"
    REJECTED_HIGH_LEVERAGE = "REJECTED_HIGH_LEVERAGE"
    REJECTED_UNDERDETERMINED_P_GT_N = "REJECTED_UNDERDETERMINED_P_GT_N"
    REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY = "REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY"
    REJECTED_RIDGE_SCALE_SENSITIVITY = "REJECTED_RIDGE_SCALE_SENSITIVITY"
    REJECTED_LASSO_SUPPORT_INSTABILITY = "REJECTED_LASSO_SUPPORT_INSTABILITY"
    REJECTED_KNN_CURSE_OF_DIMENSIONALITY = "REJECTED_KNN_CURSE_OF_DIMENSIONALITY"
    REJECTED_CALIBRATION_ECE_EXCEEDED = "REJECTED_CALIBRATION_ECE_EXCEEDED"
    REJECTED_CYCLIC_GRAPH = "REJECTED_CYCLIC_GRAPH"
    REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR = "REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR"
    REJECTED_COVERAGE_EROSION = "REJECTED_COVERAGE_EROSION"


class AacaGateError(ValueError):
    """Erro fail-closed em contratos ou avaliação de gates AACA."""

    def __init__(self, status: AacaGateStatus, message: str) -> None:
        self.status = status
        super().__init__(f"[{status.value}] {message}")


@dataclass(frozen=True, slots=True)
class InvariantSpec:
    """Invariante matemático declarado e derivado (AACA-I1)."""

    statement: str
    derivation: str
    invariant_type: str


@dataclass(frozen=True, slots=True)
class AdversarialTestSpec:
    """Especificação de teste adversarial com mecanismo explicitamente removível (AACA-I2 / S1)."""

    name: str
    mechanism_removed: str
    expected_failure: str


@dataclass(frozen=True, slots=True)
class ImpossibilityBoundSpec:
    """Limite de impossibilidade declarado e confrontado com o tamanho amostral real (AACA-I3)."""

    bound_type: ImpossibilityBoundType
    expression: str
    min_required_n: int
    observed_n: int


@dataclass(frozen=True, slots=True)
class EceReport:
    """Relatório de erro esperado de calibração (ECE) por bins (AACA-I4 / S3)."""

    ece: float
    max_allowed_ece: float
    num_bins: int
    sample_count: int
    bin_gaps: tuple[float, ...] = ()

    @property
    def calibrated(self) -> bool:
        return self.ece <= self.max_allowed_ece


@dataclass(frozen=True, slots=True)
class ConformalCoverageReport:
    """Relatório de cobertura conformal sob regime não estacionário / shift (AACA-I11 / S3)."""

    empirical_coverage: float
    target_coverage: float
    tolerance: float
    quantile_hat: float
    calibration_n: int
    test_n: int
    under_shift: bool = True

    @property
    def coverage_preserved(self) -> bool:
        return self.empirical_coverage >= (self.target_coverage - self.tolerance)


@dataclass(frozen=True, slots=True)
class EvidenceArtifact:
    """Evidência objetiva que fundamenta a derivação do estado epistêmico (AACA-I9 / S4)."""

    artifact_hash: str
    empirical_passed: bool = False
    ece_report: EceReport | None = None
    conformal_coverage: ConformalCoverageReport | None = None
    formal_proof: str | None = None
    verified_gates: tuple[GateId, ...] = ()
    metrics: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class AlgorithmCard:
    """Contrato `AlgorithmCard` v1 exigido pelo Plano A da AACA."""

    algorithm_id: AlgorithmId
    family: AlgorithmFamily
    invariant: InvariantSpec
    failure_modes: tuple[str, ...]
    adversarial_test: AdversarialTestSpec
    impossibility_bound: ImpossibilityBoundSpec
    problem_class: str
    inductive_bias: str
    gate: GateId
    evidence: EvidenceArtifact
    claimed_epistemic_state: EpistemicState | None = None
    schema_version: str = AACA_SCHEMA_VERSION

    @property
    def epistemic_state(self) -> EpistemicState:
        """Deriva `epistemic_state` exclusivamente dos artefatos de evidência."""
        return derive_epistemic_state(self.evidence)


@dataclass(frozen=True, slots=True)
class AacaGateDecision:
    """Decisão imutável e auditável emitida por um gate AACA (`A-G1`, `A-G3` ou `A-G4`)."""

    gate_id: GateId
    algorithm_id: AlgorithmId
    admitted: bool
    status: AacaGateStatus
    epistemic_state: EpistemicState
    reason: str
    proof_hash: str
    diagnostics: Mapping[str, Any] = field(default_factory=dict)
    ece_report: EceReport | None = None
    conformal_coverage: ConformalCoverageReport | None = None


# ---------------------------------------------------------------------------
# Contratos de entrada dos gates A-G1, A-G3 e A-G4
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LinearLeverageInput:
    """Entrada para avaliação `A1` (ortogonalidade de resíduo/projeção e leverage)."""

    design_matrix: Sequence[Sequence[float]]
    targets: Sequence[float]
    max_orthogonality_residual: float = 1e-6
    leverage_multiplier: float = 3.0
    max_leverage_cap: float = 0.85
    enforce_leverage_guard: bool = True


@dataclass(frozen=True, slots=True)
class CollinearityRankInput:
    """Entrada para avaliação `A2` (posto numérico, colinearidade e regime p > n)."""

    design_matrix: Sequence[Sequence[float]]
    rank_tol: float = 1e-8
    max_condition_number: float = 1e4


@dataclass(frozen=True, slots=True)
class RidgeScaleInput:
    """Entrada para avaliação `A6` (padronização de escala em regressão Ridge)."""

    design_matrix: Sequence[Sequence[float]]
    targets: Sequence[float]
    alpha: float = 1.0
    standardize: bool = True
    perturbation_scales: Sequence[float] | None = None
    max_prediction_drift: float = 1e-6


@dataclass(frozen=True, slots=True)
class LassoSupportInput:
    """Entrada para avaliação `A7` (estabilidade de suporte em regressão Lasso)."""

    design_matrix: Sequence[Sequence[float]]
    targets: Sequence[float]
    alpha: float = 0.1
    n_resamples: int = 12
    subsample_fraction: float = 0.8
    min_support_stability: float = 0.75
    support_threshold: float = 1e-3
    seed: int = 42


@dataclass(frozen=True, slots=True)
class KnnDimensionalityInput:
    """Entrada para avaliação `A4` (dimensionalidade KNN n^{-1/d} e concentração)."""

    samples: Sequence[Sequence[float]]
    target_resolution: float = 0.35
    max_dimensionality_rate: float = 0.45
    max_distance_concentration: float = 0.85


@dataclass(frozen=True, slots=True)
class HebNbCalibrationInput:
    """Entrada para avaliação `A5` (calibração ECE + ponderação MI HEB-NB)."""

    train_features: Sequence[Sequence[float]]
    train_labels: Sequence[int]
    eval_features: Sequence[Sequence[float]]
    eval_labels: Sequence[int]
    use_mi_weighting: bool = True
    num_feature_bins: int = 5
    num_ece_bins: int = 10
    max_ece: float = 0.10


@dataclass(frozen=True, slots=True)
class BayesianNetworkQueryInput:
    """Entrada para avaliação `A17` (d-separação em DAG bayesiano contra confundidor oculto)."""

    nodes: Sequence[str]
    edges: Sequence[tuple[str, str]]
    treatment: str
    outcome: str
    conditioning_set: Sequence[str] = ()
    latent_nodes: Sequence[str] = ()


@dataclass(frozen=True, slots=True)
class GpConformalInput:
    """Entrada para avaliação `A18` (cobertura conformal em GP sob dados não estacionários)."""

    train_x: Sequence[Sequence[float]]
    train_y: Sequence[float]
    cal_x: Sequence[Sequence[float]]
    cal_y: Sequence[float]
    test_x: Sequence[Sequence[float]]
    test_y: Sequence[float]
    length_scale: float = 1.0
    signal_variance: float = 1.0
    noise_variance: float = 0.05
    alpha: float = 0.10
    coverage_tolerance: float = 0.05
    use_conformal: bool = True


# ---------------------------------------------------------------------------
# Contratos de derivação epistêmica e protocolos dos gates
# ---------------------------------------------------------------------------


def derive_epistemic_state(evidence: EvidenceArtifact) -> EpistemicState:
    """Deriva `epistemic_state` exclusivamente a partir do artefato de evidência (AACA-I9 / S4)."""
    if evidence.formal_proof and evidence.formal_proof.strip():
        return EpistemicState.FORMALLY_VERIFIED
    has_ece = evidence.ece_report is not None and evidence.ece_report.calibrated
    has_conformal = (
        evidence.conformal_coverage is not None and evidence.conformal_coverage.coverage_preserved
    )
    if evidence.empirical_passed and (has_ece or has_conformal):
        return EpistemicState.CALIBRATED_AND_CONFORMAL
    if evidence.empirical_passed:
        return EpistemicState.EMPIRICALLY_VALIDATED
    return EpistemicState.UNVERIFIED


@runtime_checkable
class Ag1LinearGateProtocol(Protocol):
    """Protocolo do gate `A-G1` para família linear (`A1, A2, A6, A7`)."""

    def evaluate_a1_leverage(
        self, card: AlgorithmCard, data: LinearLeverageInput
    ) -> AacaGateDecision: ...

    def evaluate_a2_rank_collinearity(
        self, card: AlgorithmCard, data: CollinearityRankInput
    ) -> AacaGateDecision: ...

    def evaluate_a6_ridge_scale(
        self, card: AlgorithmCard, data: RidgeScaleInput
    ) -> AacaGateDecision: ...

    def evaluate_a7_lasso_support(
        self, card: AlgorithmCard, data: LassoSupportInput
    ) -> AacaGateDecision: ...


@runtime_checkable
class Ag3InstanceProbabilisticGateProtocol(Protocol):
    """Protocolo do gate `A-G3` para instância e probabilístico (`A4, A5`)."""

    def evaluate_a4_knn_dimensionality(
        self, card: AlgorithmCard, data: KnnDimensionalityInput
    ) -> AacaGateDecision: ...

    def evaluate_a5_heb_nb_ece(
        self, card: AlgorithmCard, data: HebNbCalibrationInput
    ) -> AacaGateDecision: ...


@runtime_checkable
class Ag4StructureUncertaintyGateProtocol(Protocol):
    """Protocolo do gate `A-G4` para estrutura causal e incerteza (`A17, A18`)."""

    def evaluate_a17_d_separation(
        self, card: AlgorithmCard, data: BayesianNetworkQueryInput
    ) -> AacaGateDecision: ...

    def evaluate_a18_gp_conformal(
        self, card: AlgorithmCard, data: GpConformalInput
    ) -> AacaGateDecision: ...


# ---------------------------------------------------------------------------
# Validação fail-closed de AlgorithmCard v1 e proof_hash canônico
# ---------------------------------------------------------------------------

_EPISTEMIC_RANK: dict[EpistemicState, int] = {
    EpistemicState.UNVERIFIED: 0,
    EpistemicState.EMPIRICALLY_VALIDATED: 1,
    EpistemicState.CALIBRATED_AND_CONFORMAL: 2,
    EpistemicState.FORMALLY_VERIFIED: 3,
}

_EXPECTED_FAMILY_BY_ALGORITHM: dict[AlgorithmId, AlgorithmFamily] = {
    AlgorithmId.A1: AlgorithmFamily.F1_LINEAR,
    AlgorithmId.A2: AlgorithmFamily.F1_LINEAR,
    AlgorithmId.A6: AlgorithmFamily.F1_LINEAR,
    AlgorithmId.A7: AlgorithmFamily.F1_LINEAR,
    AlgorithmId.A4: AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
    AlgorithmId.A5: AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
    AlgorithmId.A17: AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
    AlgorithmId.A18: AlgorithmFamily.F2_INSTANCE_PROBABILISTIC,
}


def _compute_decision_proof_hash(
    *,
    gate_id: GateId,
    algorithm_id: AlgorithmId,
    admitted: bool,
    status: AacaGateStatus,
    epistemic_state: EpistemicState,
    card_artifact_hash: str,
    diagnostics: Mapping[str, Any],
) -> str:
    payload = {
        "schema_version": AACA_SCHEMA_VERSION,
        "gate_id": gate_id.value,
        "algorithm_id": algorithm_id.value,
        "admitted": admitted,
        "status": status.value,
        "epistemic_state": epistemic_state.value,
        "card_artifact_hash": card_artifact_hash,
        "diagnostics": diagnostics,
    }
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(_AACA_PROOF_DOMAIN.encode("utf-8") + encoded).hexdigest()


def _make_decision(
    *,
    gate_id: GateId,
    algorithm_id: AlgorithmId,
    admitted: bool,
    status: AacaGateStatus,
    epistemic_state: EpistemicState,
    reason: str,
    card_artifact_hash: str,
    diagnostics: Mapping[str, Any] | None = None,
    ece_report: EceReport | None = None,
    conformal_coverage: ConformalCoverageReport | None = None,
) -> AacaGateDecision:
    diag = dict(diagnostics or {})
    proof_hash = _compute_decision_proof_hash(
        gate_id=gate_id,
        algorithm_id=algorithm_id,
        admitted=admitted,
        status=status,
        epistemic_state=epistemic_state,
        card_artifact_hash=card_artifact_hash,
        diagnostics=diag,
    )
    return AacaGateDecision(
        gate_id=gate_id,
        algorithm_id=algorithm_id,
        admitted=admitted,
        status=status,
        epistemic_state=epistemic_state,
        reason=reason,
        proof_hash=proof_hash,
        diagnostics=diag,
        ece_report=ece_report,
        conformal_coverage=conformal_coverage,
    )


def validate_algorithm_card(
    card: AlgorithmCard | None,
    *,
    expected_gate: GateId,
    expected_algorithm_id: AlgorithmId,
) -> AacaGateDecision | None:
    """Valida invariantes transversais do `AlgorithmCard` v1 (AACA-I1..I3, I8, I9, I12).

    Retorna ``None`` quando o cartão está válido ou um ``AacaGateDecision`` de rejeição
    fail-closed quando qualquer invariante obrigatório é violado.
    """
    if not isinstance(card, AlgorithmCard):
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_MISSING_ALGORITHM_CARD,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason="Avaliação rejeitada: AlgorithmCard v1 obrigatório está ausente.",
            card_artifact_hash="",
        )

    artifact_hash = (
        card.evidence.artifact_hash if isinstance(card.evidence, EvidenceArtifact) else ""
    )
    derived_state = derive_epistemic_state(card.evidence)

    # AACA-I12: proibição de aprovação por inferência entre gates
    if card.gate is not expected_gate:
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_GATE_INFERENCE,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason=(
                f"Proibida inferência entre gates (AACA-I12): cartão declarado para "
                f"{card.gate.value}, mas gate exigido é {expected_gate.value}."
            ),
            card_artifact_hash=artifact_hash,
            diagnostics={"card_gate": card.gate.value, "expected_gate": expected_gate.value},
        )

    if card.algorithm_id is not expected_algorithm_id:
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_INVALID_INPUT,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason=(
                f"AlgorithmCard incompatível: cartão é {card.algorithm_id.value}, "
                f"mas avaliador exige {expected_algorithm_id.value}."
            ),
            card_artifact_hash=artifact_hash,
        )

    expected_family = _EXPECTED_FAMILY_BY_ALGORITHM.get(expected_algorithm_id)
    if expected_family is not None and card.family is not expected_family:
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_INVALID_INPUT,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason=(
                f"Família algorítmica inválida para {expected_algorithm_id.value}: "
                f"esperado {expected_family.value}, recebido {card.family.value}."
            ),
            card_artifact_hash=artifact_hash,
        )

    # AACA-I1: invariante declarado e derivado
    if not card.invariant.statement.strip() or not card.invariant.derivation.strip():
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_MISSING_DERIVATION,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason="Invariante sem enunciado ou derivação explícita (AACA-I1).",
            card_artifact_hash=artifact_hash,
        )

    # Modos de falha nomeados
    if not card.failure_modes or not all(m.strip() for m in card.failure_modes):
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_INVALID_INPUT,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason="AlgorithmCard exige modos de falha nomeados e não vazios.",
            card_artifact_hash=artifact_hash,
        )

    # AACA-I2 / Seam S1: adversarial_test com mechanism_removed obrigatório
    if (
        not card.adversarial_test.name.strip()
        or not card.adversarial_test.mechanism_removed.strip()
        or not card.adversarial_test.expected_failure.strip()
    ):
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_UNTESTED_MECHANISM,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason="Teste adversarial sem mechanism_removed ou expected_failure (AACA-I2 / S1).",
            card_artifact_hash=artifact_hash,
        )

    # AACA-I8: NFL explícito (problem_class + inductive_bias)
    if not card.problem_class.strip() or not card.inductive_bias.strip():
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_MISSING_INDUCTIVE_BIAS,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason="AlgorithmCard exige problem_class e inductive_bias explícitos (AACA-I8).",
            card_artifact_hash=artifact_hash,
        )

    # AACA-I3: limite de impossibilidade comparado com n real
    bound = card.impossibility_bound
    if not bound.expression.strip() or bound.min_required_n <= 0 or bound.observed_n <= 0:
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_IMPOSSIBILITY_BOUND,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason="Limite de impossibilidade inválido ou ausente (AACA-I3).",
            card_artifact_hash=artifact_hash,
        )
    if bound.observed_n < bound.min_required_n:
        return _make_decision(
            gate_id=expected_gate,
            algorithm_id=expected_algorithm_id,
            admitted=False,
            status=AacaGateStatus.REJECTED_IMPOSSIBILITY_BOUND,
            epistemic_state=EpistemicState.UNVERIFIED,
            reason=(
                f"Tamanho amostral observado ({bound.observed_n}) abaixo do mínimo teórico "
                f"exigido ({bound.min_required_n}) pelo limite {bound.bound_type.value} (AACA-I3)."
            ),
            card_artifact_hash=artifact_hash,
            diagnostics={
                "bound_type": bound.bound_type.value,
                "min_required_n": bound.min_required_n,
                "observed_n": bound.observed_n,
            },
        )

    # AACA-I9 / Seam S4: epistemic_state derivado do artefato, nunca inflado manualmente
    if card.claimed_epistemic_state is not None:
        if _EPISTEMIC_RANK[card.claimed_epistemic_state] > _EPISTEMIC_RANK[derived_state]:
            return _make_decision(
                gate_id=expected_gate,
                algorithm_id=expected_algorithm_id,
                admitted=False,
                status=AacaGateStatus.REJECTED_UNLABELED_CLAIM,
                epistemic_state=derived_state,
                reason=(
                    f"Estado epistêmico reivindicado ({card.claimed_epistemic_state.value}) "
                    f"excede o derivado do artefato ({derived_state.value}) (AACA-I9 / S4)."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics={
                    "claimed_epistemic_state": card.claimed_epistemic_state.value,
                    "derived_epistemic_state": derived_state.value,
                },
            )

    return None


# ---------------------------------------------------------------------------
# Primitivas matemáticas determinísticas (Python stdlib puro)
# ---------------------------------------------------------------------------


def _validate_matrix(matrix: Sequence[Sequence[float]]) -> list[list[float]] | None:
    if not matrix:
        return None
    n_cols = len(matrix[0])
    if n_cols == 0:
        return None
    out: list[list[float]] = []
    for row in matrix:
        if len(row) != n_cols:
            return None
        parsed: list[float] = []
        for val in row:
            fval = float(val)
            if not math.isfinite(fval):
                return None
            parsed.append(fval)
        out.append(parsed)
    return out


def _validate_vector(vec: Sequence[float]) -> list[float] | None:
    if not vec:
        return None
    out: list[float] = []
    for val in vec:
        fval = float(val)
        if not math.isfinite(fval):
            return None
        out.append(fval)
    return out


def _transpose(mat: list[list[float]]) -> list[list[float]]:
    n_rows = len(mat)
    n_cols = len(mat[0])
    return [[mat[r][c] for r in range(n_rows)] for c in range(n_cols)]


def _matmul(a: list[list[float]], b: list[list[float]]) -> list[list[float]]:
    n_rows = len(a)
    inner = len(a[0])
    n_cols = len(b[0])
    out = [[0.0] * n_cols for _ in range(n_rows)]
    for i in range(n_rows):
        row_a = a[i]
        row_out = out[i]
        for k in range(inner):
            aik = row_a[k]
            row_b = b[k]
            for j in range(n_cols):
                row_out[j] += aik * row_b[j]
    return out


def _matvec(mat: list[list[float]], vec: list[float]) -> list[float]:
    return [sum(a * b for a, b in zip(row, vec, strict=True)) for row in mat]


def _dot(u: Sequence[float], v: Sequence[float]) -> float:
    return sum(a * b for a, b in zip(u, v, strict=True))


def _solve_linear_system(
    a: list[list[float]], b: list[float], tol: float = 1e-12
) -> list[float] | None:
    """Resolve Ax = b via eliminação gaussiana com pivoteamento parcial."""
    n = len(a)
    aug = [list(a[i]) + [b[i]] for i in range(n)]
    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        pivot_val = aug[pivot_row][col]
        if abs(pivot_val) < tol:
            return None
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        inv_pivot = 1.0 / aug[col][col]
        row_c = aug[col]
        for j in range(col, n + 1):
            row_c[j] *= inv_pivot
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor != 0.0:
                row_r = aug[r]
                for j in range(col, n + 1):
                    row_r[j] -= factor * row_c[j]
    return [aug[i][n] for i in range(n)]


def _invert_matrix(a: list[list[float]], tol: float = 1e-12) -> list[list[float]] | None:
    """Inverte matriz quadrada via Gauss-Jordan com pivoteamento parcial."""
    n = len(a)
    aug = [list(a[i]) + [1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]
    for col in range(n):
        pivot_row = max(range(col, n), key=lambda r: abs(aug[r][col]))
        if abs(aug[pivot_row][col]) < tol:
            return None
        if pivot_row != col:
            aug[col], aug[pivot_row] = aug[pivot_row], aug[col]
        inv_pivot = 1.0 / aug[col][col]
        row_c = aug[col]
        for j in range(2 * n):
            row_c[j] *= inv_pivot
        for r in range(n):
            if r == col:
                continue
            factor = aug[r][col]
            if factor != 0.0:
                row_r = aug[r]
                for j in range(2 * n):
                    row_r[j] -= factor * row_c[j]
    return [row[n:] for row in aug]


def _cholesky(a: list[list[float]]) -> list[list[float]] | None:
    """Decomposição de Cholesky L tal que L @ L^T = A para matriz simétrica PD."""
    n = len(a)
    lower = [[0.0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i + 1):
            s = sum(lower[i][k] * lower[j][k] for k in range(j))
            if i == j:
                diag = a[i][i] - s
                if diag <= 1e-15:
                    return None
                lower[i][j] = math.sqrt(diag)
            else:
                lower[i][j] = (a[i][j] - s) / lower[j][j]
    return lower


def _solve_cholesky(lower: list[list[float]], b: list[float]) -> list[float]:
    n = len(lower)
    y = [0.0] * n
    for i in range(n):
        s = sum(lower[i][k] * y[k] for k in range(i))
        y[i] = (b[i] - s) / lower[i][i]
    x = [0.0] * n
    for i in range(n - 1, -1, -1):
        s = sum(lower[k][i] * x[k] for k in range(i + 1, n))
        x[i] = (y[i] - s) / lower[i][i]
    return x


def _solve_lower_triangular(lower: list[list[float]], b: list[float]) -> list[float]:
    n = len(lower)
    y = [0.0] * n
    for i in range(n):
        s = sum(lower[i][k] * y[k] for k in range(i))
        y[i] = (b[i] - s) / lower[i][i]
    return y


def _qr_column_pivoted_rank_and_cond(
    x: list[list[float]], rank_tol: float
) -> tuple[int, float, list[float]]:
    """Gram-Schmidt modificado com pivoteamento de colunas para posto numérico e cond(X)."""
    n_rows = len(x)
    n_cols = len(x[0])
    cols = [[x[r][c] for r in range(n_rows)] for c in range(n_cols)]
    diag_r: list[float] = []
    remaining = list(range(n_cols))

    for _ in range(min(n_rows, n_cols)):
        norms = [math.sqrt(sum(v * v for v in cols[idx])) for idx in remaining]
        best_pos = max(range(len(remaining)), key=lambda i: norms[i])
        best_norm = norms[best_pos]
        best_col_idx = remaining.pop(best_pos)
        diag_r.append(best_norm)
        if best_norm <= rank_tol:
            continue
        q = [v / best_norm for v in cols[best_col_idx]]
        for idx in remaining:
            proj = _dot(q, cols[idx])
            cols[idx] = [v - proj * qi for v, qi in zip(cols[idx], q, strict=True)]

    max_diag = max(diag_r) if diag_r else 0.0
    threshold = max(rank_tol, max_diag * rank_tol)
    rank = sum(1 for d in diag_r if d > threshold)
    if rank < n_cols or not diag_r or min(diag_r) <= threshold:
        cond = math.inf
    else:
        cond = max_diag / min(diag_r)
    return rank, cond, diag_r


def _fit_ridge(
    x: list[list[float]], y: list[float], *, alpha: float, standardize: bool
) -> tuple[float, list[float]] | None:
    """Ajusta Ridge com intercepto não penalizado (com ou sem padronização z-score)."""
    n = len(x)
    p = len(x[0])
    y_mean = sum(y) / n
    y_c = [yi - y_mean for yi in y]
    means = [sum(x[i][j] for i in range(n)) / n for j in range(p)]

    if standardize:
        stds: list[float] = []
        for j in range(p):
            var = sum((x[i][j] - means[j]) ** 2 for i in range(n)) / n
            stds.append(math.sqrt(var) if var > 1e-24 else 1.0)
        z = [[(x[i][j] - means[j]) / stds[j] for j in range(p)] for i in range(n)]
    else:
        stds = [1.0] * p
        z = [[x[i][j] - means[j] for j in range(p)] for i in range(n)]

    zt = _transpose(z)
    ztz = _matmul(zt, z)
    for j in range(p):
        ztz[j][j] += alpha
    zty = _matvec(zt, y_c)
    gamma = _solve_linear_system(ztz, zty)
    if gamma is None:
        return None
    beta = [gamma[j] / stds[j] for j in range(p)]
    intercept = y_mean - sum(beta[j] * means[j] for j in range(p))
    return intercept, beta


def _predict_linear(x: list[list[float]], intercept: float, beta: list[float]) -> list[float]:
    return [intercept + _dot(row, beta) for row in x]


def _soft_threshold(val: float, lam: float) -> float:
    if val > lam:
        return val - lam
    if val < -lam:
        return val + lam
    return 0.0


def _fit_lasso_coordinate_descent(
    x: list[list[float]],
    y: list[float],
    *,
    alpha: float,
    max_iter: int = 300,
    tol: float = 1e-7,
) -> list[float]:
    """Ajusta Lasso por descida de coordenadas determinística em features padronizadas."""
    n = len(x)
    p = len(x[0])
    y_mean = sum(y) / n
    y_c = [yi - y_mean for yi in y]

    z_cols: list[list[float]] = []
    col_norms: list[float] = []
    for j in range(p):
        mean_j = sum(x[i][j] for i in range(n)) / n
        var_j = sum((x[i][j] - mean_j) ** 2 for i in range(n)) / n
        std_j = math.sqrt(var_j) if var_j > 1e-24 else 1.0
        col = [(x[i][j] - mean_j) / std_j for i in range(n)]
        z_cols.append(col)
        col_norms.append(sum(v * v for v in col) / n)

    beta = [0.0] * p
    residual = list(y_c)

    for _ in range(max_iter):
        max_delta = 0.0
        for j in range(p):
            denom = col_norms[j]
            if denom <= 1e-12:
                continue
            old_b = beta[j]
            col_j = z_cols[j]
            if old_b != 0.0:
                for i in range(n):
                    residual[i] += col_j[i] * old_b
            rho = sum(col_j[i] * residual[i] for i in range(n)) / n
            new_b = _soft_threshold(rho, alpha) / denom
            beta[j] = new_b
            if new_b != 0.0:
                for i in range(n):
                    residual[i] -= col_j[i] * new_b
            max_delta = max(max_delta, abs(new_b - old_b))
        if max_delta < tol:
            break
    return beta


def compute_ece(
    probabilities: Sequence[float],
    labels: Sequence[int],
    *,
    num_bins: int = 10,
    max_allowed_ece: float = 0.10,
) -> EceReport:
    """Calcula o Erro Esperado de Calibração (ECE) em bins uniformes no intervalo [0, 1]."""
    n = len(probabilities)
    if n == 0 or len(labels) != n or num_bins <= 0:
        raise AacaGateError(
            AacaGateStatus.REJECTED_INVALID_INPUT,
            "Entradas inválidas para cálculo de ECE.",
        )
    bin_counts = [0] * num_bins
    bin_conf_sum = [0.0] * num_bins
    bin_acc_sum = [0.0] * num_bins

    for prob_raw, label in zip(probabilities, labels, strict=True):
        prob = min(1.0, max(0.0, float(prob_raw)))
        pred = 1 if prob >= 0.5 else 0
        conf = prob if pred == 1 else (1.0 - prob)
        correct = 1.0 if pred == int(label) else 0.0
        idx = min(num_bins - 1, int(conf * num_bins))
        bin_counts[idx] += 1
        bin_conf_sum[idx] += conf
        bin_acc_sum[idx] += correct

    ece = 0.0
    gaps: list[float] = []
    for m in range(num_bins):
        if bin_counts[m] == 0:
            gaps.append(0.0)
            continue
        avg_conf = bin_conf_sum[m] / bin_counts[m]
        avg_acc = bin_acc_sum[m] / bin_counts[m]
        gap = abs(avg_acc - avg_conf)
        gaps.append(gap)
        ece += (bin_counts[m] / n) * gap

    return EceReport(
        ece=ece,
        max_allowed_ece=max_allowed_ece,
        num_bins=num_bins,
        sample_count=n,
        bin_gaps=tuple(gaps),
    )


def _discretize_features(
    train_x: list[list[float]], eval_x: list[list[float]], num_bins: int
) -> tuple[list[list[int]], list[list[int]]]:
    """Discretiza features com cortes ajustados apenas no treino (evita vazamento)."""
    p = len(train_x[0])
    cutpoints: list[list[float]] = []
    for j in range(p):
        col = sorted(row[j] for row in train_x)
        n = len(col)
        cuts: list[float] = []
        for b in range(1, num_bins):
            pos = min(n - 1, int(b * n / num_bins))
            cuts.append(col[pos])
        cutpoints.append(cuts)

    def _transform(rows: list[list[float]]) -> list[list[int]]:
        out: list[list[int]] = []
        for row in rows:
            binned: list[int] = []
            for j, val in enumerate(row):
                b_idx = 0
                for cut in cutpoints[j]:
                    if val > cut:
                        b_idx += 1
                    else:
                        break
                binned.append(b_idx)
            out.append(binned)
        return out

    return _transform(train_x), _transform(eval_x)


def _discrete_entropy(col: Sequence[int]) -> float:
    n = len(col)
    if n == 0:
        return 0.0
    counts: dict[int, int] = {}
    for v in col:
        counts[v] = counts.get(v, 0) + 1
    ent = 0.0
    for c in counts.values():
        p = c / n
        if p > 0.0:
            ent -= p * math.log(p)
    return ent


def _discrete_mutual_information(col_a: Sequence[int], col_b: Sequence[int]) -> float:
    n = len(col_a)
    if n == 0:
        return 0.0
    counts_a: dict[int, int] = {}
    counts_b: dict[int, int] = {}
    counts_ab: dict[tuple[int, int], int] = {}
    for a, b in zip(col_a, col_b, strict=True):
        counts_a[a] = counts_a.get(a, 0) + 1
        counts_b[b] = counts_b.get(b, 0) + 1
        pair = (a, b)
        counts_ab[pair] = counts_ab.get(pair, 0) + 1
    mi = 0.0
    for (a, b), c_ab in counts_ab.items():
        p_ab = c_ab / n
        p_a = counts_a[a] / n
        p_b = counts_b[b] / n
        if p_ab > 0.0 and p_a > 0.0 and p_b > 0.0:
            mi += p_ab * math.log(p_ab / (p_a * p_b))
    return max(0.0, mi)


def _is_dag(nodes: set[str], edges: Sequence[tuple[str, str]]) -> bool:
    in_degree = {u: 0 for u in nodes}
    children: dict[str, list[str]] = {u: [] for u in nodes}
    for u, v in edges:
        children[u].append(v)
        in_degree[v] += 1
    queue = deque(u for u, deg in in_degree.items() if deg == 0)
    visited = 0
    while queue:
        curr = queue.popleft()
        visited += 1
        for nxt in children[curr]:
            in_degree[nxt] -= 1
            if in_degree[nxt] == 0:
                queue.append(nxt)
    return visited == len(nodes)


def _descendants(nodes: set[str], edges: Sequence[tuple[str, str]], start: str) -> set[str]:
    children: dict[str, list[str]] = {u: [] for u in nodes}
    for u, v in edges:
        children[u].append(v)
    seen: set[str] = set()
    queue = deque(children.get(start, ()))
    while queue:
        curr = queue.popleft()
        if curr in seen:
            continue
        seen.add(curr)
        queue.extend(children.get(curr, ()))
    return seen


def is_d_separated(
    nodes: Sequence[str],
    edges: Sequence[tuple[str, str]],
    source: str,
    target: str,
    conditioning_set: Sequence[str] = (),
) -> bool:
    """Verifica d-separação exata em DAG via algoritmo Bayes-Ball (trilhas ativas).

    Trata cadeias (`A -> B -> C`), bifurcações/confundidores (`A <- U -> C`) e
    colisores (`A -> M <- C`, incluindo ativação por descendentes de `M` em `Z`).
    """
    node_set = set(nodes)
    parents: dict[str, list[str]] = {u: [] for u in node_set}
    children: dict[str, list[str]] = {u: [] for u in node_set}
    for u, v in edges:
        parents[v].append(u)
        children[u].append(v)

    z = set(conditioning_set)
    # Ancestrais de Z (incluindo o próprio Z) ativam colisores
    ancestors_of_z: set[str] = set(z)
    anc_queue = deque(z)
    while anc_queue:
        curr = anc_queue.popleft()
        for par in parents.get(curr, ()):
            if par not in ancestors_of_z:
                ancestors_of_z.add(par)
                anc_queue.append(par)

    # Estado: (nó, direção_de_chegada) onde "up" = veio de filho, "down" = veio de pai
    visited: set[tuple[str, str]] = set()
    queue: deque[tuple[str, str]] = deque([(source, "up"), (source, "down")])

    while queue:
        node, direction = queue.popleft()
        if (node, direction) in visited:
            continue
        visited.add((node, direction))

        if node == target:
            return False

        if direction == "up":
            if node not in z:
                for par in parents[node]:
                    queue.append((par, "up"))
                for ch in children[node]:
                    queue.append((ch, "down"))
        else:  # direction == "down" (chegou via pai -> pode ser colisor ou cadeia)
            if node not in z:
                for ch in children[node]:
                    queue.append((ch, "down"))
            if node in ancestors_of_z:
                for par in parents[node]:
                    queue.append((par, "up"))

    return True


def _rbf_kernel(
    x_a: Sequence[float],
    x_b: Sequence[float],
    *,
    length_scale: float,
    signal_variance: float,
) -> float:
    sq_dist = sum((a - b) ** 2 for a, b in zip(x_a, x_b, strict=True))
    return signal_variance * math.exp(-0.5 * sq_dist / (length_scale * length_scale))


# ---------------------------------------------------------------------------
# Gate A-G1: Família F1 Lineares (A1, A2, A6, A7)
# ---------------------------------------------------------------------------


class Ag1LinearGate:
    """Gate `A-G1` (Família F1 Lineares): `A1` leverage, `A2` posto, `A6` Ridge, `A7` Lasso."""

    def evaluate_a1_leverage(
        self, card: AlgorithmCard, data: LinearLeverageInput
    ) -> AacaGateDecision:
        card_rejection = validate_algorithm_card(
            card, expected_gate=GateId.A_G1, expected_algorithm_id=AlgorithmId.A1
        )
        if card_rejection is not None:
            return card_rejection

        artifact_hash = card.evidence.artifact_hash
        x = _validate_matrix(data.design_matrix)
        y = _validate_vector(data.targets)
        if x is None or y is None or len(x) != len(y):
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A1,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Matriz de desenho X ou vetor y inválido/não finito para A1.",
                card_artifact_hash=artifact_hash,
            )

        n, p = len(x), len(x[0])
        if p > n:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A1,
                admitted=False,
                status=AacaGateStatus.REJECTED_UNDERDETERMINED_P_GT_N,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=f"Sistema subdeterminado em A1: p={p} > n={n}.",
                card_artifact_hash=artifact_hash,
                diagnostics={"n": n, "p": p},
            )

        xt = _transpose(x)
        xtx = _matmul(xt, x)
        xtx_inv = _invert_matrix(xtx)
        if xtx_inv is None:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A1,
                admitted=False,
                status=AacaGateStatus.REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Matriz X^T X singular em A1 (posto deficiente / colinearidade exata).",
                card_artifact_hash=artifact_hash,
                diagnostics={"n": n, "p": p},
            )

        xty = _matvec(xt, y)
        beta = _matvec(xtx_inv, xty)
        y_hat = _matvec(x, beta)
        residuals = [yi - yhi for yi, yhi in zip(y, y_hat, strict=True)]
        orth_vec = _matvec(xt, residuals)
        max_orth_residual = max(abs(v) for v in orth_vec)

        leverages = [_dot(row, _matvec(xtx_inv, row)) for row in x]
        max_leverage = max(leverages)
        leverage_sum = sum(leverages)
        leverage_threshold = min(data.max_leverage_cap, data.leverage_multiplier * p / n)
        high_leverage_indices = [
            idx for idx, h_ii in enumerate(leverages) if h_ii > leverage_threshold
        ]

        diagnostics: dict[str, Any] = {
            "n": n,
            "p": p,
            "max_orthogonality_residual": max_orth_residual,
            "max_leverage": max_leverage,
            "leverage_sum": leverage_sum,
            "leverage_threshold": leverage_threshold,
            "high_leverage_indices": high_leverage_indices,
            "enforce_leverage_guard": data.enforce_leverage_guard,
        }

        if max_orth_residual > data.max_orthogonality_residual:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A1,
                admitted=False,
                status=AacaGateStatus.REJECTED_ORTHOGONALITY_VIOLATION,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Violação de ortogonalidade X^T r = 0 em A1: "
                    f"max|X^T r|={max_orth_residual:.3e} > {data.max_orthogonality_residual:.3e}."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
            )

        if data.enforce_leverage_guard and high_leverage_indices:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A1,
                admitted=False,
                status=AacaGateStatus.REJECTED_HIGH_LEVERAGE,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Alavancagem excessiva detectada em A1: max(h_ii)={max_leverage:.4f} "
                    f"> limiar {leverage_threshold:.4f} nos índices {high_leverage_indices}."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
            )

        updated_evidence = EvidenceArtifact(
            artifact_hash=artifact_hash,
            empirical_passed=True,
            ece_report=card.evidence.ece_report,
            conformal_coverage=card.evidence.conformal_coverage,
            formal_proof=card.evidence.formal_proof,
            verified_gates=tuple(dict.fromkeys((*card.evidence.verified_gates, GateId.A_G1))),
            metrics=diagnostics,
        )
        return _make_decision(
            gate_id=GateId.A_G1,
            algorithm_id=AlgorithmId.A1,
            admitted=True,
            status=AacaGateStatus.ADMITTED,
            epistemic_state=derive_epistemic_state(updated_evidence),
            reason="A1 aprovado: ortogonalidade X^T r = 0 e alavancagem h_ii dentro do limite.",
            card_artifact_hash=artifact_hash,
            diagnostics=diagnostics,
        )

    def evaluate_a2_rank_collinearity(
        self, card: AlgorithmCard, data: CollinearityRankInput
    ) -> AacaGateDecision:
        card_rejection = validate_algorithm_card(
            card, expected_gate=GateId.A_G1, expected_algorithm_id=AlgorithmId.A2
        )
        if card_rejection is not None:
            return card_rejection

        artifact_hash = card.evidence.artifact_hash
        x = _validate_matrix(data.design_matrix)
        if x is None:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A2,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Matriz de desenho X inválida ou não finita para A2.",
                card_artifact_hash=artifact_hash,
            )

        n, p = len(x), len(x[0])
        if p > n:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A2,
                admitted=False,
                status=AacaGateStatus.REJECTED_UNDERDETERMINED_P_GT_N,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=f"Regime subdeterminado bloqueado em A2: p={p} > n={n}.",
                card_artifact_hash=artifact_hash,
                diagnostics={"n": n, "p": p, "numerical_rank": min(n, p)},
            )

        rank, cond, diag_r = _qr_column_pivoted_rank_and_cond(x, data.rank_tol)
        diagnostics: dict[str, Any] = {
            "n": n,
            "p": p,
            "numerical_rank": rank,
            "condition_number": cond if math.isfinite(cond) else "inf",
            "min_r_diag": min(diag_r) if diag_r else 0.0,
            "max_r_diag": max(diag_r) if diag_r else 0.0,
        }

        if rank < p or not math.isfinite(cond) or cond > data.max_condition_number:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A2,
                admitted=False,
                status=AacaGateStatus.REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Posto deficiente ou colinearidade severa em A2: rank={rank}/{p}, "
                    f"cond={cond:.3e} (limite {data.max_condition_number:.3e})."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
            )

        updated_evidence = EvidenceArtifact(
            artifact_hash=artifact_hash,
            empirical_passed=True,
            ece_report=card.evidence.ece_report,
            conformal_coverage=card.evidence.conformal_coverage,
            formal_proof=card.evidence.formal_proof,
            verified_gates=tuple(dict.fromkeys((*card.evidence.verified_gates, GateId.A_G1))),
            metrics=diagnostics,
        )
        return _make_decision(
            gate_id=GateId.A_G1,
            algorithm_id=AlgorithmId.A2,
            admitted=True,
            status=AacaGateStatus.ADMITTED,
            epistemic_state=derive_epistemic_state(updated_evidence),
            reason="A2 aprovado: matriz de posto completo e condicionamento saudável.",
            card_artifact_hash=artifact_hash,
            diagnostics=diagnostics,
        )

    def evaluate_a6_ridge_scale(
        self, card: AlgorithmCard, data: RidgeScaleInput
    ) -> AacaGateDecision:
        card_rejection = validate_algorithm_card(
            card, expected_gate=GateId.A_G1, expected_algorithm_id=AlgorithmId.A6
        )
        if card_rejection is not None:
            return card_rejection

        artifact_hash = card.evidence.artifact_hash
        x = _validate_matrix(data.design_matrix)
        y = _validate_vector(data.targets)
        if x is None or y is None or len(x) != len(y) or data.alpha <= 0.0:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A6,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Entradas inválidas para avaliação Ridge A6 (X, y ou alpha <= 0).",
                card_artifact_hash=artifact_hash,
            )

        p = len(x[0])
        if data.perturbation_scales is not None:
            if len(data.perturbation_scales) != p or any(
                not math.isfinite(s) or s <= 0.0 for s in data.perturbation_scales
            ):
                return _make_decision(
                    gate_id=GateId.A_G1,
                    algorithm_id=AlgorithmId.A6,
                    admitted=False,
                    status=AacaGateStatus.REJECTED_INVALID_INPUT,
                    epistemic_state=EpistemicState.UNVERIFIED,
                    reason="Fatores de reescalonamento inválidos para A6.",
                    card_artifact_hash=artifact_hash,
                )
            scales = [float(s) for s in data.perturbation_scales]
        else:
            default_cycle = (1.0, 1000.0, 0.001, 100.0)
            scales = [default_cycle[j % len(default_cycle)] for j in range(p)]
            if p == 1:
                scales = [1000.0]

        x_rescaled = [[row[j] * scales[j] for j in range(p)] for row in x]

        fit_orig = _fit_ridge(x, y, alpha=data.alpha, standardize=data.standardize)
        fit_scaled = _fit_ridge(x_rescaled, y, alpha=data.alpha, standardize=data.standardize)
        if fit_orig is None or fit_scaled is None:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A6,
                admitted=False,
                status=AacaGateStatus.REJECTED_RANK_DEFICIENCY_OR_COLLINEARITY,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Sistema Ridge numericamente singular em A6.",
                card_artifact_hash=artifact_hash,
            )

        pred_orig = _predict_linear(x, fit_orig[0], fit_orig[1])
        pred_scaled = _predict_linear(x_rescaled, fit_scaled[0], fit_scaled[1])
        max_drift = max(abs(a - b) for a, b in zip(pred_orig, pred_scaled, strict=True))

        diagnostics: dict[str, Any] = {
            "standardize": data.standardize,
            "alpha": data.alpha,
            "perturbation_scales": scales,
            "max_prediction_drift": max_drift,
            "max_allowed_drift": data.max_prediction_drift,
        }

        if max_drift > data.max_prediction_drift:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A6,
                admitted=False,
                status=AacaGateStatus.REJECTED_RIDGE_SCALE_SENSITIVITY,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Sensibilidade à escala detectada em Ridge A6: deriva de predição "
                    f"{max_drift:.3e} > {data.max_prediction_drift:.3e} "
                    f"(standardize={data.standardize})."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
            )

        updated_evidence = EvidenceArtifact(
            artifact_hash=artifact_hash,
            empirical_passed=True,
            ece_report=card.evidence.ece_report,
            conformal_coverage=card.evidence.conformal_coverage,
            formal_proof=card.evidence.formal_proof,
            verified_gates=tuple(dict.fromkeys((*card.evidence.verified_gates, GateId.A_G1))),
            metrics=diagnostics,
        )
        return _make_decision(
            gate_id=GateId.A_G1,
            algorithm_id=AlgorithmId.A6,
            admitted=True,
            status=AacaGateStatus.ADMITTED,
            epistemic_state=derive_epistemic_state(updated_evidence),
            reason="A6 aprovado: Ridge padronizado preserva invariância sob reescalonamento.",
            card_artifact_hash=artifact_hash,
            diagnostics=diagnostics,
        )

    def evaluate_a7_lasso_support(
        self, card: AlgorithmCard, data: LassoSupportInput
    ) -> AacaGateDecision:
        card_rejection = validate_algorithm_card(
            card, expected_gate=GateId.A_G1, expected_algorithm_id=AlgorithmId.A7
        )
        if card_rejection is not None:
            return card_rejection

        artifact_hash = card.evidence.artifact_hash
        x = _validate_matrix(data.design_matrix)
        y = _validate_vector(data.targets)
        if (
            x is None
            or y is None
            or len(x) != len(y)
            or data.alpha < 0.0
            or data.n_resamples < 2
            or not (0.2 <= data.subsample_fraction <= 1.0)
        ):
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A7,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Entradas inválidas para avaliação de estabilidade Lasso A7.",
                card_artifact_hash=artifact_hash,
            )

        n, p = len(x), len(x[0])
        sub_n = max(4, int(round(n * data.subsample_fraction)))
        sub_n = min(n, sub_n)
        rng = random.Random(data.seed)

        supports: list[frozenset[int]] = []
        selection_counts = [0] * p
        for _ in range(data.n_resamples):
            indices = rng.sample(range(n), k=sub_n)
            x_sub = [x[idx] for idx in indices]
            y_sub = [y[idx] for idx in indices]
            beta = _fit_lasso_coordinate_descent(x_sub, y_sub, alpha=data.alpha)
            support = frozenset(j for j, bj in enumerate(beta) if abs(bj) > data.support_threshold)
            supports.append(support)
            for j in support:
                selection_counts[j] += 1

        jaccards: list[float] = []
        for i in range(len(supports)):
            for k in range(i + 1, len(supports)):
                union = supports[i] | supports[k]
                if not union:
                    jaccards.append(0.0)
                else:
                    jaccards.append(len(supports[i] & supports[k]) / len(union))

        mean_jaccard = sum(jaccards) / len(jaccards) if jaccards else 0.0
        selection_frequencies = [c / data.n_resamples for c in selection_counts]

        diagnostics: dict[str, Any] = {
            "n": n,
            "p": p,
            "alpha": data.alpha,
            "n_resamples": data.n_resamples,
            "mean_jaccard_stability": mean_jaccard,
            "min_support_stability": data.min_support_stability,
            "selection_frequencies": selection_frequencies,
        }

        if mean_jaccard < data.min_support_stability:
            return _make_decision(
                gate_id=GateId.A_G1,
                algorithm_id=AlgorithmId.A7,
                admitted=False,
                status=AacaGateStatus.REJECTED_LASSO_SUPPORT_INSTABILITY,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Instabilidade de suporte Lasso em A7: Jaccard médio={mean_jaccard:.4f} "
                    f"< mínimo {data.min_support_stability:.4f}."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
            )

        updated_evidence = EvidenceArtifact(
            artifact_hash=artifact_hash,
            empirical_passed=True,
            ece_report=card.evidence.ece_report,
            conformal_coverage=card.evidence.conformal_coverage,
            formal_proof=card.evidence.formal_proof,
            verified_gates=tuple(dict.fromkeys((*card.evidence.verified_gates, GateId.A_G1))),
            metrics=diagnostics,
        )
        return _make_decision(
            gate_id=GateId.A_G1,
            algorithm_id=AlgorithmId.A7,
            admitted=True,
            status=AacaGateStatus.ADMITTED,
            epistemic_state=derive_epistemic_state(updated_evidence),
            reason="A7 aprovado: suporte selecionado pelo Lasso é estável sob reamostragem.",
            card_artifact_hash=artifact_hash,
            diagnostics=diagnostics,
        )


# ---------------------------------------------------------------------------
# Gate A-G3: Família F2 Instância / Probabilístico (A4, A5)
# ---------------------------------------------------------------------------


class Ag3InstanceProbabilisticGate:
    """Gate `A-G3` (Família F2): `A4` dimensionalidade KNN e `A5` HEB-NB + ECE."""

    def evaluate_a4_knn_dimensionality(
        self, card: AlgorithmCard, data: KnnDimensionalityInput
    ) -> AacaGateDecision:
        card_rejection = validate_algorithm_card(
            card, expected_gate=GateId.A_G3, expected_algorithm_id=AlgorithmId.A4
        )
        if card_rejection is not None:
            return card_rejection

        artifact_hash = card.evidence.artifact_hash
        samples = _validate_matrix(data.samples)
        if (
            samples is None
            or len(samples) < 2
            or not (0.0 < data.target_resolution < 1.0)
            or not (0.0 < data.max_dimensionality_rate <= 1.0)
        ):
            return _make_decision(
                gate_id=GateId.A_G3,
                algorithm_id=AlgorithmId.A4,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Amostras ou parâmetros de resolução inválidos para KNN A4.",
                card_artifact_hash=artifact_hash,
            )

        n, d = len(samples), len(samples[0])
        dimensionality_rate = n ** (-1.0 / d)

        log_req = d * math.log(1.0 / data.target_resolution)
        required_n: int | str = math.ceil(math.exp(log_req)) if log_req < 50.0 else "overflow"

        # Concentração de distâncias: razão média d_min / d_max
        probe_limit = min(n, 80)
        ratios: list[float] = []
        for i in range(probe_limit):
            xi = samples[i]
            d_min = math.inf
            d_max = 0.0
            for j in range(n):
                if i == j:
                    continue
                xj = samples[j]
                dist = math.sqrt(sum((a - b) ** 2 for a, b in zip(xi, xj, strict=True)))
                if dist < d_min:
                    d_min = dist
                if dist > d_max:
                    d_max = dist
            if d_max > 1e-12:
                ratios.append(d_min / d_max)
        distance_concentration = sum(ratios) / len(ratios) if ratios else 1.0

        diagnostics: dict[str, Any] = {
            "n": n,
            "d": d,
            "dimensionality_rate_n_neg_inv_d": dimensionality_rate,
            "max_dimensionality_rate": data.max_dimensionality_rate,
            "required_n_for_resolution": required_n,
            "distance_concentration_ratio": distance_concentration,
            "max_distance_concentration": data.max_distance_concentration,
        }

        if (
            dimensionality_rate > data.max_dimensionality_rate
            or distance_concentration > data.max_distance_concentration
        ):
            return _make_decision(
                gate_id=GateId.A_G3,
                algorithm_id=AlgorithmId.A4,
                admitted=False,
                status=AacaGateStatus.REJECTED_KNN_CURSE_OF_DIMENSIONALITY,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Maldição da dimensionalidade em KNN A4 (n={n}, d={d}): "
                    f"n^(-1/d)={dimensionality_rate:.4f} (limite {data.max_dimensionality_rate:.4f}), "
                    f"concentração d_min/d_max={distance_concentration:.4f} "
                    f"(limite {data.max_distance_concentration:.4f})."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
            )

        updated_evidence = EvidenceArtifact(
            artifact_hash=artifact_hash,
            empirical_passed=True,
            ece_report=card.evidence.ece_report,
            conformal_coverage=card.evidence.conformal_coverage,
            formal_proof=card.evidence.formal_proof,
            verified_gates=tuple(dict.fromkeys((*card.evidence.verified_gates, GateId.A_G3))),
            metrics=diagnostics,
        )
        return _make_decision(
            gate_id=GateId.A_G3,
            algorithm_id=AlgorithmId.A4,
            admitted=True,
            status=AacaGateStatus.ADMITTED,
            epistemic_state=derive_epistemic_state(updated_evidence),
            reason="A4 aprovado: taxa n^(-1/d) e separação de distâncias KNN dentro do limite.",
            card_artifact_hash=artifact_hash,
            diagnostics=diagnostics,
        )

    def evaluate_a5_heb_nb_ece(
        self, card: AlgorithmCard, data: HebNbCalibrationInput
    ) -> AacaGateDecision:
        card_rejection = validate_algorithm_card(
            card, expected_gate=GateId.A_G3, expected_algorithm_id=AlgorithmId.A5
        )
        if card_rejection is not None:
            return card_rejection

        artifact_hash = card.evidence.artifact_hash
        train_x = _validate_matrix(data.train_features)
        eval_x = _validate_matrix(data.eval_features)
        if (
            train_x is None
            or eval_x is None
            or len(train_x[0]) != len(eval_x[0])
            or len(train_x) != len(data.train_labels)
            or len(eval_x) != len(data.eval_labels)
            or data.num_feature_bins < 2
            or data.num_ece_bins < 2
        ):
            return _make_decision(
                gate_id=GateId.A_G3,
                algorithm_id=AlgorithmId.A5,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Entradas inválidas para avaliação Naive Bayes / HEB-NB A5.",
                card_artifact_hash=artifact_hash,
            )

        train_y = [int(v) for v in data.train_labels]
        eval_y = [int(v) for v in data.eval_labels]
        if any(v not in (0, 1) for v in train_y) or any(v not in (0, 1) for v in eval_y):
            return _make_decision(
                gate_id=GateId.A_G3,
                algorithm_id=AlgorithmId.A5,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="A5 exige rótulos binários {0, 1}.",
                card_artifact_hash=artifact_hash,
            )

        train_b, eval_b = _discretize_features(train_x, eval_x, data.num_feature_bins)
        n_train = len(train_b)
        p = len(train_b[0])
        cols_train = [[train_b[i][j] for i in range(n_train)] for j in range(p)]

        entropies = [_discrete_entropy(col) for col in cols_train]
        mi_target = [_discrete_mutual_information(col, train_y) for col in cols_train]

        if data.use_mi_weighting:
            weights: list[float] = []
            for j in range(p):
                if entropies[j] <= 1e-12 or mi_target[j] <= 1e-6:
                    weights.append(0.0)
                    continue
                redundancy = 1.0
                for k in range(p):
                    if k == j:
                        continue
                    mi_jk = _discrete_mutual_information(cols_train[j], cols_train[k])
                    redundancy += mi_jk / entropies[j]
                relevance_gate = min(1.0, mi_target[j] / 0.01)
                weights.append(relevance_gate / redundancy)
        else:
            weights = [1.0] * p

        # Probabilidades condicionais discretas com suavização de Laplace
        n_pos = sum(train_y)
        n_neg = n_train - n_pos
        log_prior_1 = math.log((n_pos + 1.0) / (n_train + 2.0))
        log_prior_0 = math.log((n_neg + 1.0) / (n_train + 2.0))

        cond_counts_0: list[list[int]] = [[0] * data.num_feature_bins for _ in range(p)]
        cond_counts_1: list[list[int]] = [[0] * data.num_feature_bins for _ in range(p)]
        for row, label in zip(train_b, train_y, strict=True):
            target_counts = cond_counts_1 if label == 1 else cond_counts_0
            for j, b_val in enumerate(row):
                target_counts[j][b_val] += 1

        probs: list[float] = []
        for row in eval_b:
            lp1 = log_prior_1
            lp0 = log_prior_0
            for j, b_val in enumerate(row):
                w = weights[j]
                if w == 0.0:
                    continue
                p_x_1 = (cond_counts_1[j][b_val] + 1.0) / (n_pos + data.num_feature_bins)
                p_x_0 = (cond_counts_0[j][b_val] + 1.0) / (n_neg + data.num_feature_bins)
                lp1 += w * math.log(p_x_1)
                lp0 += w * math.log(p_x_0)
            m_log = max(lp0, lp1)
            e1 = math.exp(lp1 - m_log)
            e0 = math.exp(lp0 - m_log)
            probs.append(e1 / (e0 + e1))

        ece_report = compute_ece(
            probs,
            eval_y,
            num_bins=data.num_ece_bins,
            max_allowed_ece=data.max_ece,
        )

        diagnostics: dict[str, Any] = {
            "use_mi_weighting": data.use_mi_weighting,
            "feature_weights": weights,
            "mi_with_target": mi_target,
            "ece": ece_report.ece,
            "max_ece": data.max_ece,
        }

        if not ece_report.calibrated:
            return _make_decision(
                gate_id=GateId.A_G3,
                algorithm_id=AlgorithmId.A5,
                admitted=False,
                status=AacaGateStatus.REJECTED_CALIBRATION_ECE_EXCEEDED,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"ECE excedido em A5: ECE={ece_report.ece:.4f} > limite {data.max_ece:.4f} "
                    f"(use_mi_weighting={data.use_mi_weighting})."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
                ece_report=ece_report,
            )

        updated_evidence = EvidenceArtifact(
            artifact_hash=artifact_hash,
            empirical_passed=True,
            ece_report=ece_report,
            conformal_coverage=card.evidence.conformal_coverage,
            formal_proof=card.evidence.formal_proof,
            verified_gates=tuple(dict.fromkeys((*card.evidence.verified_gates, GateId.A_G3))),
            metrics=diagnostics,
        )
        return _make_decision(
            gate_id=GateId.A_G3,
            algorithm_id=AlgorithmId.A5,
            admitted=True,
            status=AacaGateStatus.ADMITTED,
            epistemic_state=derive_epistemic_state(updated_evidence),
            reason="A5 aprovado: HEB-NB ponderado por MI mantém ECE calibrado.",
            card_artifact_hash=artifact_hash,
            diagnostics=diagnostics,
            ece_report=ece_report,
        )


# ---------------------------------------------------------------------------
# Gate A-G4: Família F2 Estrutura / Incerteza (A17, A18)
# ---------------------------------------------------------------------------


class Ag4StructureUncertaintyGate:
    """Gate `A-G4` (Família F2): `A17` d-separação e `A18` cobertura conformal em GP."""

    def evaluate_a17_d_separation(
        self, card: AlgorithmCard, data: BayesianNetworkQueryInput
    ) -> AacaGateDecision:
        card_rejection = validate_algorithm_card(
            card, expected_gate=GateId.A_G4, expected_algorithm_id=AlgorithmId.A17
        )
        if card_rejection is not None:
            return card_rejection

        artifact_hash = card.evidence.artifact_hash
        node_set = set(data.nodes)
        if (
            not node_set
            or data.treatment not in node_set
            or data.outcome not in node_set
            or data.treatment == data.outcome
            or any(u not in node_set or v not in node_set for u, v in data.edges)
            or any(z not in node_set for z in data.conditioning_set)
            or any(u not in node_set for u in data.latent_nodes)
        ):
            return _make_decision(
                gate_id=GateId.A_G4,
                algorithm_id=AlgorithmId.A17,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Especificação de grafo bayesiano inválida para A17.",
                card_artifact_hash=artifact_hash,
            )

        if not _is_dag(node_set, data.edges):
            return _make_decision(
                gate_id=GateId.A_G4,
                algorithm_id=AlgorithmId.A17,
                admitted=False,
                status=AacaGateStatus.REJECTED_CYCLIC_GRAPH,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Grafo causal contém ciclo direcionado; d-separação em DAG rejeitada.",
                card_artifact_hash=artifact_hash,
            )

        latent_set = set(data.latent_nodes)
        cond_set = set(data.conditioning_set)

        # Não é permitido condicionar em variáveis latentes (não observadas)
        conditioned_latents = sorted(cond_set & latent_set)
        if conditioned_latents:
            return _make_decision(
                gate_id=GateId.A_G4,
                algorithm_id=AlgorithmId.A17,
                admitted=False,
                status=AacaGateStatus.REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Conjunto de ajuste inválido em A17: tentativa de condicionar em "
                    f"variáveis latentes não observadas {conditioned_latents}."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics={"conditioned_latents": conditioned_latents},
            )

        # Critério backdoor: nenhum descendente do tratamento pode estar em Z
        treatment_desc = _descendants(node_set, data.edges, data.treatment)
        descendants_in_z = sorted(cond_set & treatment_desc)
        if descendants_in_z:
            return _make_decision(
                gate_id=GateId.A_G4,
                algorithm_id=AlgorithmId.A17,
                admitted=False,
                status=AacaGateStatus.REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Viés pós-tratamento/colisor em A17: conjunto de ajuste Z contém "
                    f"descendentes de {data.treatment}: {descendants_in_z}."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics={"descendants_in_conditioning_set": descendants_in_z},
            )

        # Grafo mutilado G_{\underline{X}} (remove arestas saindo do tratamento)
        mutilated_edges = [(u, v) for u, v in data.edges if u != data.treatment]
        backdoor_blocked = is_d_separated(
            data.nodes,
            mutilated_edges,
            data.treatment,
            data.outcome,
            data.conditioning_set,
        )

        diagnostics: dict[str, Any] = {
            "treatment": data.treatment,
            "outcome": data.outcome,
            "conditioning_set": sorted(cond_set),
            "latent_nodes": sorted(latent_set),
            "backdoor_blocked": backdoor_blocked,
        }

        if not backdoor_blocked:
            return _make_decision(
                gate_id=GateId.A_G4,
                algorithm_id=AlgorithmId.A17,
                admitted=False,
                status=AacaGateStatus.REJECTED_HIDDEN_CONFOUNDER_OPEN_BACKDOOR,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Caminho backdoor aberto entre {data.treatment} e {data.outcome} "
                    f"dado Z={sorted(cond_set)} (confundidor oculto ou colisor aberto)."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
            )

        updated_evidence = EvidenceArtifact(
            artifact_hash=artifact_hash,
            empirical_passed=True,
            ece_report=card.evidence.ece_report,
            conformal_coverage=card.evidence.conformal_coverage,
            formal_proof=card.evidence.formal_proof,
            verified_gates=tuple(dict.fromkeys((*card.evidence.verified_gates, GateId.A_G4))),
            metrics=diagnostics,
        )
        return _make_decision(
            gate_id=GateId.A_G4,
            algorithm_id=AlgorithmId.A17,
            admitted=True,
            status=AacaGateStatus.ADMITTED,
            epistemic_state=derive_epistemic_state(updated_evidence),
            reason="A17 aprovado: todos os caminhos backdoor estão d-separados dado Z.",
            card_artifact_hash=artifact_hash,
            diagnostics=diagnostics,
        )

    def evaluate_a18_gp_conformal(
        self, card: AlgorithmCard, data: GpConformalInput
    ) -> AacaGateDecision:
        card_rejection = validate_algorithm_card(
            card, expected_gate=GateId.A_G4, expected_algorithm_id=AlgorithmId.A18
        )
        if card_rejection is not None:
            return card_rejection

        artifact_hash = card.evidence.artifact_hash
        train_x = _validate_matrix(data.train_x)
        train_y = _validate_vector(data.train_y)
        cal_x = _validate_matrix(data.cal_x)
        cal_y = _validate_vector(data.cal_y)
        test_x = _validate_matrix(data.test_x)
        test_y = _validate_vector(data.test_y)

        if (
            train_x is None
            or train_y is None
            or cal_x is None
            or cal_y is None
            or test_x is None
            or test_y is None
            or len(train_x) != len(train_y)
            or len(cal_x) != len(cal_y)
            or len(test_x) != len(test_y)
            or len(train_x[0]) != len(cal_x[0])
            or len(train_x[0]) != len(test_x[0])
            or data.length_scale <= 0.0
            or data.signal_variance <= 0.0
            or data.noise_variance <= 0.0
            or not (0.0 < data.alpha < 1.0)
        ):
            return _make_decision(
                gate_id=GateId.A_G4,
                algorithm_id=AlgorithmId.A18,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Entradas ou hiperparâmetros inválidos para GP conformal A18.",
                card_artifact_hash=artifact_hash,
            )

        n_tr = len(train_x)
        k_mat = [
            [
                _rbf_kernel(
                    train_x[i],
                    train_x[j],
                    length_scale=data.length_scale,
                    signal_variance=data.signal_variance,
                )
                + ((data.noise_variance + 1e-8) if i == j else 0.0)
                for j in range(n_tr)
            ]
            for i in range(n_tr)
        ]

        lower = _cholesky(k_mat)
        if lower is None:
            return _make_decision(
                gate_id=GateId.A_G4,
                algorithm_id=AlgorithmId.A18,
                admitted=False,
                status=AacaGateStatus.REJECTED_INVALID_INPUT,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason="Matriz de covariância do GP não é definida positiva.",
                card_artifact_hash=artifact_hash,
            )

        alpha_vec = _solve_cholesky(lower, train_y)

        def _gp_predict_point(xq: Sequence[float]) -> tuple[float, float]:
            k_star = [
                _rbf_kernel(
                    xq,
                    train_x[j],
                    length_scale=data.length_scale,
                    signal_variance=data.signal_variance,
                )
                for j in range(n_tr)
            ]
            mu = _dot(k_star, alpha_vec)
            v_vec = _solve_lower_triangular(lower, k_star)
            var = data.signal_variance + data.noise_variance - _dot(v_vec, v_vec)
            sigma = math.sqrt(max(var, 1e-8))
            return mu, sigma

        if data.use_conformal:
            cal_scores: list[float] = []
            for xq, yq in zip(cal_x, cal_y, strict=True):
                mu, sigma = _gp_predict_point(xq)
                cal_scores.append(abs(yq - mu) / max(sigma, 1e-8))
            cal_scores.sort()
            n_cal = len(cal_scores)
            q_rank = math.ceil((n_cal + 1) * (1.0 - data.alpha))
            q_idx = min(n_cal - 1, max(0, q_rank - 1))
            q_hat = cal_scores[q_idx]
        else:
            q_hat = NormalDist().inv_cdf(1.0 - data.alpha / 2.0)

        covered = 0
        for xq, yq in zip(test_x, test_y, strict=True):
            mu, sigma = _gp_predict_point(xq)
            if abs(yq - mu) <= q_hat * sigma:
                covered += 1

        empirical_coverage = covered / len(test_y)
        target_coverage = 1.0 - data.alpha
        report = ConformalCoverageReport(
            empirical_coverage=empirical_coverage,
            target_coverage=target_coverage,
            tolerance=data.coverage_tolerance,
            quantile_hat=q_hat,
            calibration_n=len(cal_y),
            test_n=len(test_y),
            under_shift=True,
        )

        diagnostics: dict[str, Any] = {
            "use_conformal": data.use_conformal,
            "quantile_hat": q_hat,
            "empirical_coverage": empirical_coverage,
            "target_coverage": target_coverage,
            "coverage_tolerance": data.coverage_tolerance,
        }

        if not report.coverage_preserved:
            return _make_decision(
                gate_id=GateId.A_G4,
                algorithm_id=AlgorithmId.A18,
                admitted=False,
                status=AacaGateStatus.REJECTED_COVERAGE_EROSION,
                epistemic_state=EpistemicState.UNVERIFIED,
                reason=(
                    f"Erosão de cobertura em GP não estacionário A18: "
                    f"cobertura={empirical_coverage:.4f} < alvo-tol="
                    f"{target_coverage - data.coverage_tolerance:.4f} "
                    f"(use_conformal={data.use_conformal})."
                ),
                card_artifact_hash=artifact_hash,
                diagnostics=diagnostics,
                conformal_coverage=report,
            )

        updated_evidence = EvidenceArtifact(
            artifact_hash=artifact_hash,
            empirical_passed=True,
            ece_report=card.evidence.ece_report,
            conformal_coverage=report,
            formal_proof=card.evidence.formal_proof,
            verified_gates=tuple(dict.fromkeys((*card.evidence.verified_gates, GateId.A_G4))),
            metrics=diagnostics,
        )
        return _make_decision(
            gate_id=GateId.A_G4,
            algorithm_id=AlgorithmId.A18,
            admitted=True,
            status=AacaGateStatus.ADMITTED,
            epistemic_state=derive_epistemic_state(updated_evidence),
            reason="A18 aprovado: cobertura conformal preservada em GP não estacionário.",
            card_artifact_hash=artifact_hash,
            diagnostics=diagnostics,
            conformal_coverage=report,
        )
