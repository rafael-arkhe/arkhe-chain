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

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

AACA_SCHEMA_VERSION = "arkhe.aaca-gates.v1"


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
