"""Contratos e portões fail-closed AACA `A-G5`, `A-G6` e `A-G7` (`A8`–`A16`).

Define os contratos da Arquitetura de Competência Algorítmica AGI-Grade (AACA)
para as famílias F3, F4 e F5 em `rafael-arkhe/arkhe-chain`:
- `A-G5` (`F3` Árvores/Ensembles — `A8, A9, A11, A12`): estabilidade de split (`A8`),
  detecção OOD (`A9`), robustez a ruído de rótulo (`A11`) e calibração ECE +
  cobertura conformal sob shift (`A12` XGBoost, `AACA-I11`).
- `A-G6` (`F4` Margem — `A10` SVM): condições KKT, preservação de decisão sob
  aproximação de kernel Nyström e robustez adversarial.
- `A-G7` (`F5` Não Supervisionado/Latente — `A13–A16`, `AACA-I10`): múltiplos
  restarts + refinamento de Hartigan no K-Means em alta dimensão (`A13`),
  regularização de covariância no GMM (`A14`), diagnóstico de influência de
  outliers no PCA (`A15`) e teste de identificabilidade perto da fronteira
  i.i.d. no HMM (`A16`).
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

AACA_GATES_AG5_AG7_SCHEMA_VERSION = "arkhe.aaca-gates-ag5-ag7.v1"

# Limiares canônicos fail-closed (A-G5, A-G6, A-G7)
DEFAULT_MIN_SPLIT_FEATURE_AGREEMENT = 0.80
DEFAULT_MAX_SPLIT_THRESHOLD_CV = 0.15
DEFAULT_MIN_OOD_SEPARATION_GAP = 0.25
DEFAULT_MAX_NOISE_ACCURACY_DROP = 0.15
DEFAULT_MAX_BOOSTING_WEIGHT_RATIO = 50.0
DEFAULT_MAX_SHIFT_ECE = 0.10
DEFAULT_MAX_CONFORMAL_COVERAGE_GAP = 0.05

DEFAULT_MAX_KKT_VIOLATION = 1e-3
DEFAULT_MIN_NYSTROM_DECISION_AGREEMENT = 0.95
DEFAULT_MAX_NYSTROM_SPECTRAL_ERROR = 0.15
DEFAULT_MIN_SVM_ADVERSARIAL_ACCURACY = 0.80

DEFAULT_MIN_KMEANS_HIGH_DIM = 16
DEFAULT_MIN_KMEANS_RESTARTS = 5
DEFAULT_MIN_GMM_REG_COVAR = 1e-6
DEFAULT_MAX_GMM_CONDITION_NUMBER = 1e6
DEFAULT_MAX_PCA_SUBSPACE_DRIFT = 0.20
DEFAULT_MIN_HMM_IID_GAP = 0.05
DEFAULT_MIN_HMM_EMISSION_SEPARATION = 0.25


class AacaGateError(ValueError):
    """Erro fail-closed em contratos ou portões AACA (`A-G5`, `A-G6`, `A-G7`)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "aaca_gate_violation",
        invariant: str = "AACA-I0",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class AacaGateId(str, Enum):
    """Identificadores canônicos dos portões AACA cobertos por este módulo."""

    AG5 = "A-G5"
    AG6 = "A-G6"
    AG7 = "A-G7"


class AacaFamilyId(str, Enum):
    """Famílias algorítmicas AACA correspondentes a `A-G5`, `A-G6` e `A-G7`."""

    F3_TREES_ENSEMBLES = "F3"
    F4_MARGIN = "F4"
    F5_UNSUPERVISED_LATENT = "F5"


class AacaAlgorithmId(str, Enum):
    """Algoritmos AACA `A8`–`A16` governados por `A-G5`, `A-G6` e `A-G7`."""

    A8_DECISION_TREE = "A8"
    A9_RANDOM_FOREST = "A9"
    A10_SVM = "A10"
    A11_ADABOOST = "A11"
    A12_XGBOOST = "A12"
    A13_KMEANS = "A13"
    A14_GMM = "A14"
    A15_PCA = "A15"
    A16_HMM = "A16"


class EpistemicState(str, Enum):
    """Estado epistêmico derivado exclusivamente de artefato (`AACA-I9`)."""

    NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
    EMPIRICALLY_VALIDATED = "EMPIRICALLY_VALIDATED"
    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"


class ImpossibilityBoundType(str, Enum):
    """Limite formal de impossibilidade declarado no `AlgorithmCard` (`AACA-I3`)."""

    VC = "VC"
    PAC = "PAC"
    IDENTIFICATION = "identification"
    NFL = "NFL"


class AacaGateStatus(str, Enum):
    """Vereditos fail-closed dos portões AACA `A-G5`, `A-G6` e `A-G7`."""

    APPROVED = "APPROVED"
    REJECTED_INVALID_CARD = "REJECTED_INVALID_CARD"
    REJECTED_GATE_INFERENCE = "REJECTED_GATE_INFERENCE"
    REJECTED_UNLABELED_CLAIM = "REJECTED_UNLABELED_CLAIM"
    REJECTED_UNTESTED_MECHANISM = "REJECTED_UNTESTED_MECHANISM"
    REJECTED_INSUFFICIENT_SAMPLES = "REJECTED_INSUFFICIENT_SAMPLES"
    # A-G5 (F3 Árvores / Ensembles)
    REJECTED_SPLIT_INSTABILITY = "REJECTED_SPLIT_INSTABILITY"
    REJECTED_OOD_FAILURE = "REJECTED_OOD_FAILURE"
    REJECTED_LABEL_NOISE_COLLAPSE = "REJECTED_LABEL_NOISE_COLLAPSE"
    REJECTED_COVERAGE_EROSION = "REJECTED_COVERAGE_EROSION"
    # A-G6 (F4 Margem — SVM)
    REJECTED_KKT_VIOLATION = "REJECTED_KKT_VIOLATION"
    REJECTED_NYSTROM_DECISION_DRIFT = "REJECTED_NYSTROM_DECISION_DRIFT"
    REJECTED_ADVERSARIAL_FRAGILITY = "REJECTED_ADVERSARIAL_FRAGILITY"
    # A-G7 (F5 Não Supervisionado / Latente)
    REJECTED_MISSING_IDENTIFIABILITY_TEST = "REJECTED_MISSING_IDENTIFIABILITY_TEST"
    REJECTED_KMEANS_LOCAL_MINIMUM = "REJECTED_KMEANS_LOCAL_MINIMUM"
    REJECTED_GMM_COVARIANCE_SINGULAR = "REJECTED_GMM_COVARIANCE_SINGULAR"
    REJECTED_PCA_OUTLIER_INFLUENCE = "REJECTED_PCA_OUTLIER_INFLUENCE"
    REJECTED_HMM_NON_IDENTIFIABLE = "REJECTED_HMM_NON_IDENTIFIABLE"


@dataclass(frozen=True)
class AdversarialTestSpec:
    """Contrato de teste adversarial do Plano A -> B (Seam `S1`, `AACA-I2`)."""

    name: str
    mechanism_removed: str
    expected_failure: str


@dataclass(frozen=True)
class ImpossibilityBoundSpec:
    """Limite de impossibilidade comparado com o tamanho amostral real (`AACA-I3`)."""

    bound_type: ImpossibilityBoundType
    statement: str
    required_sample_size: int
    observed_sample_size: int


@dataclass(frozen=True)
class AlgorithmCard:
    """Contrato `AlgorithmCard` v1 do Plano A para admissão nos portões AACA."""

    algorithm_id: AacaAlgorithmId
    family_id: AacaFamilyId
    gate_id: AacaGateId
    invariant_statement: str
    invariant_derivation: str
    failure_modes: tuple[str, ...]
    adversarial_test: AdversarialTestSpec | None
    impossibility_bound: ImpossibilityBoundSpec | None
    problem_class: str
    inductive_bias: str
    claimed_epistemic_state: EpistemicState | None = None
    formal_proof_ref: str | None = None
    inferred_from_gate: str | None = None


@dataclass(frozen=True)
class EceConformalShiftReport:
    """Relatório de calibração ECE e cobertura conformal sob shift (`S3`, `AACA-I4`, `AACA-I11`)."""

    ece_in_domain: float
    ece_under_shift: float
    conformal_target_coverage: float
    conformal_observed_coverage: float
    shift_magnitude: float
    n_calibration: int
    n_shifted: int


@dataclass(frozen=True)
class IdentifiabilityTestSpec:
    """Evidência obrigatória de teste de identificabilidade para `A13`–`A16` (`AACA-I10`)."""

    method: str
    statistic: float
    threshold: float
    passed: bool
    near_iid_distance: float | None = None


@dataclass(frozen=True)
class Ag5TreeEvidence:
    """Evidências empíricas para o portão `A-G5` (`A8, A9, A11, A12`)."""

    split_feature_agreement: float | None = None
    split_threshold_cv: float | None = None
    ood_separation_gap: float | None = None
    ood_in_domain_mean_score: float | None = None
    ood_shifted_mean_score: float | None = None
    label_noise_rate: float | None = None
    clean_accuracy: float | None = None
    noisy_accuracy: float | None = None
    max_sample_weight_ratio: float | None = None
    ece_conformal_shift: EceConformalShiftReport | None = None


@dataclass(frozen=True)
class Ag6SvmEvidence:
    """Evidências matemáticas e empíricas para o portão `A-G6` (`A10` SVM)."""

    kkt_max_violation: float
    kkt_dual_feasibility_ok: bool
    kkt_sum_alpha_y: float
    nystrom_n_landmarks: int
    nystrom_decision_agreement: float
    nystrom_spectral_error: float
    adversarial_epsilon: float
    adversarial_accuracy: float
    adversarial_min_margin: float


@dataclass(frozen=True)
class Ag7UnsupervisedEvidence:
    """Evidências empíricas para o portão `A-G7` (`A13–A16`, `AACA-I10`)."""

    identifiability_test: IdentifiabilityTestSpec | None = None
    # A13: K-Means em alta dimensão (múltiplos restarts + Hartigan)
    kmeans_dimension: int | None = None
    kmeans_n_restarts: int | None = None
    kmeans_hartigan_applied: bool = False
    kmeans_single_restart_inertia: float | None = None
    kmeans_hartigan_inertia: float | None = None
    # A14: GMM com regularização de covariância
    gmm_reg_covar: float | None = None
    gmm_min_eigenvalue: float | None = None
    gmm_max_condition_number: float | None = None
    # A15: PCA diagnóstico de influência de outliers
    pca_outlier_diagnostic_applied: bool = False
    pca_subspace_angle_sin: float | None = None
    # A16: HMM identificabilidade perto da fronteira i.i.d.
    hmm_iid_boundary_distance: float | None = None
    hmm_min_emission_separation: float | None = None


@dataclass(frozen=True)
class UnsupervisedPipelineDescriptor:
    """Descritor de pipeline não supervisionado auditado pelo guardrail `AACA-I10`."""

    pipeline_id: str
    algorithm_id: AacaAlgorithmId
    identifiability_test: IdentifiabilityTestSpec | None = None


@dataclass(frozen=True)
class AacaGateVerdict:
    """Veredito imutável, auditável e fail-closed de um portão AACA."""

    gate_id: AacaGateId
    algorithm_id: AacaAlgorithmId
    approved: bool
    status: AacaGateStatus
    epistemic_state: EpistemicState
    invariants_checked: tuple[str, ...]
    metrics: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    reasons: tuple[str, ...] = ()
    evidence_digest: str = ""
    schema_version: str = AACA_GATES_AG5_AG7_SCHEMA_VERSION


@runtime_checkable
class GateAG5Protocol(Protocol):
    """Protocolo do portão `A-G5` (F3 Árvores/Ensembles: `A8, A9, A11, A12`)."""

    def evaluate(
        self,
        card: AlgorithmCard,
        evidence: Ag5TreeEvidence,
    ) -> AacaGateVerdict: ...


@runtime_checkable
class GateAG6Protocol(Protocol):
    """Protocolo do portão `A-G6` (F4 Margem: `A10` SVM)."""

    def evaluate(
        self,
        card: AlgorithmCard,
        evidence: Ag6SvmEvidence,
    ) -> AacaGateVerdict: ...


@runtime_checkable
class GateAG7Protocol(Protocol):
    """Protocolo do portão `A-G7` (F5 Não Supervisionado/Latente: `A13–A16`)."""

    def evaluate(
        self,
        card: AlgorithmCard,
        evidence: Ag7UnsupervisedEvidence,
    ) -> AacaGateVerdict: ...
