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

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

import numpy as np

from arkhe_runtime.aaca_algorithm_card import (
    AacaEpistemicState,
    AacaGateId,
    AdversarialMechanismTest,
    AlgorithmCardV1,
    AlgorithmFamily,
    EpistemicState,
    ImpossibilityBound,
    ImpossibilityBoundKind,
)
from arkhe_runtime.aaca_calibration_conformal import (
    CalibrationConformalError,
    CalibrationShiftEvidence,
    ConformalCoverageReport,
    ConformalShiftSpec,
    EceBinningSpec,
    EceReport,
    NonconformityMode,
    evaluate_conformal_shift,
    evaluate_ece,
)
from arkhe_runtime.experiment_contract import sha256_jcs_canonical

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


# Aliases explícitos apontando para a fonte única canônica em
# `arkhe_runtime.aaca_algorithm_card` (sem redefinição duplicada).
AacaFamilyId = AlgorithmFamily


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
    ece_report: EceReport | None = None
    conformal_report: ConformalCoverageReport | None = None
    calibration_evidence: CalibrationShiftEvidence | None = None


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
    # Seam S3 (F5): calibração ECE e cobertura conformal sob shift (latente/OOD)
    ece_report: EceReport | None = None
    conformal_report: ConformalCoverageReport | None = None
    calibration_evidence: CalibrationShiftEvidence | None = None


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
    epistemic_state: AacaEpistemicState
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
        card: AlgorithmCardV1,
        evidence: Ag5TreeEvidence,
    ) -> AacaGateVerdict: ...


@runtime_checkable
class GateAG6Protocol(Protocol):
    """Protocolo do portão `A-G6` (F4 Margem: `A10` SVM)."""

    def evaluate(
        self,
        card: AlgorithmCardV1,
        evidence: Ag6SvmEvidence,
    ) -> AacaGateVerdict: ...


@runtime_checkable
class GateAG7Protocol(Protocol):
    """Protocolo do portão `A-G7` (F5 Não Supervisionado/Latente: `A13–A16`)."""

    def evaluate(
        self,
        card: AlgorithmCardV1,
        evidence: Ag7UnsupervisedEvidence,
    ) -> AacaGateVerdict: ...


_GATE_ALLOWED_ALGORITHMS: Mapping[AacaGateId, frozenset[AacaAlgorithmId]] = MappingProxyType(
    {
        AacaGateId.AG5: frozenset(
            {
                AacaAlgorithmId.A8_DECISION_TREE,
                AacaAlgorithmId.A9_RANDOM_FOREST,
                AacaAlgorithmId.A11_ADABOOST,
                AacaAlgorithmId.A12_XGBOOST,
            }
        ),
        AacaGateId.AG6: frozenset({AacaAlgorithmId.A10_SVM}),
        AacaGateId.AG7: frozenset(
            {
                AacaAlgorithmId.A13_KMEANS,
                AacaAlgorithmId.A14_GMM,
                AacaAlgorithmId.A15_PCA,
                AacaAlgorithmId.A16_HMM,
            }
        ),
    }
)

_GATE_EXPECTED_FAMILY: Mapping[AacaGateId, AlgorithmFamily] = MappingProxyType(
    {
        AacaGateId.A_G5: AlgorithmFamily.F3,
        AacaGateId.A_G6: AlgorithmFamily.F4,
        AacaGateId.A_G7: AlgorithmFamily.F5,
    }
)


def _is_finite_number(value: Any) -> bool:
    """Retorna True apenas para int/float finito (rejeitando bool, NaN e Inf)."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return math.isfinite(float(value))


def _canonical_digest(payload: Mapping[str, Any]) -> str:
    """Calcula SHA-256 canônico fail-closed (`UTF-8 -> NFC -> JCS`) do veredito e das evidências."""
    return sha256_jcs_canonical(payload)


def _resolve_algorithm_id(raw_id: str | AacaAlgorithmId) -> AacaAlgorithmId | None:
    if isinstance(raw_id, AacaAlgorithmId):
        return raw_id
    if isinstance(raw_id, str):
        try:
            return AacaAlgorithmId(raw_id.strip())
        except ValueError:
            return None
    return None


def _build_verdict(
    *,
    gate_id: AacaGateId,
    algorithm_id: AacaAlgorithmId,
    approved: bool,
    status: AacaGateStatus,
    epistemic_state: AacaEpistemicState,
    invariants_checked: Sequence[str],
    metrics: Mapping[str, Any],
    reasons: Sequence[str],
) -> AacaGateVerdict:
    frozen_metrics = MappingProxyType(dict(metrics))
    frozen_invariants = tuple(invariants_checked)
    frozen_reasons = tuple(reasons)
    algo_value = algorithm_id.value if isinstance(algorithm_id, Enum) else str(algorithm_id)
    digest = _canonical_digest(
        {
            "schema_version": AACA_GATES_AG5_AG7_SCHEMA_VERSION,
            "gate_id": gate_id.value,
            "algorithm_id": algo_value,
            "approved": approved,
            "status": status.value,
            "epistemic_state": epistemic_state.value,
            "invariants_checked": list(frozen_invariants),
            "metrics": dict(frozen_metrics),
            "reasons": list(frozen_reasons),
        }
    )
    return AacaGateVerdict(
        gate_id=gate_id,
        algorithm_id=algorithm_id,
        approved=approved,
        status=status,
        epistemic_state=epistemic_state,
        invariants_checked=frozen_invariants,
        metrics=frozen_metrics,
        reasons=frozen_reasons,
        evidence_digest=digest,
    )


def validate_algorithm_card(
    card: AlgorithmCardV1,
    expected_gate: AacaGateId,
) -> tuple[AacaGateStatus | None, tuple[str, ...], AacaEpistemicState]:
    """Valida invariantes transversais AACA (`I1`, `I2`, `I3`, `I8`, `I9`, `I12`) sobre `AlgorithmCardV1`.

    Retorna `(rejection_status, reasons, derived_epistemic_state)`.
    Se `rejection_status` for `None`, o `AlgorithmCardV1` passou na triagem estrutural.
    """
    if not isinstance(card, AlgorithmCardV1):
        return (
            AacaGateStatus.REJECTED_INVALID_CARD,
            (f"Esperado AlgorithmCardV1 canônico, recebido {type(card).__name__}.",),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    # AACA-I12: proibição estrita de aprovação por inferência de outro gate
    if card.inferred_from_gate is not None and card.inferred_from_gate.strip() != "":
        return (
            AacaGateStatus.REJECTED_GATE_INFERENCE,
            (
                f"AACA-I12: aprovação por inferência a partir de '{card.inferred_from_gate}' "
                "é proibida.",
            ),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    if card.admission_gate is not expected_gate:
        return (
            AacaGateStatus.REJECTED_INVALID_CARD,
            (
                f"Gate do card '{card.admission_gate.value}' diverge do esperado "
                f"'{expected_gate.value}'.",
            ),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    expected_family = _GATE_EXPECTED_FAMILY[expected_gate]
    if card.family is not expected_family:
        return (
            AacaGateStatus.REJECTED_INVALID_CARD,
            (
                f"Família '{card.family.value}' inválida para {expected_gate.value} "
                f"(esperado '{expected_family.value}').",
            ),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    resolved_alg = _resolve_algorithm_id(card.algorithm_id)
    if resolved_alg is None or resolved_alg not in _GATE_ALLOWED_ALGORITHMS[expected_gate]:
        return (
            AacaGateStatus.REJECTED_INVALID_CARD,
            (f"Algoritmo '{card.algorithm_id}' não pertence ao gate {expected_gate.value}.",),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    # AACA-I1: invariante derivado obrigatório
    if not isinstance(card.invariant_derivation, str) or not card.invariant_derivation.strip():
        return (
            AacaGateStatus.REJECTED_INVALID_CARD,
            ("AACA-I1: invariant_derivation é obrigatório.",),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    if not card.failure_modes or any(not m.strip() for m in card.failure_modes):
        return (
            AacaGateStatus.REJECTED_INVALID_CARD,
            ("Modos de falha nomeados são obrigatórios no AlgorithmCardV1.",),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    # Seam S1 / AACA-I2: teste adversarial com mechanism_removed obrigatório
    if (
        not isinstance(card.adversarial_test, AdversarialMechanismTest)
        or not card.adversarial_test.test_name.strip()
        or not card.adversarial_test.mechanism_removed.strip()
        or not card.adversarial_test.expected_failure.strip()
    ):
        return (
            AacaGateStatus.REJECTED_UNTESTED_MECHANISM,
            ("AACA-I2/S1: adversarial_test com mechanism_removed é obrigatório.",),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    # AACA-I8: declaração explícita de problem_class + inductive_bias (NFL)
    if not card.problem_class.strip() or not card.inductive_bias.strip():
        return (
            AacaGateStatus.REJECTED_INVALID_CARD,
            ("AACA-I8: problem_class e inductive_bias (NFL) são obrigatórios.",),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    # AACA-I3: limite de impossibilidade comparado com n real
    if (
        not isinstance(card.impossibility_bound, ImpossibilityBound)
        or not isinstance(card.impossibility_bound.kind, ImpossibilityBoundKind)
        or not card.impossibility_bound.statement.strip()
    ):
        return (
            AacaGateStatus.REJECTED_INVALID_CARD,
            ("AACA-I3: impossibility_bound declarado é obrigatório.",),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )
    min_n = card.impossibility_bound.min_samples_n
    obs_n = card.impossibility_bound.observed_samples_n
    if min_n is not None and (min_n <= 0 or (obs_n is not None and obs_n < min_n)):
        return (
            AacaGateStatus.REJECTED_INSUFFICIENT_SAMPLES,
            (
                "AACA-I3: tamanho amostral observado "
                f"({obs_n}) é inferior ao limite exigido ({min_n}).",
            ),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    # AACA-I9 / Seam S4: epistemic_state derivado de artefato, nunca atribuído sem prova formal
    has_formal_proof = bool(
        (card.formal_proof_digest and card.formal_proof_digest.strip())
        or (card.formal_proof_ref and card.formal_proof_ref.strip())
    )
    if (
        card.claimed_epistemic_state is AacaEpistemicState.FORMALLY_VERIFIED
        and not has_formal_proof
    ):
        return (
            AacaGateStatus.REJECTED_UNLABELED_CLAIM,
            ("AACA-I9/S4: FORMALLY_VERIFIED exige formal_proof_digest ou formal_proof_ref.",),
            AacaEpistemicState.NOT_DEMONSTRATED,
        )

    derived_state = (
        AacaEpistemicState.FORMALLY_VERIFIED
        if has_formal_proof
        else AacaEpistemicState.EMPIRICALLY_VALIDATED
    )
    return None, (), derived_state


# ---------------------------------------------------------------------------
# Verificadores numéricos determinísticos — A-G5 (F3: A8, A9, A11, A12)
# ---------------------------------------------------------------------------


def _best_gini_stump(x: np.ndarray, y: np.ndarray) -> tuple[int, float]:
    """Encontra o melhor split binário de 1 nível (feature, limiar) por impureza de Gini."""
    n_samples, n_features = x.shape
    best_gini = float("inf")
    best_feature = 0
    best_threshold = 0.0

    for f_idx in range(n_features):
        col = x[:, f_idx]
        order = np.argsort(col)
        sorted_x = col[order]
        sorted_y = y[order]
        # Avalia candidatos únicos de ponto médio
        diffs = sorted_x[1:] != sorted_x[:-1]
        candidate_indices = np.flatnonzero(diffs)
        for idx in candidate_indices:
            left_n = idx + 1
            right_n = n_samples - left_n
            left_pos = float(np.sum(sorted_y[:left_n]))
            right_pos = float(np.sum(sorted_y[left_n:]))
            p_left = left_pos / left_n
            p_right = right_pos / right_n
            gini_left = 1.0 - p_left * p_left - (1.0 - p_left) ** 2
            gini_right = 1.0 - p_right * p_right - (1.0 - p_right) ** 2
            weighted_gini = (left_n * gini_left + right_n * gini_right) / n_samples
            if weighted_gini < best_gini:
                best_gini = weighted_gini
                best_feature = f_idx
                best_threshold = 0.5 * float(sorted_x[idx] + sorted_x[idx + 1])

    return best_feature, best_threshold


def measure_tree_split_stability(
    x: np.ndarray,
    y: np.ndarray,
    *,
    n_bootstraps: int = 12,
    seed: int = 0,
) -> tuple[float, float]:
    """Mede estabilidade do split raiz (`A8`) sob reamostragens bootstrap.

    Retorna `(feature_agreement_rate, threshold_cv)`.
    """
    x_arr = np.asarray(x, dtype=np.float64)
    y_arr = np.asarray(y, dtype=np.float64).reshape(-1)
    if x_arr.ndim != 2 or x_arr.shape[0] < 4 or x_arr.shape[0] != y_arr.shape[0]:
        raise AacaGateError(
            "Entrada inválida para measure_tree_split_stability.",
            reason="invalid_split_stability_input",
            invariant="A-G5",
        )
    if n_bootstraps < 2:
        raise AacaGateError(
            "n_bootstraps deve ser >= 2.",
            reason="invalid_bootstraps",
            invariant="A-G5",
        )

    rng = np.random.default_rng(seed)
    n_samples = x_arr.shape[0]
    features: list[int] = []
    thresholds: list[float] = []
    for _ in range(n_bootstraps):
        idx = rng.integers(0, n_samples, size=n_samples)
        f_idx, thresh = _best_gini_stump(x_arr[idx], y_arr[idx])
        features.append(f_idx)
        thresholds.append(thresh)

    # Moda da feature escolhida
    counts: dict[int, int] = {}
    for f_idx in features:
        counts[f_idx] = counts.get(f_idx, 0) + 1
    modal_feature = max(counts, key=lambda k: counts[k])
    agreement = counts[modal_feature] / float(n_bootstraps)

    modal_thresholds = np.array(
        [t for f, t in zip(features, thresholds, strict=True) if f == modal_feature],
        dtype=np.float64,
    )
    feature_scale = max(float(np.std(x_arr[:, modal_feature])), 1e-6)
    threshold_cv = float(np.std(modal_thresholds)) / feature_scale
    return agreement, threshold_cv


def measure_forest_ood_separation(
    in_domain_scores: Sequence[float] | np.ndarray,
    ood_scores: Sequence[float] | np.ndarray,
) -> tuple[float, float, float]:
    """Mede separação OOD (`A9`) entre escores de incerteza in-domain e OOD.

    Retorna `(separation_gap, in_domain_mean, ood_mean)`.
    """
    in_arr = np.asarray(in_domain_scores, dtype=np.float64).reshape(-1)
    ood_arr = np.asarray(ood_scores, dtype=np.float64).reshape(-1)
    if in_arr.size == 0 or ood_arr.size == 0:
        raise AacaGateError(
            "Vetores de escore in-domain e OOD não podem ser vazios.",
            reason="empty_ood_scores",
            invariant="A-G5",
        )
    if not (np.all(np.isfinite(in_arr)) and np.all(np.isfinite(ood_arr))):
        raise AacaGateError(
            "Escores OOD contêm valores não finitos.",
            reason="non_finite_ood_scores",
            invariant="A-G5",
        )
    in_mean = float(np.mean(in_arr))
    ood_mean = float(np.mean(ood_arr))
    return ood_mean - in_mean, in_mean, ood_mean


# ---------------------------------------------------------------------------
# Verificadores numéricos determinísticos — A-G6 (F4: A10 SVM)
# ---------------------------------------------------------------------------


def verify_svm_kkt_conditions(
    alphas: Sequence[float] | np.ndarray,
    y: Sequence[float] | np.ndarray,
    decision_values: Sequence[float] | np.ndarray,
    c_reg: float,
    *,
    tol: float = DEFAULT_MAX_KKT_VIOLATION,
) -> tuple[float, bool, float]:
    """Verifica condições de otimalidade KKT de SVM binária (`A10`).

    Checa:
    1. Viabilidade dual: $0 \\le \\alpha_i \\le C$;
    2. Restrição de igualdade: $\\sum_i \\alpha_i y_i = 0$;
    3. Folga complementar:
       - $\\alpha_i = 0 \\implies y_i f(x_i) \\ge 1$;
       - $0 < \\alpha_i < C \\implies y_i f(x_i) = 1$;
       - $\\alpha_i = C \\implies y_i f(x_i) \\le 1$.

    Retorna `(max_violation, dual_feasibility_ok, sum_alpha_y)`.
    """
    a = np.asarray(alphas, dtype=np.float64).reshape(-1)
    y_arr = np.asarray(y, dtype=np.float64).reshape(-1)
    f = np.asarray(decision_values, dtype=np.float64).reshape(-1)
    if a.size == 0 or a.size != y_arr.size or a.size != f.size or c_reg <= 0.0:
        raise AacaGateError(
            "Entradas inválidas para verify_svm_kkt_conditions.",
            reason="invalid_kkt_input",
            invariant="A-G6",
        )

    box_violation = float(np.max(np.maximum(0.0, np.maximum(-a, a - c_reg))))
    sum_ay = float(np.dot(a, y_arr))
    margins = y_arr * f

    comp_violations = np.zeros_like(a)
    for i in range(a.size):
        if a[i] <= tol:
            comp_violations[i] = max(0.0, 1.0 - margins[i])
        elif a[i] >= c_reg - tol:
            comp_violations[i] = max(0.0, margins[i] - 1.0)
        else:
            comp_violations[i] = abs(margins[i] - 1.0)

    max_violation = float(max(box_violation, abs(sum_ay), float(np.max(comp_violations))))
    dual_ok = box_violation <= tol and abs(sum_ay) <= tol
    return max_violation, dual_ok, sum_ay


def _rbf_kernel(x1: np.ndarray, x2: np.ndarray, gamma: float) -> np.ndarray:
    sq_dists = (
        np.sum(x1 * x1, axis=1, keepdims=True)
        + np.sum(x2 * x2, axis=1, keepdims=True).T
        - 2.0 * (x1 @ x2.T)
    )
    return np.exp(-gamma * np.maximum(sq_dists, 0.0))


def evaluate_nystrom_decision_preservation(
    x_train: np.ndarray,
    y_train: np.ndarray,
    x_test: np.ndarray,
    *,
    gamma: float = 0.5,
    n_landmarks: int = 32,
    c_reg: float = 1.0,
    seed: int = 0,
) -> tuple[float, float]:
    """Compara decisões de kernel RBF exato vs aproximação de Nyström (`A10`).

    Constrói a matriz de kernel exata $K$ e a aproximação de Nyström
    $\\tilde{K} = K_{nm} K_{mm}^{+} K_{nm}^\\top$, resolve o sistema dual regularizado
    $(K + \\lambda I)\\alpha = y$ com $\\lambda = 1/C$ e mede:
    - `decision_agreement`: fração de predições binárias idênticas em `x_test`;
    - `spectral_error`: erro relativo de Frobenius $\\|K - \\tilde{K}\\|_F / \\|K\\|_F$.
    """
    x_tr = np.asarray(x_train, dtype=np.float64)
    y_tr = np.asarray(y_train, dtype=np.float64).reshape(-1)
    x_te = np.asarray(x_test, dtype=np.float64)
    if x_tr.ndim != 2 or x_te.ndim != 2 or x_tr.shape[0] != y_tr.size or n_landmarks < 1:
        raise AacaGateError(
            "Entradas inválidas para evaluate_nystrom_decision_preservation.",
            reason="invalid_nystrom_input",
            invariant="A-G6",
        )

    n_train = x_tr.shape[0]
    m = min(int(n_landmarks), n_train)
    rng = np.random.default_rng(seed)
    landmark_idx = rng.choice(n_train, size=m, replace=False)
    landmarks = x_tr[landmark_idx]

    k_exact = _rbf_kernel(x_tr, x_tr, gamma)
    k_test_exact = _rbf_kernel(x_te, x_tr, gamma)

    k_nm = _rbf_kernel(x_tr, landmarks, gamma)
    k_mm = _rbf_kernel(landmarks, landmarks, gamma)
    k_te_m = _rbf_kernel(x_te, landmarks, gamma)

    # Pseudo-inversa regularizada de K_mm via decomposição espectral
    eigvals, eigvecs = np.linalg.eigh(k_mm)
    inv_sqrt = np.where(eigvals > 1e-10, 1.0 / np.sqrt(np.maximum(eigvals, 1e-10)), 0.0)
    proj = eigvecs * inv_sqrt[np.newaxis, :]
    phi_tr = k_nm @ proj
    phi_te = k_te_m @ proj

    k_nystrom = phi_tr @ phi_tr.T
    spectral_error = float(
        np.linalg.norm(k_exact - k_nystrom, ord="fro")
        / max(float(np.linalg.norm(k_exact, ord="fro")), 1e-12)
    )

    lam = 1.0 / max(float(c_reg), 1e-6)
    alpha_exact = np.linalg.solve(k_exact + lam * np.eye(n_train), y_tr)
    pred_exact = np.where((k_test_exact @ alpha_exact) >= 0.0, 1.0, -1.0)

    # Solução primal equivalente no espaço de Nyström (Woodbury)
    w_nystrom = np.linalg.solve(phi_tr.T @ phi_tr + lam * np.eye(m), phi_tr.T @ y_tr)
    pred_nystrom = np.where((phi_te @ w_nystrom) >= 0.0, 1.0, -1.0)

    agreement = float(np.mean(pred_exact == pred_nystrom))
    return agreement, spectral_error


def evaluate_svm_adversarial_robustness(
    weights: Sequence[float] | np.ndarray,
    bias: float,
    x_test: np.ndarray,
    y_test: Sequence[float] | np.ndarray,
    *,
    epsilon: float = 0.1,
) -> tuple[float, float]:
    """Avalia robustez adversarial L_inf exata de hiperplano SVM (`A10`).

    Para perturbação adversarial ótima $\\|\\delta\\|_\\infty \\le \\epsilon$,
    a margem funcional no pior caso é $y_i(w^\\top x_i + b) - \\epsilon \\|w\\|_1$.
    Retorna `(adversarial_accuracy, min_adversarial_margin)`.
    """
    w = np.asarray(weights, dtype=np.float64).reshape(-1)
    x_te = np.asarray(x_test, dtype=np.float64)
    y_te = np.asarray(y_test, dtype=np.float64).reshape(-1)
    if x_te.ndim != 2 or x_te.shape[1] != w.size or x_te.shape[0] != y_te.size or epsilon < 0.0:
        raise AacaGateError(
            "Entradas inválidas para evaluate_svm_adversarial_robustness.",
            reason="invalid_adversarial_input",
            invariant="A-G6",
        )
    raw_margins = y_te * (x_te @ w + float(bias))
    adv_margins = raw_margins - float(epsilon) * float(np.sum(np.abs(w)))
    adv_accuracy = float(np.mean(adv_margins > 0.0))
    return adv_accuracy, float(np.min(adv_margins))


# ---------------------------------------------------------------------------
# Verificadores numéricos determinísticos — A-G7 (F5: A13, A14, A15, A16)
# ---------------------------------------------------------------------------


def filter_identifiable_unsupervised_pipelines(
    pipelines: Sequence[UnsupervisedPipelineDescriptor],
) -> tuple[tuple[UnsupervisedPipelineDescriptor, ...], tuple[UnsupervisedPipelineDescriptor, ...]]:
    """Remove em modo fail-closed pipelines não supervisionados sem `identifiability_test` (`AACA-I10`).

    Retorna `(admitted_pipelines, removed_pipelines)`.
    """
    admitted: list[UnsupervisedPipelineDescriptor] = []
    removed: list[UnsupervisedPipelineDescriptor] = []
    for pipe in pipelines:
        if pipe.identifiability_test is None or not pipe.identifiability_test.method.strip():
            removed.append(pipe)
        else:
            admitted.append(pipe)
    return tuple(admitted), tuple(removed)


def _lloyd_kmeans(
    x: np.ndarray,
    init_centers: np.ndarray,
    *,
    max_iter: int = 30,
) -> tuple[np.ndarray, np.ndarray, float]:
    centers = init_centers.copy()
    k = centers.shape[0]
    labels = np.zeros(x.shape[0], dtype=np.int64)
    for _ in range(max_iter):
        dists = np.sum((x[:, np.newaxis, :] - centers[np.newaxis, :, :]) ** 2, axis=2)
        new_labels = np.argmin(dists, axis=1)
        if np.array_equal(new_labels, labels):
            break
        labels = new_labels
        for c in range(k):
            mask = labels == c
            if np.any(mask):
                centers[c] = np.mean(x[mask], axis=0)
    inertia = float(np.sum((x - centers[labels]) ** 2))
    return centers, labels, inertia


def _kmeans_plus_plus_init(x: np.ndarray, k: int, rng: np.random.Generator) -> np.ndarray:
    n_samples = x.shape[0]
    centers = np.empty((k, x.shape[1]), dtype=np.float64)
    first = int(rng.integers(0, n_samples))
    centers[0] = x[first]
    min_sq_dists = np.sum((x - centers[0]) ** 2, axis=1)
    for c in range(1, k):
        total = float(np.sum(min_sq_dists))
        if total <= 0.0:
            centers[c] = x[int(rng.integers(0, n_samples))]
        else:
            probs = min_sq_dists / total
            chosen = int(rng.choice(n_samples, p=probs))
            centers[c] = x[chosen]
        new_sq = np.sum((x - centers[c]) ** 2, axis=1)
        min_sq_dists = np.minimum(min_sq_dists, new_sq)
    return centers


def _hartigan_wong_refine(
    x: np.ndarray,
    centers: np.ndarray,
    labels: np.ndarray,
    *,
    max_passes: int = 10,
) -> tuple[np.ndarray, np.ndarray, float]:
    """Refinamento de Hartigan-Wong por transferência ponto a ponto de menor SSE."""
    n_samples = x.shape[0]
    k = centers.shape[0]
    cur_centers = centers.copy()
    cur_labels = labels.copy()
    counts = np.bincount(cur_labels, minlength=k).astype(np.float64)

    for _ in range(max_passes):
        moved = False
        for i in range(n_samples):
            c_old = int(cur_labels[i])
            if counts[c_old] <= 1.0:
                continue
            xi = x[i]
            # Redução exata de SSE ao remover xi de c_old (fórmula de Hartigan)
            remove_cost = (counts[c_old] / (counts[c_old] - 1.0)) * float(
                np.sum((xi - cur_centers[c_old]) ** 2)
            )
            best_c = c_old
            best_delta = 0.0
            for c_new in range(k):
                if c_new == c_old:
                    continue
                add_cost = (counts[c_new] / (counts[c_new] + 1.0)) * float(
                    np.sum((xi - cur_centers[c_new]) ** 2)
                )
                delta = add_cost - remove_cost
                if delta < best_delta - 1e-12:
                    best_delta = delta
                    best_c = c_new
            if best_c != c_old:
                cur_centers[c_old] = (counts[c_old] * cur_centers[c_old] - xi) / (
                    counts[c_old] - 1.0
                )
                counts[c_old] -= 1.0
                cur_centers[best_c] = (counts[best_c] * cur_centers[best_c] + xi) / (
                    counts[best_c] + 1.0
                )
                counts[best_c] += 1.0
                cur_labels[i] = best_c
                moved = True
        if not moved:
            break

    inertia = float(np.sum((x - cur_centers[cur_labels]) ** 2))
    return cur_centers, cur_labels, inertia


def run_kmeans_high_dim_restarts_hartigan(
    x: np.ndarray,
    k: int,
    *,
    n_restarts: int = 8,
    max_iter: int = 30,
    seed: int = 0,
) -> dict[str, float | int | bool]:
    """Executa K-Means em alta dimensão comparando 1 restart Lloyd vs múltiplos restarts + Hartigan (`A13`)."""
    x_arr = np.asarray(x, dtype=np.float64)
    if x_arr.ndim != 2 or k < 2 or x_arr.shape[0] <= k or n_restarts < 1:
        raise AacaGateError(
            "Entradas inválidas para run_kmeans_high_dim_restarts_hartigan.",
            reason="invalid_kmeans_input",
            invariant="A-G7",
        )

    rng = np.random.default_rng(seed)
    # Baseline: 1 restart com inicialização aleatória simples + Lloyd
    single_init = x_arr[rng.choice(x_arr.shape[0], size=k, replace=False)]
    _, _, single_inertia = _lloyd_kmeans(x_arr, single_init, max_iter=max_iter)

    # Mecanismo AACA A13: múltiplos restarts (k-means++) + refinamento Hartigan-Wong
    best_inertia = float("inf")
    for r in range(n_restarts):
        r_rng = np.random.default_rng(seed + 1009 * (r + 1))
        init_c = _kmeans_plus_plus_init(x_arr, k, r_rng)
        c_lloyd, l_lloyd, _ = _lloyd_kmeans(x_arr, init_c, max_iter=max_iter)
        _, _, h_inertia = _hartigan_wong_refine(x_arr, c_lloyd, l_lloyd)
        if h_inertia < best_inertia:
            best_inertia = h_inertia

    return {
        "dimension": int(x_arr.shape[1]),
        "n_restarts": int(n_restarts),
        "hartigan_applied": True,
        "single_restart_inertia": float(single_inertia),
        "hartigan_inertia": float(best_inertia),
    }


def verify_gmm_covariance_regularization(
    covariances: Sequence[np.ndarray],
    *,
    reg_covar: float = 1e-4,
    max_condition_number: float = DEFAULT_MAX_GMM_CONDITION_NUMBER,
) -> tuple[float, float, bool]:
    """Verifica regularização de covariância em GMM (`A14`): PSD estrito e condicionamento.

    Retorna `(min_eigenvalue, max_condition_number_observed, is_well_conditioned)`.
    """
    if not covariances or reg_covar < 0.0:
        raise AacaGateError(
            "Lista de matrizes de covariância GMM inválida.",
            reason="invalid_gmm_covariances",
            invariant="A-G7",
        )
    min_eig = float("inf")
    max_cond = 0.0
    for cov in covariances:
        mat = np.asarray(cov, dtype=np.float64)
        if mat.ndim != 2 or mat.shape[0] != mat.shape[1]:
            raise AacaGateError(
                "Matriz de covariância GMM deve ser quadrada.",
                reason="non_square_gmm_covariance",
                invariant="A-G7",
            )
        reg_mat = 0.5 * (mat + mat.T) + reg_covar * np.eye(mat.shape[0])
        eigvals = np.linalg.eigvalsh(reg_mat)
        cur_min = float(np.min(eigvals))
        cur_max = float(np.max(eigvals))
        min_eig = min(min_eig, cur_min)
        cond = float("inf") if cur_min <= 0.0 else cur_max / cur_min
        max_cond = max(max_cond, cond)

    min_allowed_eig = max(reg_covar, DEFAULT_MIN_GMM_REG_COVAR) * (1.0 - 1e-9)
    well_conditioned = min_eig >= min_allowed_eig and max_cond <= max_condition_number
    return min_eig, max_cond, well_conditioned


def measure_pca_outlier_influence(
    x_clean: np.ndarray,
    x_contaminated: np.ndarray,
    *,
    n_components: int = 2,
) -> float:
    """Mede deriva angular máxima $\\sin\\theta$ entre subespaços PCA limpo e contaminado (`A15`)."""
    xc = np.asarray(x_clean, dtype=np.float64)
    xo = np.asarray(x_contaminated, dtype=np.float64)
    if (
        xc.ndim != 2
        or xo.ndim != 2
        or xc.shape[1] != xo.shape[1]
        or n_components < 1
        or n_components > xc.shape[1]
    ):
        raise AacaGateError(
            "Entradas inválidas para measure_pca_outlier_influence.",
            reason="invalid_pca_input",
            invariant="A-G7",
        )
    xc_centered = xc - np.mean(xc, axis=0, keepdims=True)
    xo_centered = xo - np.mean(xo, axis=0, keepdims=True)
    _, _, vt_clean = np.linalg.svd(xc_centered, full_matrices=False)
    _, _, vt_out = np.linalg.svd(xo_centered, full_matrices=False)
    v_clean = vt_clean[:n_components].T
    v_out = vt_out[:n_components].T

    # Cossenos dos ângulos principais via valores singulares de V_clean^T V_out
    singular_vals = np.linalg.svd(v_clean.T @ v_out, compute_uv=False)
    min_cos = float(np.clip(np.min(singular_vals), 0.0, 1.0))
    return float(math.sqrt(max(0.0, 1.0 - min_cos * min_cos)))


def evaluate_hmm_identifiability_near_iid(
    transition_matrix: np.ndarray,
    emission_means: np.ndarray,
    *,
    min_iid_gap: float = DEFAULT_MIN_HMM_IID_GAP,
    min_emission_sep: float = DEFAULT_MIN_HMM_EMISSION_SEPARATION,
) -> IdentifiabilityTestSpec:
    """Teste de identificabilidade de HMM perto da fronteira i.i.d. (`A16`, `AACA-I10`).

    Em um HMM com matriz de transição estocástica $A$ e distribuição estacionária $\\pi$,
    a fronteira não identificável i.i.d. ocorre quando todas as linhas de $A$ colapsam
    para $\\pi^\\top$ ($A = \\mathbf{1}\\pi^\\top$, posto 1) ou quando as emissões dos
    estados latentes são indistinguíveis.
    """
    a = np.asarray(transition_matrix, dtype=np.float64)
    means = np.asarray(emission_means, dtype=np.float64)
    if a.ndim != 2 or a.shape[0] != a.shape[1] or a.shape[0] < 2:
        raise AacaGateError(
            "Matriz de transição HMM deve ser quadrada (>= 2 estados).",
            reason="invalid_hmm_transition",
            invariant="AACA-I10",
        )
    if means.ndim == 1:
        means = means[:, np.newaxis]
    if means.shape[0] != a.shape[0]:
        raise AacaGateError(
            "emission_means deve ter uma linha por estado latente do HMM.",
            reason="invalid_hmm_emissions",
            invariant="AACA-I10",
        )
    if np.any(a < -1e-12) or not np.allclose(np.sum(a, axis=1), 1.0, atol=1e-6):
        raise AacaGateError(
            "Matriz de transição HMM deve ser estocástica por linha.",
            reason="non_stochastic_hmm_transition",
            invariant="AACA-I10",
        )

    # Distribuição estacionária aproximada por iteração de potência
    k = a.shape[0]
    pi = np.full(k, 1.0 / k, dtype=np.float64)
    for _ in range(200):
        pi_next = pi @ a
        if float(np.linalg.norm(pi_next - pi, ord=1)) < 1e-12:
            pi = pi_next
            break
        pi = pi_next
    iid_rank1 = np.tile(pi, (k, 1))
    iid_distance = float(np.linalg.norm(a - iid_rank1, ord="fro"))

    min_sep = float("inf")
    for i in range(k):
        for j in range(i + 1, k):
            dist = float(np.linalg.norm(means[i] - means[j]))
            min_sep = min(min_sep, dist)

    passed = iid_distance >= min_iid_gap and min_sep >= min_emission_sep
    return IdentifiabilityTestSpec(
        method="hmm_frobenius_iid_boundary_and_emission_separation",
        statistic=min(iid_distance, min_sep),
        threshold=min(min_iid_gap, min_emission_sep),
        passed=passed,
        near_iid_distance=iid_distance,
    )


# ---------------------------------------------------------------------------
# Implementação fail-closed dos Portões A-G5, A-G6 e A-G7
# ---------------------------------------------------------------------------


class GateAG5TreeEnsembles:
    """Portão `A-G5` (F3 Árvores/Ensembles: `A8, A9, A11, A12`, `AACA-I11`)."""

    def __init__(
        self,
        *,
        min_split_feature_agreement: float = DEFAULT_MIN_SPLIT_FEATURE_AGREEMENT,
        max_split_threshold_cv: float = DEFAULT_MAX_SPLIT_THRESHOLD_CV,
        min_ood_separation_gap: float = DEFAULT_MIN_OOD_SEPARATION_GAP,
        max_noise_accuracy_drop: float = DEFAULT_MAX_NOISE_ACCURACY_DROP,
        max_boosting_weight_ratio: float = DEFAULT_MAX_BOOSTING_WEIGHT_RATIO,
        max_shift_ece: float = DEFAULT_MAX_SHIFT_ECE,
        max_conformal_coverage_gap: float = DEFAULT_MAX_CONFORMAL_COVERAGE_GAP,
    ) -> None:
        self.min_split_feature_agreement = min_split_feature_agreement
        self.max_split_threshold_cv = max_split_threshold_cv
        self.min_ood_separation_gap = min_ood_separation_gap
        self.max_noise_accuracy_drop = max_noise_accuracy_drop
        self.max_boosting_weight_ratio = max_boosting_weight_ratio
        self.max_shift_ece = max_shift_ece
        self.max_conformal_coverage_gap = max_conformal_coverage_gap

    def evaluate(
        self,
        card: AlgorithmCardV1,
        evidence: Ag5TreeEvidence,
    ) -> AacaGateVerdict:
        invariants = ["AACA-I1", "AACA-I2", "AACA-I3", "AACA-I4", "AACA-I8", "AACA-I9", "AACA-I12"]
        rejection, card_reasons, derived_state = validate_algorithm_card(card, AacaGateId.A_G5)
        resolved_alg = _resolve_algorithm_id(card.algorithm_id) or AacaAlgorithmId.A8_DECISION_TREE
        if rejection is not None:
            return _build_verdict(
                gate_id=AacaGateId.A_G5,
                algorithm_id=resolved_alg,
                approved=False,
                status=rejection,
                epistemic_state=AacaEpistemicState.NOT_DEMONSTRATED,
                invariants_checked=invariants,
                metrics={},
                reasons=card_reasons,
            )

        alg = resolved_alg
        metrics: dict[str, Any] = {}

        if alg is AacaAlgorithmId.A8_DECISION_TREE:
            if not (
                _is_finite_number(evidence.split_feature_agreement)
                and _is_finite_number(evidence.split_threshold_cv)
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG5,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_SPLIT_INSTABILITY,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=("A8: evidências de estabilidade de split ausentes ou não finitas.",),
                )
            agr = float(evidence.split_feature_agreement)  # type: ignore[arg-type]
            cv = float(evidence.split_threshold_cv)  # type: ignore[arg-type]
            metrics.update({"split_feature_agreement": agr, "split_threshold_cv": cv})
            if agr < self.min_split_feature_agreement or cv > self.max_split_threshold_cv:
                return _build_verdict(
                    gate_id=AacaGateId.AG5,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_SPLIT_INSTABILITY,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(f"A8: instabilidade de split (agreement={agr:.3f}, cv={cv:.3f}).",),
                )

        elif alg is AacaAlgorithmId.A9_RANDOM_FOREST:
            if not _is_finite_number(evidence.ood_separation_gap):
                return _build_verdict(
                    gate_id=AacaGateId.AG5,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_OOD_FAILURE,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=("A9: evidência de separação OOD ausente ou não finita.",),
                )
            gap = float(evidence.ood_separation_gap)  # type: ignore[arg-type]
            metrics["ood_separation_gap"] = gap
            if gap < self.min_ood_separation_gap:
                return _build_verdict(
                    gate_id=AacaGateId.AG5,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_OOD_FAILURE,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        f"A9: separação OOD insuficiente ({gap:.3f} < {self.min_ood_separation_gap:.3f}).",
                    ),
                )

        elif alg is AacaAlgorithmId.A11_ADABOOST:
            if not (
                _is_finite_number(evidence.clean_accuracy)
                and _is_finite_number(evidence.noisy_accuracy)
                and _is_finite_number(evidence.max_sample_weight_ratio)
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG5,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_LABEL_NOISE_COLLAPSE,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=("A11: evidências de robustez a ruído de rótulo ausentes.",),
                )
            drop = float(evidence.clean_accuracy) - float(evidence.noisy_accuracy)  # type: ignore[arg-type]
            w_ratio = float(evidence.max_sample_weight_ratio)  # type: ignore[arg-type]
            metrics.update({"accuracy_drop_under_noise": drop, "max_sample_weight_ratio": w_ratio})
            if drop > self.max_noise_accuracy_drop or w_ratio > self.max_boosting_weight_ratio:
                return _build_verdict(
                    gate_id=AacaGateId.AG5,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_LABEL_NOISE_COLLAPSE,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        f"A11: colapso sob ruído de rótulo (queda={drop:.3f}, razão_peso={w_ratio:.2f}).",
                    ),
                )

        elif alg is AacaAlgorithmId.A12_XGBOOST:
            invariants.append("AACA-I11")
            ece_rep, conf_rep, eval_error = _resolve_canonical_calibration_reports(
                ece_report=evidence.ece_report,
                conformal_report=evidence.conformal_report,
                calibration_evidence=evidence.calibration_evidence,
                family=AlgorithmFamily.F3,
                default_mode=NonconformityMode.PROBABILITY_RESIDUAL,
            )
            if eval_error is not None or ece_rep is None or conf_rep is None:
                return _build_verdict(
                    gate_id=AacaGateId.AG5,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_COVERAGE_EROSION,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        eval_error
                        or "A12/AACA-I11: ece_report e conformal_report canônicos são obrigatórios.",
                    ),
                )
            ece_under_shift = (
                ece_rep.shifted_ece if ece_rep.shifted_ece is not None else ece_rep.computed_ece
            )
            metrics.update(
                {
                    "ece_in_domain": ece_rep.computed_ece,
                    "ece_under_shift": ece_under_shift,
                    "conformal_target_coverage": conf_rep.target_coverage,
                    "conformal_observed_coverage": conf_rep.empirical_coverage,
                    "conformal_coverage_gap": conf_rep.coverage_gap,
                    "conformal_nonconformity_mode": conf_rep.nonconformity_mode.value,
                    "conformal_report_digest": conf_rep.report_digest,
                }
            )
            if (
                not ece_rep.passed
                or not conf_rep.passed
                or ece_under_shift > self.max_shift_ece + 1e-12
                or conf_rep.coverage_gap > self.max_conformal_coverage_gap + 1e-12
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG5,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_COVERAGE_EROSION,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        "A12/AACA-I11: erosão de calibração/cobertura sob shift "
                        f"(ece_shift={ece_under_shift:.3f}, "
                        f"cobertura={conf_rep.empirical_coverage:.3f}, "
                        f"alvo={conf_rep.target_coverage:.3f}).",
                    ),
                )

        return _build_verdict(
            gate_id=AacaGateId.AG5,
            algorithm_id=alg,
            approved=True,
            status=AacaGateStatus.APPROVED,
            epistemic_state=derived_state,
            invariants_checked=invariants,
            metrics=metrics,
            reasons=(),
        )


class GateAG6MarginSvm:
    """Portão `A-G6` (F4 Margem: `A10` SVM — KKT, Nyström e robustez adversarial)."""

    def __init__(
        self,
        *,
        max_kkt_violation: float = DEFAULT_MAX_KKT_VIOLATION,
        min_nystrom_decision_agreement: float = DEFAULT_MIN_NYSTROM_DECISION_AGREEMENT,
        max_nystrom_spectral_error: float = DEFAULT_MAX_NYSTROM_SPECTRAL_ERROR,
        min_adversarial_accuracy: float = DEFAULT_MIN_SVM_ADVERSARIAL_ACCURACY,
    ) -> None:
        self.max_kkt_violation = max_kkt_violation
        self.min_nystrom_decision_agreement = min_nystrom_decision_agreement
        self.max_nystrom_spectral_error = max_nystrom_spectral_error
        self.min_adversarial_accuracy = min_adversarial_accuracy

    def evaluate(
        self,
        card: AlgorithmCardV1,
        evidence: Ag6SvmEvidence,
    ) -> AacaGateVerdict:
        invariants = ["AACA-I1", "AACA-I2", "AACA-I3", "AACA-I8", "AACA-I9", "AACA-I12"]
        rejection, card_reasons, derived_state = validate_algorithm_card(card, AacaGateId.A_G6)
        alg = _resolve_algorithm_id(card.algorithm_id) or AacaAlgorithmId.A10_SVM
        if rejection is not None:
            return _build_verdict(
                gate_id=AacaGateId.A_G6,
                algorithm_id=alg,
                approved=False,
                status=rejection,
                epistemic_state=AacaEpistemicState.NOT_DEMONSTRATED,
                invariants_checked=invariants,
                metrics={},
                reasons=card_reasons,
            )

        alg = _resolve_algorithm_id(card.algorithm_id)
        metrics: dict[str, Any] = {
            "kkt_max_violation": evidence.kkt_max_violation,
            "kkt_dual_feasibility_ok": evidence.kkt_dual_feasibility_ok,
            "kkt_sum_alpha_y": evidence.kkt_sum_alpha_y,
            "nystrom_n_landmarks": evidence.nystrom_n_landmarks,
            "nystrom_decision_agreement": evidence.nystrom_decision_agreement,
            "nystrom_spectral_error": evidence.nystrom_spectral_error,
            "adversarial_epsilon": evidence.adversarial_epsilon,
            "adversarial_accuracy": evidence.adversarial_accuracy,
            "adversarial_min_margin": evidence.adversarial_min_margin,
        }

        # 1. Verificação KKT
        if (
            not evidence.kkt_dual_feasibility_ok
            or not _is_finite_number(evidence.kkt_max_violation)
            or evidence.kkt_max_violation > self.max_kkt_violation
        ):
            return _build_verdict(
                gate_id=AacaGateId.AG6,
                algorithm_id=alg,
                approved=False,
                status=AacaGateStatus.REJECTED_KKT_VIOLATION,
                epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                invariants_checked=invariants,
                metrics=metrics,
                reasons=(
                    f"A10: violação KKT ({evidence.kkt_max_violation:.6f} > {self.max_kkt_violation:.6f}).",
                ),
            )

        # 2. Preservação de decisão sob Nyström
        if (
            evidence.nystrom_n_landmarks < 1
            or not _is_finite_number(evidence.nystrom_decision_agreement)
            or not _is_finite_number(evidence.nystrom_spectral_error)
            or evidence.nystrom_decision_agreement < self.min_nystrom_decision_agreement
            or evidence.nystrom_spectral_error > self.max_nystrom_spectral_error
        ):
            return _build_verdict(
                gate_id=AacaGateId.AG6,
                algorithm_id=alg,
                approved=False,
                status=AacaGateStatus.REJECTED_NYSTROM_DECISION_DRIFT,
                epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                invariants_checked=invariants,
                metrics=metrics,
                reasons=(
                    "A10: aproximação Nyström degradou a fronteira de decisão "
                    f"(agreement={evidence.nystrom_decision_agreement:.3f}, "
                    f"erro_espectral={evidence.nystrom_spectral_error:.3f}).",
                ),
            )

        # 3. Robustez adversarial
        if (
            not _is_finite_number(evidence.adversarial_accuracy)
            or not _is_finite_number(evidence.adversarial_min_margin)
            or evidence.adversarial_accuracy < self.min_adversarial_accuracy
        ):
            return _build_verdict(
                gate_id=AacaGateId.AG6,
                algorithm_id=alg,
                approved=False,
                status=AacaGateStatus.REJECTED_ADVERSARIAL_FRAGILITY,
                epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                invariants_checked=invariants,
                metrics=metrics,
                reasons=(
                    "A10: robustez adversarial insuficiente "
                    f"(adv_acc={evidence.adversarial_accuracy:.3f} < {self.min_adversarial_accuracy:.3f}).",
                ),
            )

        return _build_verdict(
            gate_id=AacaGateId.AG6,
            algorithm_id=alg,
            approved=True,
            status=AacaGateStatus.APPROVED,
            epistemic_state=derived_state,
            invariants_checked=invariants,
            metrics=metrics,
            reasons=(),
        )


class GateAG7UnsupervisedLatent:
    """Portão `A-G7` (F5 Não Supervisionado/Latente: `A13–A16`, `AACA-I10`, Seam `S3`)."""

    def __init__(
        self,
        *,
        min_kmeans_high_dim: int = DEFAULT_MIN_KMEANS_HIGH_DIM,
        min_kmeans_restarts: int = DEFAULT_MIN_KMEANS_RESTARTS,
        min_gmm_reg_covar: float = DEFAULT_MIN_GMM_REG_COVAR,
        max_gmm_condition_number: float = DEFAULT_MAX_GMM_CONDITION_NUMBER,
        max_pca_subspace_drift: float = DEFAULT_MAX_PCA_SUBSPACE_DRIFT,
        min_hmm_iid_gap: float = DEFAULT_MIN_HMM_IID_GAP,
        min_hmm_emission_separation: float = DEFAULT_MIN_HMM_EMISSION_SEPARATION,
        max_shift_ece: float = DEFAULT_MAX_SHIFT_ECE,
        max_conformal_coverage_gap: float = DEFAULT_MAX_CONFORMAL_COVERAGE_GAP,
        require_calibration_conformal: bool = False,
    ) -> None:
        self.min_kmeans_high_dim = min_kmeans_high_dim
        self.min_kmeans_restarts = min_kmeans_restarts
        self.min_gmm_reg_covar = min_gmm_reg_covar
        self.max_gmm_condition_number = max_gmm_condition_number
        self.max_pca_subspace_drift = max_pca_subspace_drift
        self.min_hmm_iid_gap = min_hmm_iid_gap
        self.min_hmm_emission_separation = min_hmm_emission_separation
        self.max_shift_ece = max_shift_ece
        self.max_conformal_coverage_gap = max_conformal_coverage_gap
        self.require_calibration_conformal = require_calibration_conformal

    def evaluate(
        self,
        card: AlgorithmCardV1,
        evidence: Ag7UnsupervisedEvidence,
    ) -> AacaGateVerdict:
        invariants = [
            "AACA-I1",
            "AACA-I2",
            "AACA-I3",
            "AACA-I8",
            "AACA-I9",
            "AACA-I10",
            "AACA-I12",
        ]
        rejection, card_reasons, derived_state = validate_algorithm_card(card, AacaGateId.A_G7)
        resolved_alg = _resolve_algorithm_id(card.algorithm_id) or AacaAlgorithmId.A13_KMEANS
        if rejection is not None:
            return _build_verdict(
                gate_id=AacaGateId.A_G7,
                algorithm_id=resolved_alg,
                approved=False,
                status=rejection,
                epistemic_state=AacaEpistemicState.NOT_DEMONSTRATED,
                invariants_checked=invariants,
                metrics={},
                reasons=card_reasons,
            )

        alg = resolved_alg
        metrics: dict[str, Any] = {}

        # AACA-I10: identifiability_test obrigatório em TODOS os não supervisionados (A13–A16)
        ident = evidence.identifiability_test
        if ident is None or not ident.method.strip() or not _is_finite_number(ident.statistic):
            return _build_verdict(
                gate_id=AacaGateId.AG7,
                algorithm_id=alg,
                approved=False,
                status=AacaGateStatus.REJECTED_MISSING_IDENTIFIABILITY_TEST,
                epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                invariants_checked=invariants,
                metrics=metrics,
                reasons=("AACA-I10: identifiability_test obrigatório ausente no pipeline.",),
            )
        metrics.update(
            {
                "identifiability_method": ident.method,
                "identifiability_statistic": ident.statistic,
                "identifiability_threshold": ident.threshold,
                "identifiability_passed": ident.passed,
            }
        )
        if not ident.passed:
            fail_status = (
                AacaGateStatus.REJECTED_HMM_NON_IDENTIFIABLE
                if alg is AacaAlgorithmId.A16_HMM
                else AacaGateStatus.REJECTED_MISSING_IDENTIFIABILITY_TEST
            )
            return _build_verdict(
                gate_id=AacaGateId.AG7,
                algorithm_id=alg,
                approved=False,
                status=fail_status,
                epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                invariants_checked=invariants,
                metrics=metrics,
                reasons=(
                    f"AACA-I10: teste de identificabilidade '{ident.method}' reprovado "
                    f"(stat={ident.statistic:.4f}, limiar={ident.threshold:.4f}).",
                ),
            )

        if alg is AacaAlgorithmId.A13_KMEANS:
            if (
                evidence.kmeans_dimension is None
                or evidence.kmeans_n_restarts is None
                or not _is_finite_number(evidence.kmeans_single_restart_inertia)
                or not _is_finite_number(evidence.kmeans_hartigan_inertia)
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_KMEANS_LOCAL_MINIMUM,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=("A13: evidências de restarts e refinamento de Hartigan ausentes.",),
                )
            single_sse = float(evidence.kmeans_single_restart_inertia)  # type: ignore[arg-type]
            hartigan_sse = float(evidence.kmeans_hartigan_inertia)  # type: ignore[arg-type]
            metrics.update(
                {
                    "kmeans_dimension": evidence.kmeans_dimension,
                    "kmeans_n_restarts": evidence.kmeans_n_restarts,
                    "kmeans_hartigan_applied": evidence.kmeans_hartigan_applied,
                    "kmeans_single_restart_inertia": single_sse,
                    "kmeans_hartigan_inertia": hartigan_sse,
                }
            )
            if (
                evidence.kmeans_dimension < self.min_kmeans_high_dim
                or evidence.kmeans_n_restarts < self.min_kmeans_restarts
                or not evidence.kmeans_hartigan_applied
                or hartigan_sse > single_sse
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_KMEANS_LOCAL_MINIMUM,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        "A13: K-Means em alta dimensão exige múltiplos restarts e Hartigan "
                        f"(dim={evidence.kmeans_dimension}, restarts={evidence.kmeans_n_restarts}, "
                        f"hartigan={evidence.kmeans_hartigan_applied}, "
                        f"sse_hartigan={hartigan_sse:.3f}, sse_single={single_sse:.3f}).",
                    ),
                )

        elif alg is AacaAlgorithmId.A14_GMM:
            if not (
                _is_finite_number(evidence.gmm_reg_covar)
                and _is_finite_number(evidence.gmm_min_eigenvalue)
                and _is_finite_number(evidence.gmm_max_condition_number)
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_GMM_COVARIANCE_SINGULAR,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=("A14: evidências de regularização de covariância GMM ausentes.",),
                )
            reg_c = float(evidence.gmm_reg_covar)  # type: ignore[arg-type]
            min_eig = float(evidence.gmm_min_eigenvalue)  # type: ignore[arg-type]
            cond = float(evidence.gmm_max_condition_number)  # type: ignore[arg-type]
            metrics.update(
                {
                    "gmm_reg_covar": reg_c,
                    "gmm_min_eigenvalue": min_eig,
                    "gmm_max_condition_number": cond,
                }
            )
            if (
                reg_c < self.min_gmm_reg_covar
                or min_eig < reg_c * (1.0 - 1e-9)
                or cond > self.max_gmm_condition_number
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_GMM_COVARIANCE_SINGULAR,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        "A14: covariância GMM singular ou mal condicionada "
                        f"(reg_covar={reg_c:.2e}, min_eig={min_eig:.2e}, cond={cond:.2e}).",
                    ),
                )

        elif alg is AacaAlgorithmId.A15_PCA:
            if not evidence.pca_outlier_diagnostic_applied or not _is_finite_number(
                evidence.pca_subspace_angle_sin
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_PCA_OUTLIER_INFLUENCE,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=("A15: diagnóstico de influência de outliers no PCA ausente.",),
                )
            sin_theta = float(evidence.pca_subspace_angle_sin)  # type: ignore[arg-type]
            metrics["pca_subspace_angle_sin"] = sin_theta
            if sin_theta > self.max_pca_subspace_drift:
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_PCA_OUTLIER_INFLUENCE,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        "A15: influência excessiva de outliers no subespaço PCA "
                        f"(sin_theta={sin_theta:.4f} > {self.max_pca_subspace_drift:.4f}).",
                    ),
                )

        elif alg is AacaAlgorithmId.A16_HMM:
            if not (
                _is_finite_number(evidence.hmm_iid_boundary_distance)
                and _is_finite_number(evidence.hmm_min_emission_separation)
            ):
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_HMM_NON_IDENTIFIABLE,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=("A16: métricas de identificabilidade HMM ausentes.",),
                )
            iid_dist = float(evidence.hmm_iid_boundary_distance)  # type: ignore[arg-type]
            em_sep = float(evidence.hmm_min_emission_separation)  # type: ignore[arg-type]
            metrics.update(
                {
                    "hmm_iid_boundary_distance": iid_dist,
                    "hmm_min_emission_separation": em_sep,
                }
            )
            if iid_dist < self.min_hmm_iid_gap or em_sep < self.min_hmm_emission_separation:
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_HMM_NON_IDENTIFIABLE,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        "A16: HMM próximo da fronteira i.i.d. ou emissões colapsadas "
                        f"(iid_dist={iid_dist:.4f}, em_sep={em_sep:.4f}).",
                    ),
                )

        has_s3_input = (
            evidence.ece_report is not None
            or evidence.conformal_report is not None
            or evidence.calibration_evidence is not None
        )
        if self.require_calibration_conformal or has_s3_input:
            invariants.extend(["AACA-I4", "AACA-I11", "SEAM-S3"])
            ece_rep, conf_rep, eval_error = _resolve_canonical_calibration_reports(
                ece_report=evidence.ece_report,
                conformal_report=evidence.conformal_report,
                calibration_evidence=evidence.calibration_evidence,
                family=AlgorithmFamily.F5,
                default_mode=NonconformityMode.LATENT_OOD_SCORE,
            )
            if eval_error is not None:
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_COVERAGE_EROSION,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(eval_error,),
                )
            if self.require_calibration_conformal and (ece_rep is None or conf_rep is None):
                return _build_verdict(
                    gate_id=AacaGateId.AG7,
                    algorithm_id=alg,
                    approved=False,
                    status=AacaGateStatus.REJECTED_COVERAGE_EROSION,
                    epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                    invariants_checked=invariants,
                    metrics=metrics,
                    reasons=(
                        f"{alg.value}/S3: ece_report e conformal_report (F5 latente/OOD) "
                        "são obrigatórios.",
                    ),
                )
            if ece_rep is not None:
                ece_under_shift = (
                    ece_rep.shifted_ece if ece_rep.shifted_ece is not None else ece_rep.computed_ece
                )
                metrics.update(
                    {
                        "ece_computed": ece_rep.computed_ece,
                        "ece_under_shift": ece_under_shift,
                        "ece_audit_digest": ece_rep.audit_digest,
                    }
                )
                if not ece_rep.passed or ece_under_shift > self.max_shift_ece + 1e-12:
                    return _build_verdict(
                        gate_id=AacaGateId.AG7,
                        algorithm_id=alg,
                        approved=False,
                        status=AacaGateStatus.REJECTED_COVERAGE_EROSION,
                        epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                        invariants_checked=invariants,
                        metrics=metrics,
                        reasons=(
                            f"{alg.value}/S3/AACA-I4: ECE latente/OOD acima do limiar "
                            f"(ece={ece_under_shift:.3f} > {self.max_shift_ece:.3f}).",
                        ),
                    )
            if conf_rep is not None:
                metrics.update(
                    {
                        "conformal_target_coverage": conf_rep.target_coverage,
                        "conformal_observed_coverage": conf_rep.empirical_coverage,
                        "conformal_coverage_gap": conf_rep.coverage_gap,
                        "conformal_nonconformity_mode": conf_rep.nonconformity_mode.value,
                        "conformal_report_digest": conf_rep.report_digest,
                    }
                )
                if (
                    not conf_rep.passed
                    or conf_rep.coverage_gap > self.max_conformal_coverage_gap + 1e-12
                ):
                    return _build_verdict(
                        gate_id=AacaGateId.AG7,
                        algorithm_id=alg,
                        approved=False,
                        status=AacaGateStatus.REJECTED_COVERAGE_EROSION,
                        epistemic_state=EpistemicState.NOT_DEMONSTRATED,
                        invariants_checked=invariants,
                        metrics=metrics,
                        reasons=(
                            f"{alg.value}/S3/AACA-I11: erosão de cobertura conformal latente/OOD "
                            f"sob shift (cobertura={conf_rep.empirical_coverage:.3f}, "
                            f"alvo={conf_rep.target_coverage:.3f}).",
                        ),
                    )

        return _build_verdict(
            gate_id=AacaGateId.AG7,
            algorithm_id=alg,
            approved=True,
            status=AacaGateStatus.APPROVED,
            epistemic_state=derived_state,
            invariants_checked=invariants,
            metrics=metrics,
            reasons=(),
        )


def _resolve_canonical_calibration_reports(
    *,
    ece_report: EceReport | None,
    conformal_report: ConformalCoverageReport | None,
    calibration_evidence: CalibrationShiftEvidence | None,
    family: AlgorithmFamily,
    default_mode: NonconformityMode,
) -> tuple[EceReport | None, ConformalCoverageReport | None, str | None]:
    """Resolve ou calcula `EceReport` e `ConformalCoverageReport` pelo motor canônico S3."""
    if ece_report is not None and not isinstance(ece_report, EceReport):
        return None, None, "Seam S3: ece_report deve ser instância canônica de EceReport."
    if conformal_report is not None and not isinstance(conformal_report, ConformalCoverageReport):
        return (
            None,
            None,
            "Seam S3: conformal_report deve ser instância canônica de ConformalCoverageReport.",
        )

    resolved_ece = ece_report
    resolved_conf = conformal_report

    if calibration_evidence is not None:
        if not isinstance(calibration_evidence, CalibrationShiftEvidence):
            return (
                None,
                None,
                "Seam S3: calibration_evidence deve ser instância de CalibrationShiftEvidence.",
            )
        ev_family = calibration_evidence.family or family
        ev_mode = calibration_evidence.nonconformity_mode or default_mode
        try:
            if resolved_ece is None:
                ece_spec = calibration_evidence.ece_spec
                if ece_spec.family is None or ece_spec.nonconformity_mode is None:
                    ece_spec = EceBinningSpec(
                        num_bins=ece_spec.num_bins,
                        strategy=ece_spec.strategy,
                        max_ece=ece_spec.max_ece,
                        self_report_tolerance=ece_spec.self_report_tolerance,
                        min_samples=ece_spec.min_samples,
                        family=ece_spec.family or ev_family,
                        nonconformity_mode=ece_spec.nonconformity_mode or ev_mode,
                    )
                resolved_ece = evaluate_ece(
                    calibration_evidence.confidences,
                    calibration_evidence.outcomes,
                    abstained=calibration_evidence.abstained,
                    spec=ece_spec,
                )
            if resolved_conf is None:
                conf_spec = calibration_evidence.conformal_spec
                if conf_spec.family is None or conf_spec.nonconformity_mode is None:
                    conf_spec = ConformalShiftSpec(
                        alpha=conf_spec.alpha,
                        coverage_margin=conf_spec.coverage_margin,
                        method=conf_spec.method,
                        shift_kind=conf_spec.shift_kind,
                        split_name=conf_spec.split_name,
                        min_calibration_samples=conf_spec.min_calibration_samples,
                        min_eval_samples=conf_spec.min_eval_samples,
                        max_weight_ratio=conf_spec.max_weight_ratio,
                        require_comparable_baseline=conf_spec.require_comparable_baseline,
                        drift_envelope=conf_spec.drift_envelope,
                        family=conf_spec.family or ev_family,
                        nonconformity_mode=conf_spec.nonconformity_mode or ev_mode,
                    )
                resolved_conf = evaluate_conformal_shift(
                    calibration_evidence.calibration_nonconformity_scores,
                    calibration_evidence.eval_nonconformity_scores,
                    spec=conf_spec,
                    calibration_weights=calibration_evidence.calibration_likelihood_weights,
                    eval_weights=calibration_evidence.eval_likelihood_weights,
                    baseline_scores=calibration_evidence.baseline_nonconformity_scores,
                    observed_drift_psi=calibration_evidence.observed_drift_psi,
                )
        except CalibrationConformalError as exc:
            return (
                None,
                None,
                f"Seam S3: falha na avaliação canônica ECE/Conformal ({exc.reason}): {exc}",
            )

    return resolved_ece, resolved_conf, None
