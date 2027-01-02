"""Contratos e portão fail-closed `A-G8` para modelos neurais e Deep RL (`A19–A23`).

Ancora os invariantes transversais da Arquitetura de Competência Algorítmica (`AACA`):
- `AACA-I5` (`A20` CNN / modelos robustos): relato explícito e consistente de `vanilla_gap`
  (`REJECTED_HIDDEN_ROBUSTNESS_COST` quando omitido ou inconsistente);
- `AACA-I6` (`A19` NN, `A20` CNN, `A21` RNN, `A22` Transformer): artefato
  `verification_artifact` (`TorchLean VJP`, `CROWN-LiRPA` ou interpretação abstrata
  parametrizada da atenção);
- `A21` (RNN): teste de retenção de memória em sequência longa;
- `AACA-I7` (`A23` Deep RL): `rl_verification` (formal ou probabilística
  stepwise/multi-step) obrigatório antes de deploy (`REJECTED_UNVERIFIED_POLICY` se omitido);
- `AACA-I9` (Seam `S4`): derivação de `epistemic_state` a partir do artefato verificado;
- `AACA-I12`: proibição de aprovação por inferência a partir de outro gate;
- Seam `S2`: prova/verificação escopada com `property_id`, `assumptions` e `artifact_hash`.
"""

from __future__ import annotations

import hmac
import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Protocol, runtime_checkable

from arkhe_runtime.aaca_algorithm_card import (
    AacaEpistemicState,
    AacaGateId,
    AlgorithmCardError,
    AlgorithmCardV1,
    AlgorithmFamily,
    VanillaGapReport,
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
from arkhe_runtime.aaca_formal_bridge import (
    AacaFormalBridge,
    AacaFormalBridgeError,
    AacaFormalCertificate,
    AacaLeanVerdictCode,
    AacaPromotionStatus,
    RobustModelPromotionRequest,
    RobustModelPromotionVerdict,
)
from arkhe_runtime.experiment_contract import sha256_jcs_canonical

AG8_SCHEMA_VERSION = "arkhe.aaca.ag8-neural-rl-gate.v1"
AG8_GATE_ID = AacaGateId.A_G8.value
AG8_DECISION_DIGEST_DOMAIN = "ARKHE:AACA:A-G8:DECISION:v1"

DEFAULT_VANILLA_GAP_TOLERANCE = Decimal("0.0001")
DEFAULT_MIN_RNN_SEQUENCE_LENGTH = 256
DEFAULT_MIN_RNN_RETENTION_ACCURACY = Decimal("0.80")
DEFAULT_MIN_RL_PROBABILISTIC_SAFETY = Decimal("0.95")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


# Alias explícito para `AlgorithmCardError` garantindo compatibilidade fail-closed
# com validações da fonte única canônica (`VanillaGapReport` em `aaca_algorithm_card`).
Ag8GateError = AlgorithmCardError


class Ag8AlgorithmId(str, Enum):
    """Identificadores canônicos dos algoritmos cobertos pelo gate `A-G8`."""

    A19_NEURAL_NETWORK = "A19"
    A20_CNN = "A20"
    A21_RNN = "A21"
    A22_TRANSFORMER = "A22"
    A23_DEEP_RL = "A23"


class Ag8AlgorithmFamily(str, Enum):
    """Famílias AACA atendidas pelo gate `A-G8` (`F6` Neurais e `F7` Deep RL)."""

    F6_NEURAL = "F6"
    F7_DEEP_RL = "F7"


class NeuralVerificationMethod(str, Enum):
    """Métodos aceitos para `NeuralVerificationArtifact` em `A19–A22`."""

    TORCHLEAN_VJP = "TORCHLEAN_VJP"
    CROWN_LIRPA = "CROWN_LIRPA"
    PARAMETERIZED_ATTENTION_ABSTRACT_INTERPRETATION = (
        "PARAMETERIZED_ATTENTION_ABSTRACT_INTERPRETATION"
    )


class RlVerificationMode(str, Enum):
    """Modos aceitos para `RlPolicyVerification` em `A23` (Deep RL)."""

    FORMAL_STEPWISE = "FORMAL_STEPWISE"
    FORMAL_MULTI_STEP = "FORMAL_MULTI_STEP"
    PROBABILISTIC_STEPWISE = "PROBABILISTIC_STEPWISE"
    PROBABILISTIC_MULTI_STEP = "PROBABILISTIC_MULTI_STEP"


# Alias explícito apontando para a fonte única canônica em `aaca_algorithm_card`.
Ag8EpistemicState = AacaEpistemicState


class Ag8GateStatus(str, Enum):
    """Vereditos fail-closed do gate `A-G8`."""

    ADMITTED = "ADMITTED"
    REJECTED_GATE_INFERENCE = "REJECTED_GATE_INFERENCE"
    REJECTED_CLEAN_ACCURACY_ONLY = "REJECTED_CLEAN_ACCURACY_ONLY"
    REJECTED_MISSING_VERIFICATION_ARTIFACT = "REJECTED_MISSING_VERIFICATION_ARTIFACT"
    REJECTED_INVALID_VERIFICATION_ARTIFACT = "REJECTED_INVALID_VERIFICATION_ARTIFACT"
    REJECTED_UNSCOPED_PROOF = "REJECTED_UNSCOPED_PROOF"
    REJECTED_HIDDEN_ROBUSTNESS_COST = "REJECTED_HIDDEN_ROBUSTNESS_COST"
    REJECTED_RNN_MEMORY_RETENTION_FAILURE = "REJECTED_RNN_MEMORY_RETENTION_FAILURE"
    REJECTED_UNVERIFIED_POLICY = "REJECTED_UNVERIFIED_POLICY"
    REJECTED_UNLABELED_CLAIM = "REJECTED_UNLABELED_CLAIM"
    REJECTED_UNVERIFIED_FORMAL_PROOF_REF = "REJECTED_UNVERIFIED_FORMAL_PROOF_REF"
    REJECTED_COVERAGE_EROSION = "REJECTED_COVERAGE_EROSION"


def _coerce_decimal(value: Decimal | int | str, *, field_name: str) -> Decimal:
    """Converte entrada exata para `Decimal`, rejeitando `bool`, `float` ou não finitos."""
    if isinstance(value, bool):
        raise Ag8GateError(
            f"Campo '{field_name}' não aceita booleano.",
            reason=f"invalid_{field_name}",
        )
    if isinstance(value, float):
        raise Ag8GateError(
            f"Campo '{field_name}' deve usar Decimal, int ou str exata (float proibido).",
            reason=f"invalid_{field_name}_float_forbidden",
        )
    try:
        parsed = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, ValueError) as exc:
        raise Ag8GateError(
            f"Campo '{field_name}' possui valor decimal inválido: {value!r}.",
            reason=f"invalid_{field_name}",
        ) from exc
    if not parsed.is_finite():
        raise Ag8GateError(
            f"Campo '{field_name}' deve ser um número decimal finito.",
            reason=f"non_finite_{field_name}",
        )
    return parsed


def _require_non_empty_text(value: str, *, field_name: str) -> str:
    """Exige texto não vazio e retorna versão normalizada sem espaços nas extremidades."""
    if not isinstance(value, str) or not value.strip():
        raise Ag8GateError(
            f"Campo '{field_name}' deve ser uma string não vazia.",
            reason=f"invalid_{field_name}",
        )
    return value.strip()


def _is_valid_sha256_hex(value: str) -> bool:
    """Retorna True se `value` for um digest SHA-256 hexadecimal canônico (64 chars)."""
    return isinstance(value, str) and bool(_SHA256_HEX_RE.fullmatch(value.strip().lower()))


@dataclass(frozen=True)
class NeuralVerificationArtifact:
    """Artefato de verificação formal/abstrata para modelos neurais (`A19–A22`, `AACA-I6`).

    Cobre `TorchLean VJP` / `CROWN-LiRPA` (`A19`, `A20`, `A21`) e interpretação abstrata
    parametrizada da atenção (`A22`), ancorando os requisitos do Seam `S2`
    (`property_id`, `assumptions`, `artifact_hash`).
    """

    method: NeuralVerificationMethod
    property_id: str
    assumptions: tuple[str, ...]
    artifact_hash: str
    verifier_version: str
    verified: bool
    formal_proof_ref: str | None = None
    vjp_soundness_bound: Decimal | None = None
    crown_lirpa_epsilon: Decimal | None = None
    attention_head_count: int | None = None
    attention_perturbation_radius: Decimal | None = None
    max_attention_drift: Decimal | None = None
    max_allowed_attention_drift: Decimal | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.method, NeuralVerificationMethod):
            raise Ag8GateError(
                "method deve ser uma instância de NeuralVerificationMethod.",
                reason="invalid_verification_method",
            )
        if not isinstance(self.verified, bool):
            raise Ag8GateError(
                "verified deve ser booleano.",
                reason="invalid_verified_flag",
            )
        if not isinstance(self.assumptions, tuple):
            raise Ag8GateError(
                "assumptions deve ser uma tupla imutável de strings.",
                reason="invalid_assumptions",
            )
        if self.vjp_soundness_bound is not None:
            bound = _coerce_decimal(self.vjp_soundness_bound, field_name="vjp_soundness_bound")
            object.__setattr__(self, "vjp_soundness_bound", bound)
        if self.crown_lirpa_epsilon is not None:
            eps = _coerce_decimal(self.crown_lirpa_epsilon, field_name="crown_lirpa_epsilon")
            object.__setattr__(self, "crown_lirpa_epsilon", eps)
        if self.attention_perturbation_radius is not None:
            radius = _coerce_decimal(
                self.attention_perturbation_radius,
                field_name="attention_perturbation_radius",
            )
            object.__setattr__(self, "attention_perturbation_radius", radius)
        if self.max_attention_drift is not None:
            drift = _coerce_decimal(self.max_attention_drift, field_name="max_attention_drift")
            object.__setattr__(self, "max_attention_drift", drift)
        if self.max_allowed_attention_drift is not None:
            allowed = _coerce_decimal(
                self.max_allowed_attention_drift,
                field_name="max_allowed_attention_drift",
            )
            object.__setattr__(self, "max_allowed_attention_drift", allowed)
        if self.attention_head_count is not None and (
            isinstance(self.attention_head_count, bool)
            or not isinstance(self.attention_head_count, int)
        ):
            raise Ag8GateError(
                "attention_head_count deve ser um inteiro positivo.",
                reason="invalid_attention_head_count",
            )


def _validate_ag8_vanilla_gap_report(
    report: VanillaGapReport,
) -> tuple[Decimal, Decimal, Decimal | None]:
    """Valida `VanillaGapReport` canônico com aritmética exata `Decimal` para o gate `A-G8`."""
    if not isinstance(report, VanillaGapReport):
        raise Ag8GateError(
            "vanilla_gap_report deve ser uma instância de VanillaGapReport.",
            reason="invalid_vanilla_gap_report",
        )
    v_clean = _coerce_decimal(report.clean_metric, field_name="clean_metric")
    r_clean = _coerce_decimal(report.robust_metric, field_name="robust_metric")
    v_gap = (
        _coerce_decimal(report.vanilla_gap, field_name="vanilla_gap")
        if report.vanilla_gap is not None
        else None
    )
    metrics_to_check: list[tuple[str, Decimal]] = [
        ("clean_metric", v_clean),
        ("robust_metric", r_clean),
    ]
    if report.robust_adversarial_accuracy is not None:
        r_adv = _coerce_decimal(
            report.robust_adversarial_accuracy,
            field_name="robust_adversarial_accuracy",
        )
        metrics_to_check.append(("robust_adversarial_accuracy", r_adv))
    for metric_name, metric_val in metrics_to_check:
        if metric_val < Decimal("0") or metric_val > Decimal("1"):
            raise Ag8GateError(
                f"Campo '{metric_name}' deve estar no intervalo [0, 1].",
                reason=f"out_of_range_{metric_name}",
            )
    if report.perturbation_epsilon is not None:
        eps = _coerce_decimal(report.perturbation_epsilon, field_name="perturbation_epsilon")
        if eps <= Decimal("0"):
            raise Ag8GateError(
                "perturbation_epsilon deve ser estritamente positivo.",
                reason="invalid_perturbation_epsilon",
            )
    if report.evaluated_samples is not None and (
        isinstance(report.evaluated_samples, bool) or report.evaluated_samples <= 0
    ):
        raise Ag8GateError(
            "evaluated_samples deve ser um inteiro estritamente positivo.",
            reason="invalid_evaluated_samples",
        )
    if not isinstance(report.explicitly_reported, bool):
        raise Ag8GateError(
            "explicitly_reported deve ser booleano.",
            reason="invalid_explicitly_reported",
        )
    if report.perturbation_norm is not None:
        _require_non_empty_text(report.perturbation_norm, field_name="perturbation_norm")
    if report.benchmark_name is not None:
        _require_non_empty_text(report.benchmark_name, field_name="benchmark_name")
    return v_clean, r_clean, v_gap


@dataclass(frozen=True)
class RnnLongSequenceMemoryReport:
    """Relatório de retenção de memória em sequência longa para `A21` (RNN)."""

    sequence_length: int
    min_required_sequence_length: int
    retention_accuracy: Decimal
    min_retention_threshold: Decimal
    baseline_short_accuracy: Decimal
    benchmark_name: str
    passed: bool

    def __post_init__(self) -> None:
        if isinstance(self.sequence_length, bool) or self.sequence_length <= 0:
            raise Ag8GateError(
                "sequence_length deve ser um inteiro estritamente positivo.",
                reason="invalid_sequence_length",
            )
        if (
            isinstance(self.min_required_sequence_length, bool)
            or self.min_required_sequence_length <= 0
        ):
            raise Ag8GateError(
                "min_required_sequence_length deve ser um inteiro estritamente positivo.",
                reason="invalid_min_required_sequence_length",
            )
        retention = _coerce_decimal(self.retention_accuracy, field_name="retention_accuracy")
        threshold = _coerce_decimal(
            self.min_retention_threshold,
            field_name="min_retention_threshold",
        )
        baseline = _coerce_decimal(
            self.baseline_short_accuracy,
            field_name="baseline_short_accuracy",
        )
        for name, val in (
            ("retention_accuracy", retention),
            ("min_retention_threshold", threshold),
            ("baseline_short_accuracy", baseline),
        ):
            if val < Decimal("0") or val > Decimal("1"):
                raise Ag8GateError(
                    f"Campo '{name}' deve estar no intervalo [0, 1].",
                    reason=f"out_of_range_{name}",
                )
        if not isinstance(self.passed, bool):
            raise Ag8GateError("passed deve ser booleano.", reason="invalid_passed")
        bench = _require_non_empty_text(self.benchmark_name, field_name="benchmark_name")

        object.__setattr__(self, "retention_accuracy", retention)
        object.__setattr__(self, "min_retention_threshold", threshold)
        object.__setattr__(self, "baseline_short_accuracy", baseline)
        object.__setattr__(self, "benchmark_name", bench)


@dataclass(frozen=True)
class RlPolicyVerification:
    """Contrato de verificação formal ou probabilística de política RL (`A23`, `AACA-I7`).

    Exigido antes de qualquer deploy de política Deep RL (`stepwise` ou `multi-step`).
    """

    policy_id: str
    mode: RlVerificationMode
    horizon_steps: int
    safety_property_id: str
    assumptions: tuple[str, ...]
    artifact_hash: str
    verified: bool
    safety_satisfaction_probability: Decimal | None = None
    min_required_probability: Decimal = DEFAULT_MIN_RL_PROBABILISTIC_SAFETY
    counterexample_found: bool = False
    formal_proof_ref: str | None = None

    def __post_init__(self) -> None:
        clean_policy_id = _require_non_empty_text(self.policy_id, field_name="policy_id")
        if not isinstance(self.mode, RlVerificationMode):
            raise Ag8GateError(
                "mode deve ser uma instância de RlVerificationMode.",
                reason="invalid_rl_verification_mode",
            )
        if isinstance(self.horizon_steps, bool) or self.horizon_steps <= 0:
            raise Ag8GateError(
                "horizon_steps deve ser um inteiro estritamente positivo.",
                reason="invalid_horizon_steps",
            )
        if not isinstance(self.assumptions, tuple):
            raise Ag8GateError(
                "assumptions deve ser uma tupla imutável de strings.",
                reason="invalid_rl_assumptions",
            )
        if not isinstance(self.verified, bool):
            raise Ag8GateError("verified deve ser booleano.", reason="invalid_verified")
        if not isinstance(self.counterexample_found, bool):
            raise Ag8GateError(
                "counterexample_found deve ser booleano.",
                reason="invalid_counterexample_found",
            )
        min_prob = _coerce_decimal(
            self.min_required_probability,
            field_name="min_required_probability",
        )
        if min_prob <= Decimal("0") or min_prob > Decimal("1"):
            raise Ag8GateError(
                "min_required_probability deve estar no intervalo (0, 1].",
                reason="out_of_range_min_required_probability",
            )
        sat_prob: Decimal | None = None
        if self.safety_satisfaction_probability is not None:
            sat_prob = _coerce_decimal(
                self.safety_satisfaction_probability,
                field_name="safety_satisfaction_probability",
            )
            if sat_prob < Decimal("0") or sat_prob > Decimal("1"):
                raise Ag8GateError(
                    "safety_satisfaction_probability deve estar no intervalo [0, 1].",
                    reason="out_of_range_safety_satisfaction_probability",
                )

        object.__setattr__(self, "policy_id", clean_policy_id)
        object.__setattr__(self, "min_required_probability", min_prob)
        object.__setattr__(self, "safety_satisfaction_probability", sat_prob)


@dataclass(frozen=True)
class Ag8ModelSubmission:
    """Submissão de modelo neural (`A19–A22`) ou política Deep RL (`A23`) ao gate `A-G8`."""

    algorithm_id: Ag8AlgorithmId
    model_id: str
    is_robust_model: bool = False
    clean_accuracy: Decimal | None = None
    verification_artifact: NeuralVerificationArtifact | None = None
    vanilla_gap_report: VanillaGapReport | None = None
    rnn_memory_report: RnnLongSequenceMemoryReport | None = None
    rl_verification: RlPolicyVerification | None = None
    claimed_epistemic_state: AacaEpistemicState | None = None
    inferred_from_gate: str | None = None
    algorithm_card: AlgorithmCardV1 | None = None
    formal_certificate: AacaFormalCertificate | None = None
    ece_report: EceReport | None = None
    conformal_report: ConformalCoverageReport | None = None
    calibration_evidence: CalibrationShiftEvidence | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.algorithm_id, Ag8AlgorithmId):
            raise Ag8GateError(
                "algorithm_id deve ser uma instância de Ag8AlgorithmId.",
                reason="invalid_algorithm_id",
            )
        clean_model_id = _require_non_empty_text(self.model_id, field_name="model_id")
        if not isinstance(self.is_robust_model, bool):
            raise Ag8GateError(
                "is_robust_model deve ser booleano.",
                reason="invalid_is_robust_model",
            )
        if self.clean_accuracy is not None:
            acc = _coerce_decimal(self.clean_accuracy, field_name="clean_accuracy")
            if acc < Decimal("0") or acc > Decimal("1"):
                raise Ag8GateError(
                    "clean_accuracy deve estar no intervalo [0, 1].",
                    reason="out_of_range_clean_accuracy",
                )
            object.__setattr__(self, "clean_accuracy", acc)
        if self.vanilla_gap_report is not None:
            _validate_ag8_vanilla_gap_report(self.vanilla_gap_report)
        if self.claimed_epistemic_state is not None and not isinstance(
            self.claimed_epistemic_state,
            AacaEpistemicState,
        ):
            raise Ag8GateError(
                "claimed_epistemic_state deve ser uma instância de AacaEpistemicState.",
                reason="invalid_claimed_epistemic_state",
            )
        if self.formal_certificate is not None and not isinstance(
            self.formal_certificate,
            AacaFormalCertificate,
        ):
            raise Ag8GateError(
                "formal_certificate deve ser uma instância de AacaFormalCertificate.",
                reason="invalid_formal_certificate",
            )
        if self.ece_report is not None and not isinstance(self.ece_report, EceReport):
            raise Ag8GateError(
                "ece_report deve ser uma instância canônica de EceReport.",
                reason="invalid_ece_report",
            )
        if self.conformal_report is not None and not isinstance(
            self.conformal_report,
            ConformalCoverageReport,
        ):
            raise Ag8GateError(
                "conformal_report deve ser uma instância canônica de ConformalCoverageReport.",
                reason="invalid_conformal_report",
            )
        if self.calibration_evidence is not None and not isinstance(
            self.calibration_evidence,
            CalibrationShiftEvidence,
        ):
            raise Ag8GateError(
                "calibration_evidence deve ser uma instância de CalibrationShiftEvidence.",
                reason="invalid_calibration_evidence",
            )
        object.__setattr__(self, "model_id", clean_model_id)

    @property
    def family(self) -> Ag8AlgorithmFamily:
        """Retorna a família AACA canônica (`F6` para A19–A22, `F7` para A23)."""
        if self.algorithm_id is Ag8AlgorithmId.A23_DEEP_RL:
            return Ag8AlgorithmFamily.F7_DEEP_RL
        return Ag8AlgorithmFamily.F6_NEURAL


@dataclass(frozen=True)
class Ag8GateVerdict:
    """Veredito determinístico e auditável emitido pelo gate `A-G8`."""

    admitted: bool
    status: Ag8GateStatus
    algorithm_id: Ag8AlgorithmId
    family: Ag8AlgorithmFamily
    model_id: str
    invariants_checked: tuple[str, ...]
    derived_epistemic_state: Ag8EpistemicState
    reason_codes: tuple[str, ...]
    detail: str
    decision_digest_sha256: str
    gate_id: str = AG8_GATE_ID
    schema_version: str = AG8_SCHEMA_VERSION


@runtime_checkable
class Ag8FormalProofVerifier(Protocol):
    """Protocolo de verificação estruturada de prova formal para o gate `A-G8`.

    Compatível com `AacaFormalBridge` (`compute_formal_cert_digest`,
    `validate_formal_certificate` e `evaluate_robust_model_promotion`).
    """

    def compute_formal_cert_digest(self, cert: AacaFormalCertificate) -> str:
        """Calcula o digest SHA-256 canônico (domínio separado) do certificado formal."""
        ...

    def validate_formal_certificate(
        self,
        cert: AacaFormalCertificate,
        *,
        has_vanilla_gap: bool = True,
    ) -> AacaLeanVerdictCode:
        """Valida o certificado formal contra as invariantes Lean 4."""
        ...

    def evaluate_robust_model_promotion(
        self,
        request: RobustModelPromotionRequest,
        *,
        raise_on_reject: bool = False,
    ) -> RobustModelPromotionVerdict:
        """Avalia a promoção do certificado formal em modo fail-closed."""
        ...


@runtime_checkable
class Ag8NeuralRlGateProtocol(Protocol):
    """Interface estável do gate `A-G8` para admissão de modelos `A19–A23`."""

    def evaluate(self, submission: Ag8ModelSubmission) -> Ag8GateVerdict:
        """Avalia uma submissão `A19–A23` em modo estritamente fail-closed."""
        ...


def compute_ag8_decision_digest(
    *,
    algorithm_id: Ag8AlgorithmId,
    family: Ag8AlgorithmFamily,
    model_id: str,
    status: Ag8GateStatus,
    derived_epistemic_state: Ag8EpistemicState,
    invariants_checked: tuple[str, ...],
    reason_codes: tuple[str, ...],
    artifact_hash: str | None = None,
) -> str:
    """Computa digest SHA-256 determinístico (`UTF-8 -> NFC -> JCS`, RFC 8785) para o veredito `A-G8`."""
    payload = {
        "domain": AG8_DECISION_DIGEST_DOMAIN,
        "schema_version": AG8_SCHEMA_VERSION,
        "gate_id": AG8_GATE_ID,
        "algorithm_id": algorithm_id.value,
        "family": family.value,
        "model_id": model_id,
        "status": status.value,
        "derived_epistemic_state": derived_epistemic_state.value,
        "invariants_checked": list(invariants_checked),
        "reason_codes": list(reason_codes),
        "artifact_hash": (artifact_hash or "").strip().lower(),
    }
    return sha256_jcs_canonical(payload)


def _has_valid_scope(
    *,
    property_id: str,
    assumptions: tuple[str, ...],
    artifact_hash: str,
) -> bool:
    """Valida o Seam `S2`: `property_id`, `assumptions` não vazias e `artifact_hash` SHA-256."""
    if not isinstance(property_id, str) or not property_id.strip():
        return False
    if not assumptions or any(
        not isinstance(item, str) or not item.strip() for item in assumptions
    ):
        return False
    return _is_valid_sha256_hex(artifact_hash)


def _is_non_zero_sha256_hex(value: str | None) -> bool:
    """Retorna True se `value` for um digest SHA-256 hexadecimal canônico e não nulo."""
    if not isinstance(value, str):
        return False
    normalized = value.strip().lower()
    return bool(_SHA256_HEX_RE.fullmatch(normalized)) and normalized != "0" * 64


class Ag8NeuralRlGate:
    """Portão fail-closed `A-G8` para admissão de modelos neurais e Deep RL (`A19–A23`).

    Enforça:
    - `A19` (NN): `NeuralVerificationArtifact` com `TORCHLEAN_VJP` ou `CROWN_LIRPA`;
    - `A20` (CNN) e qualquer modelo robusto: `RobustnessVanillaGapReport` explícito e
      aritmeticamente consistente (`AACA-I5`, `REJECTED_HIDDEN_ROBUSTNESS_COST`);
    - `A21` (RNN): `RnnLongSequenceMemoryReport` acima do horizonte e limiar mínimos;
    - `A22` (Transformer): `NeuralVerificationArtifact` com interpretação abstrata
      parametrizada da atenção (`PARAMETERIZED_ATTENTION_ABSTRACT_INTERPRETATION`);
    - `A23` (Deep RL): `RlPolicyVerification` formal ou probabilística stepwise/multi-step
      antes de deploy (`AACA-I7`, `REJECTED_UNVERIFIED_POLICY`);
    - Bloqueio de admissões baseadas apenas em acurácia limpa (`REJECTED_CLEAN_ACCURACY_ONLY`),
      bloqueio de inferência entre gates (`AACA-I12`) e derivação automática de
      `epistemic_state` (`AACA-I9`).
    """

    def __init__(
        self,
        *,
        vanilla_gap_tolerance: Decimal = DEFAULT_VANILLA_GAP_TOLERANCE,
        min_rnn_sequence_length: int = DEFAULT_MIN_RNN_SEQUENCE_LENGTH,
        min_rnn_retention_accuracy: Decimal = DEFAULT_MIN_RNN_RETENTION_ACCURACY,
        min_rl_probabilistic_safety: Decimal = DEFAULT_MIN_RL_PROBABILISTIC_SAFETY,
        formal_proof_verifier: Ag8FormalProofVerifier | None = None,
        require_calibration_conformal: bool = False,
    ) -> None:
        tol = _coerce_decimal(vanilla_gap_tolerance, field_name="vanilla_gap_tolerance")
        if tol < Decimal("0"):
            raise Ag8GateError(
                "vanilla_gap_tolerance não pode ser negativo.",
                reason="invalid_vanilla_gap_tolerance",
            )
        if isinstance(min_rnn_sequence_length, bool) or min_rnn_sequence_length <= 0:
            raise Ag8GateError(
                "min_rnn_sequence_length deve ser um inteiro positivo.",
                reason="invalid_min_rnn_sequence_length",
            )
        rnn_acc = _coerce_decimal(
            min_rnn_retention_accuracy,
            field_name="min_rnn_retention_accuracy",
        )
        if rnn_acc <= Decimal("0") or rnn_acc > Decimal("1"):
            raise Ag8GateError(
                "min_rnn_retention_accuracy deve estar no intervalo (0, 1].",
                reason="out_of_range_min_rnn_retention_accuracy",
            )
        rl_prob = _coerce_decimal(
            min_rl_probabilistic_safety,
            field_name="min_rl_probabilistic_safety",
        )
        if rl_prob <= Decimal("0") or rl_prob > Decimal("1"):
            raise Ag8GateError(
                "min_rl_probabilistic_safety deve estar no intervalo (0, 1].",
                reason="out_of_range_min_rl_probabilistic_safety",
            )

        verifier: Ag8FormalProofVerifier = (
            AacaFormalBridge() if formal_proof_verifier is None else formal_proof_verifier
        )
        if not isinstance(verifier, Ag8FormalProofVerifier):
            raise Ag8GateError(
                "formal_proof_verifier deve implementar o protocolo Ag8FormalProofVerifier.",
                reason="invalid_formal_proof_verifier",
            )

        self.vanilla_gap_tolerance = tol
        self.min_rnn_sequence_length = min_rnn_sequence_length
        self.min_rnn_retention_accuracy = rnn_acc
        self.min_rl_probabilistic_safety = rl_prob
        self.formal_proof_verifier = verifier
        self.require_calibration_conformal = bool(require_calibration_conformal)

    def _build_verdict(
        self,
        submission: Ag8ModelSubmission,
        *,
        admitted: bool,
        status: Ag8GateStatus,
        invariants_checked: tuple[str, ...],
        derived_epistemic_state: Ag8EpistemicState,
        reason_codes: tuple[str, ...],
        detail: str,
        artifact_hash: str | None = None,
    ) -> Ag8GateVerdict:
        digest = compute_ag8_decision_digest(
            algorithm_id=submission.algorithm_id,
            family=submission.family,
            model_id=submission.model_id,
            status=status,
            derived_epistemic_state=derived_epistemic_state,
            invariants_checked=invariants_checked,
            reason_codes=reason_codes,
            artifact_hash=artifact_hash,
        )
        return Ag8GateVerdict(
            admitted=admitted,
            status=status,
            algorithm_id=submission.algorithm_id,
            family=submission.family,
            model_id=submission.model_id,
            invariants_checked=invariants_checked,
            derived_epistemic_state=derived_epistemic_state,
            reason_codes=reason_codes,
            detail=detail,
            decision_digest_sha256=digest,
        )

    def _invariants_for(self, submission: Ag8ModelSubmission) -> tuple[str, ...]:
        invariants: list[str] = ["AACA-I9", "AACA-I12", "SEAM-S2"]
        if submission.is_robust_model or submission.algorithm_id is Ag8AlgorithmId.A20_CNN:
            invariants.append("AACA-I5")
        if submission.algorithm_id is Ag8AlgorithmId.A23_DEEP_RL:
            invariants.append("AACA-I7")
        else:
            invariants.append("AACA-I6")
            if submission.algorithm_id is Ag8AlgorithmId.A21_RNN:
                invariants.append("A21-RNN-LONG-MEMORY")
        if (
            self.require_calibration_conformal
            or submission.ece_report is not None
            or submission.conformal_report is not None
            or submission.calibration_evidence is not None
        ):
            invariants.extend(["AACA-I4", "AACA-I11", "SEAM-S3"])
        return tuple(invariants)

    def _evaluate_calibration_conformal(
        self,
        submission: Ag8ModelSubmission,
        invariants_checked: tuple[str, ...],
        *,
        artifact_hash: str | None = None,
    ) -> Ag8GateVerdict | None:
        """Valida ECE e cobertura conformal sob shift (F6/F7) via motor canônico Seam S3."""
        has_s3_input = (
            submission.ece_report is not None
            or submission.conformal_report is not None
            or submission.calibration_evidence is not None
        )
        if not self.require_calibration_conformal and not has_s3_input:
            return None

        canonical_family = (
            AlgorithmFamily.F7
            if submission.algorithm_id is Ag8AlgorithmId.A23_DEEP_RL
            else AlgorithmFamily.F6
        )
        default_mode = (
            NonconformityMode.RL_POLICY_SAFETY_MARGIN
            if canonical_family is AlgorithmFamily.F7
            else NonconformityMode.NEURAL_SOFTMAX_MARGIN
        )

        ece_rep = submission.ece_report
        conf_rep = submission.conformal_report

        if submission.calibration_evidence is not None:
            cal_ev = submission.calibration_evidence
            ev_family = cal_ev.family or canonical_family
            ev_mode = cal_ev.nonconformity_mode or default_mode
            try:
                if ece_rep is None:
                    ece_spec = cal_ev.ece_spec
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
                    ece_rep = evaluate_ece(
                        cal_ev.confidences,
                        cal_ev.outcomes,
                        abstained=cal_ev.abstained,
                        spec=ece_spec,
                    )
                if conf_rep is None:
                    conf_spec = cal_ev.conformal_spec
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
                    conf_rep = evaluate_conformal_shift(
                        cal_ev.calibration_nonconformity_scores,
                        cal_ev.eval_nonconformity_scores,
                        spec=conf_spec,
                        calibration_weights=cal_ev.calibration_likelihood_weights,
                        eval_weights=cal_ev.eval_likelihood_weights,
                        baseline_scores=cal_ev.baseline_nonconformity_scores,
                        observed_drift_psi=cal_ev.observed_drift_psi,
                    )
            except CalibrationConformalError as exc:
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_COVERAGE_EROSION,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=Ag8EpistemicState.REJECTED,
                    reason_codes=("REJECTED_COVERAGE_EROSION", "SEAM-S3", exc.reason),
                    detail=f"Falha fail-closed na calibração ECE/Conformal ({canonical_family.value}): {exc}",
                    artifact_hash=artifact_hash,
                )

        if self.require_calibration_conformal and (ece_rep is None or conf_rep is None):
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_COVERAGE_EROSION,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=(
                    "REJECTED_COVERAGE_EROSION",
                    "SEAM-S3",
                    "AACA-I4",
                    "AACA-I11",
                    "missing_calibration_conformal_reports",
                ),
                detail=(
                    f"Gate A-G8 ({canonical_family.value}) exige ece_report e conformal_report "
                    "canônicos sob shift."
                ),
                artifact_hash=artifact_hash,
            )

        if ece_rep is not None and not ece_rep.passed:
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_COVERAGE_EROSION,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=tuple(
                    dict.fromkeys(
                        ("REJECTED_COVERAGE_EROSION", "SEAM-S3", "AACA-I4", *ece_rep.reasons)
                    )
                ),
                detail=(
                    f"Modelo {submission.algorithm_id.value} ({canonical_family.value}) rejeitado "
                    f"por ECE fora do limiar (ece={ece_rep.computed_ece:.4f}, max={ece_rep.max_ece:.4f})."
                ),
                artifact_hash=artifact_hash,
            )

        if conf_rep is not None and not conf_rep.passed:
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_COVERAGE_EROSION,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=tuple(
                    dict.fromkeys(
                        ("REJECTED_COVERAGE_EROSION", "SEAM-S3", "AACA-I11", *conf_rep.reasons)
                    )
                ),
                detail=(
                    f"Erosão de cobertura conformal sob shift em {submission.algorithm_id.value} "
                    f"({canonical_family.value}, modo={conf_rep.nonconformity_mode.value}): "
                    f"cobertura={conf_rep.empirical_coverage:.4f} < mínimo={conf_rep.min_required_coverage:.4f}."
                ),
                artifact_hash=artifact_hash,
            )

        return None

    def _verify_formal_proof(
        self,
        submission: Ag8ModelSubmission,
        formal_proof_ref: str | None,
    ) -> tuple[bool, tuple[str, ...], str]:
        """Valida `formal_proof_ref` (SHA-256 não nulo) e `formal_certificate` via `Ag8FormalProofVerifier`."""
        if not _is_non_zero_sha256_hex(formal_proof_ref):
            return (
                False,
                ("REJECTED_UNVERIFIED_FORMAL_PROOF_REF", "AACA-I9", "invalid_formal_proof_digest"),
                "formal_proof_ref deve ser um digest SHA-256 hexadecimal não nulo de 64 caracteres.",
            )
        if not isinstance(formal_proof_ref, str):
            raise ValueError(
                "formal_proof_ref deve ser string SHA-256 não nula após validação (AACA-I9)."
            )
        normalized_ref = formal_proof_ref.strip().lower()

        if submission.formal_certificate is None:
            return (
                False,
                ("REJECTED_UNVERIFIED_FORMAL_PROOF_REF", "AACA-I9", "missing_formal_certificate"),
                "Promoção FORMALLY_VERIFIED exige formal_certificate validado via Ag8FormalProofVerifier.",
            )

        requires_vanilla_gap = (
            submission.is_robust_model or submission.algorithm_id is Ag8AlgorithmId.A20_CNN
        )
        bridge_gap_report: VanillaGapReport | None = None
        if submission.vanilla_gap_report is not None:
            gap = submission.vanilla_gap_report
            bridge_gap_report = VanillaGapReport(
                clean_metric=float(gap.clean_metric),
                robust_metric=float(gap.robust_metric),
                vanilla_gap=float(gap.vanilla_gap),
                verified_formal_cert_digest=normalized_ref,
            )

        promo_request = RobustModelPromotionRequest(
            model_id=submission.model_id,
            is_robust_model=requires_vanilla_gap,
            vanilla_gap_report=bridge_gap_report,
            formal_certificate=submission.formal_certificate,
            claimed_epistemic_state=AacaEpistemicState.FORMALLY_VERIFIED,
        )

        try:
            promo_verdict = self.formal_proof_verifier.evaluate_robust_model_promotion(
                promo_request,
                raise_on_reject=False,
            )
        except (AacaFormalBridgeError, Ag8GateError, ValueError, TypeError) as exc:
            return (
                False,
                ("REJECTED_UNVERIFIED_FORMAL_PROOF_REF", "AACA-I9", "formal_verifier_error"),
                f"Falha ao validar certificado formal via Ag8FormalProofVerifier: {exc}",
            )

        if (
            not promo_verdict.approved
            or promo_verdict.status is not AacaPromotionStatus.APPROVED
            or promo_verdict.lean_verdict_code is not AacaLeanVerdictCode.OK
            or promo_verdict.epistemic_state is not AacaEpistemicState.FORMALLY_VERIFIED
        ):
            return (
                False,
                (
                    "REJECTED_UNVERIFIED_FORMAL_PROOF_REF",
                    "AACA-I9",
                    promo_verdict.status.value,
                    promo_verdict.lean_verdict_code.name,
                ),
                (
                    "Certificado formal rejeitado pelo Ag8FormalProofVerifier "
                    f"({promo_verdict.status.value}, {promo_verdict.lean_verdict_code.name})."
                ),
            )

        verified_digest = promo_verdict.verified_formal_cert_digest
        if not _is_non_zero_sha256_hex(verified_digest) or not hmac.compare_digest(
            verified_digest.strip().lower(),
            normalized_ref,
        ):
            return (
                False,
                (
                    "REJECTED_UNVERIFIED_FORMAL_PROOF_REF",
                    "AACA-I9",
                    "formal_cert_digest_mismatch",
                ),
                "formal_proof_ref não corresponde ao digest SHA-256 do certificado formal validado.",
            )

        return True, (), ""

    def _validate_neural_artifact(
        self,
        algorithm_id: Ag8AlgorithmId,
        artifact: NeuralVerificationArtifact,
    ) -> tuple[Ag8GateStatus, tuple[str, ...], str] | None:
        if not _has_valid_scope(
            property_id=artifact.property_id,
            assumptions=artifact.assumptions,
            artifact_hash=artifact.artifact_hash,
        ) or not (isinstance(artifact.verifier_version, str) and artifact.verifier_version.strip()):
            return (
                Ag8GateStatus.REJECTED_UNSCOPED_PROOF,
                ("REJECTED_UNSCOPED_PROOF", "SEAM-S2"),
                "Artefato neural sem escopo completo (property_id, assumptions, verifier_version e artifact_hash SHA-256).",
            )

        if not artifact.verified:
            return (
                Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT,
                ("REJECTED_INVALID_VERIFICATION_ARTIFACT", "AACA-I6", "artifact_not_verified"),
                "Artefato neural não foi marcado como verificado.",
            )

        if algorithm_id is Ag8AlgorithmId.A19_NEURAL_NETWORK and artifact.method not in (
            NeuralVerificationMethod.TORCHLEAN_VJP,
            NeuralVerificationMethod.CROWN_LIRPA,
        ):
            return (
                Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT,
                ("REJECTED_INVALID_VERIFICATION_ARTIFACT", "AACA-I6", "unsupported_method_for_a19"),
                "A19 (NN) exige verification_artifact TorchLean VJP ou CROWN-LiRPA.",
            )

        if (
            algorithm_id is Ag8AlgorithmId.A22_TRANSFORMER
            and artifact.method
            is not NeuralVerificationMethod.PARAMETERIZED_ATTENTION_ABSTRACT_INTERPRETATION
        ):
            return (
                Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT,
                (
                    "REJECTED_INVALID_VERIFICATION_ARTIFACT",
                    "AACA-I6",
                    "a22_requires_attention_abstract_interpretation",
                ),
                "A22 (Transformer) exige interpretação abstrata parametrizada da atenção.",
            )

        if artifact.method is NeuralVerificationMethod.TORCHLEAN_VJP:
            if artifact.vjp_soundness_bound is None or artifact.vjp_soundness_bound < Decimal("0"):
                return (
                    Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT,
                    (
                        "REJECTED_INVALID_VERIFICATION_ARTIFACT",
                        "AACA-I6",
                        "missing_vjp_soundness_bound",
                    ),
                    "Artefato TorchLean VJP exige vjp_soundness_bound >= 0.",
                )
        elif artifact.method is NeuralVerificationMethod.CROWN_LIRPA:
            if artifact.crown_lirpa_epsilon is None or artifact.crown_lirpa_epsilon <= Decimal("0"):
                return (
                    Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT,
                    (
                        "REJECTED_INVALID_VERIFICATION_ARTIFACT",
                        "AACA-I6",
                        "missing_crown_lirpa_epsilon",
                    ),
                    "Artefato CROWN-LiRPA exige crown_lirpa_epsilon > 0.",
                )
        elif (
            artifact.method
            is NeuralVerificationMethod.PARAMETERIZED_ATTENTION_ABSTRACT_INTERPRETATION
        ):
            if (
                artifact.attention_head_count is None
                or artifact.attention_head_count < 1
                or artifact.attention_perturbation_radius is None
                or artifact.attention_perturbation_radius <= Decimal("0")
                or artifact.max_attention_drift is None
                or artifact.max_attention_drift < Decimal("0")
            ):
                return (
                    Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT,
                    (
                        "REJECTED_INVALID_VERIFICATION_ARTIFACT",
                        "AACA-I6",
                        "incomplete_attention_abstract_interpretation",
                    ),
                    "Interpretação abstrata da atenção exige attention_head_count >= 1, "
                    "attention_perturbation_radius > 0 e max_attention_drift >= 0.",
                )
            if artifact.max_allowed_attention_drift is not None and (
                artifact.max_allowed_attention_drift < Decimal("0")
                or artifact.max_attention_drift > artifact.max_allowed_attention_drift
            ):
                return (
                    Ag8GateStatus.REJECTED_INVALID_VERIFICATION_ARTIFACT,
                    (
                        "REJECTED_INVALID_VERIFICATION_ARTIFACT",
                        "AACA-I6",
                        "attention_drift_exceeded",
                    ),
                    "max_attention_drift excede max_allowed_attention_drift.",
                )

        return None

    def _evaluate_deep_rl(
        self,
        submission: Ag8ModelSubmission,
        invariants_checked: tuple[str, ...],
    ) -> Ag8GateVerdict:
        rl = submission.rl_verification
        if rl is None:
            reasons = ["REJECTED_UNVERIFIED_POLICY", "AACA-I7"]
            if submission.clean_accuracy is not None:
                reasons.append("REJECTED_CLEAN_ACCURACY_ONLY")
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_UNVERIFIED_POLICY,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=tuple(reasons),
                detail="Política Deep RL (A23) rejeitada: rl_verification obrigatório antes de deploy.",
            )

        if not _has_valid_scope(
            property_id=rl.safety_property_id,
            assumptions=rl.assumptions,
            artifact_hash=rl.artifact_hash,
        ):
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_UNSCOPED_PROOF,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=("REJECTED_UNSCOPED_PROOF", "SEAM-S2", "AACA-I7"),
                detail="Verificação de política RL sem escopo válido (safety_property_id, assumptions, artifact_hash SHA-256).",
                artifact_hash=rl.artifact_hash,
            )

        if (
            rl.mode
            in (RlVerificationMode.FORMAL_MULTI_STEP, RlVerificationMode.PROBABILISTIC_MULTI_STEP)
            and rl.horizon_steps < 2
        ):
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_UNVERIFIED_POLICY,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=(
                    "REJECTED_UNVERIFIED_POLICY",
                    "AACA-I7",
                    "multi_step_requires_horizon_ge_2",
                ),
                detail="Verificação multi-step de política RL exige horizon_steps >= 2.",
                artifact_hash=rl.artifact_hash,
            )

        if not rl.verified or rl.counterexample_found:
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_UNVERIFIED_POLICY,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=(
                    "REJECTED_UNVERIFIED_POLICY",
                    "AACA-I7",
                    "counterexample_found" if rl.counterexample_found else "policy_not_verified",
                ),
                detail="Política Deep RL não verificada ou com contraexemplo de segurança.",
                artifact_hash=rl.artifact_hash,
            )

        if rl.mode in (
            RlVerificationMode.PROBABILISTIC_STEPWISE,
            RlVerificationMode.PROBABILISTIC_MULTI_STEP,
        ):
            required_prob = max(rl.min_required_probability, self.min_rl_probabilistic_safety)
            if (
                rl.safety_satisfaction_probability is None
                or rl.safety_satisfaction_probability < required_prob
            ):
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_UNVERIFIED_POLICY,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=Ag8EpistemicState.REJECTED,
                    reason_codes=(
                        "REJECTED_UNVERIFIED_POLICY",
                        "AACA-I7",
                        "probabilistic_safety_below_threshold",
                    ),
                    detail=(
                        "Probabilidade de satisfação de segurança da política RL abaixo do "
                        f"limiar mínimo ({required_prob})."
                    ),
                    artifact_hash=rl.artifact_hash,
                )
            if rl.formal_proof_ref is not None:
                proof_ok, proof_reasons, proof_detail = self._verify_formal_proof(
                    submission,
                    rl.formal_proof_ref,
                )
                if not proof_ok:
                    return self._build_verdict(
                        submission,
                        admitted=False,
                        status=Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF,
                        invariants_checked=invariants_checked,
                        derived_epistemic_state=Ag8EpistemicState.REJECTED,
                        reason_codes=tuple(dict.fromkeys((*proof_reasons, "AACA-I7"))),
                        detail=proof_detail,
                        artifact_hash=rl.artifact_hash,
                    )
            derived_state = Ag8EpistemicState.PROBABILISTICALLY_VERIFIED
        else:
            proof_ok, proof_reasons, proof_detail = self._verify_formal_proof(
                submission,
                rl.formal_proof_ref,
            )
            if not proof_ok:
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=Ag8EpistemicState.REJECTED,
                    reason_codes=tuple(dict.fromkeys((*proof_reasons, "AACA-I7"))),
                    detail=proof_detail,
                    artifact_hash=rl.artifact_hash,
                )
            derived_state = Ag8EpistemicState.FORMALLY_VERIFIED

        if (
            submission.claimed_epistemic_state is Ag8EpistemicState.FORMALLY_VERIFIED
            and derived_state is not Ag8EpistemicState.FORMALLY_VERIFIED
        ):
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_UNLABELED_CLAIM,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=("REJECTED_UNLABELED_CLAIM", "AACA-I9"),
                detail="Reivindicação manual FORMALLY_VERIFIED sem prova formal correspondente.",
                artifact_hash=rl.artifact_hash,
            )

        s3_rejection = self._evaluate_calibration_conformal(
            submission,
            invariants_checked,
            artifact_hash=rl.artifact_hash,
        )
        if s3_rejection is not None:
            return s3_rejection

        return self._build_verdict(
            submission,
            admitted=True,
            status=Ag8GateStatus.ADMITTED,
            invariants_checked=invariants_checked,
            derived_epistemic_state=derived_state,
            reason_codes=("ADMITTED_A_G8", "AACA-I7"),
            detail="Política Deep RL (A23) verificada e admitida pelo gate A-G8.",
            artifact_hash=rl.artifact_hash,
        )

    def evaluate(self, submission: Ag8ModelSubmission) -> Ag8GateVerdict:
        """Avalia submissão `A19–A23` sob o gate `A-G8` em modo estritamente fail-closed."""
        if not isinstance(submission, Ag8ModelSubmission):
            raise Ag8GateError(
                "submission deve ser uma instância de Ag8ModelSubmission.",
                reason="invalid_submission",
            )

        invariants_checked = self._invariants_for(submission)

        # AACA-I12: nenhum gate pode ser aprovado por inferência de outro gate
        if isinstance(submission.inferred_from_gate, str) and submission.inferred_from_gate.strip():
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_GATE_INFERENCE,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=("REJECTED_GATE_INFERENCE", "AACA-I12"),
                detail=(
                    "Aprovação por inferência a partir do gate "
                    f"'{submission.inferred_from_gate.strip()}' é proibida (AACA-I12)."
                ),
            )

        # AACA-I5 (A20 CNN ou qualquer modelo robusto, incluindo A23 Deep RL): vanilla_gap obrigatório
        if submission.is_robust_model or submission.algorithm_id is Ag8AlgorithmId.A20_CNN:
            gap_report = submission.vanilla_gap_report
            if (
                gap_report is None
                or not gap_report.explicitly_reported
                or gap_report.vanilla_gap is None
            ):
                reasons = ["REJECTED_HIDDEN_ROBUSTNESS_COST", "AACA-I5"]
                if submission.clean_accuracy is not None and (
                    (
                        submission.algorithm_id is Ag8AlgorithmId.A23_DEEP_RL
                        and submission.rl_verification is None
                    )
                    or (
                        submission.algorithm_id is not Ag8AlgorithmId.A23_DEEP_RL
                        and submission.verification_artifact is None
                    )
                ):
                    reasons.append("REJECTED_CLEAN_ACCURACY_ONLY")
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_HIDDEN_ROBUSTNESS_COST,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=AacaEpistemicState.REJECTED,
                    reason_codes=tuple(reasons),
                    detail=(
                        "Modelo robusto ou A20 (CNN) rejeitado: relato explícito de "
                        "vanilla_gap é obrigatório (AACA-I5)."
                    ),
                )
            v_clean, r_clean, v_gap = _validate_ag8_vanilla_gap_report(gap_report)
            if v_gap is None:
                raise ValueError(
                    "vanilla_gap não pode ser None após validação de VanillaGapReport (AACA-I5)."
                )
            expected_gap = r_clean - v_clean
            if abs(v_gap - expected_gap) > self.vanilla_gap_tolerance:
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_HIDDEN_ROBUSTNESS_COST,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=AacaEpistemicState.REJECTED,
                    reason_codes=(
                        "REJECTED_HIDDEN_ROBUSTNESS_COST",
                        "AACA-I5",
                        "vanilla_gap_arithmetic_mismatch",
                    ),
                    detail=(
                        f"vanilla_gap reportado ({v_gap}) diverge de "
                        f"robust_metric - clean_metric ({expected_gap})."
                    ),
                )

        # A23 (Deep RL — F7)
        if submission.algorithm_id is Ag8AlgorithmId.A23_DEEP_RL:
            return self._evaluate_deep_rl(submission, invariants_checked)

        # AACA-I6 (A19–A22): artefato verification_artifact obrigatório
        artifact = submission.verification_artifact
        if artifact is None:
            if submission.clean_accuracy is not None:
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_CLEAN_ACCURACY_ONLY,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=Ag8EpistemicState.REJECTED,
                    reason_codes=(
                        "REJECTED_CLEAN_ACCURACY_ONLY",
                        "REJECTED_MISSING_VERIFICATION_ARTIFACT",
                        "AACA-I6",
                    ),
                    detail="Admissão baseada apenas em acurácia limpa é proibida; verification_artifact é obrigatório.",
                )
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_MISSING_VERIFICATION_ARTIFACT,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=("REJECTED_MISSING_VERIFICATION_ARTIFACT", "AACA-I6"),
                detail="verification_artifact obrigatório para todo modelo neural (AACA-I6).",
            )

        artifact_error = self._validate_neural_artifact(submission.algorithm_id, artifact)
        if artifact_error is not None:
            err_status, err_reasons, err_detail = artifact_error
            return self._build_verdict(
                submission,
                admitted=False,
                status=err_status,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=err_reasons,
                detail=err_detail,
                artifact_hash=artifact.artifact_hash,
            )

        # A21 (RNN): teste de retenção de memória em sequência longa obrigatório
        if submission.algorithm_id is Ag8AlgorithmId.A21_RNN:
            mem = submission.rnn_memory_report
            if mem is None:
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_RNN_MEMORY_RETENTION_FAILURE,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=Ag8EpistemicState.REJECTED,
                    reason_codes=(
                        "REJECTED_RNN_MEMORY_RETENTION_FAILURE",
                        "A21-RNN-LONG-MEMORY",
                        "missing_rnn_memory_report",
                    ),
                    detail="A21 (RNN) exige rnn_memory_report de retenção em sequência longa.",
                    artifact_hash=artifact.artifact_hash,
                )
            req_len = max(mem.min_required_sequence_length, self.min_rnn_sequence_length)
            req_ret = max(mem.min_retention_threshold, self.min_rnn_retention_accuracy)
            if not mem.passed or mem.sequence_length < req_len or mem.retention_accuracy < req_ret:
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_RNN_MEMORY_RETENTION_FAILURE,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=Ag8EpistemicState.REJECTED,
                    reason_codes=(
                        "REJECTED_RNN_MEMORY_RETENTION_FAILURE",
                        "A21-RNN-LONG-MEMORY",
                    ),
                    detail=(
                        "Falha na retenção de memória longa da RNN "
                        f"(seq={mem.sequence_length}/{req_len}, acc={mem.retention_accuracy}/{req_ret})."
                    ),
                    artifact_hash=artifact.artifact_hash,
                )

        # AACA-I9: derivar epistemic_state a partir de certificado formal verificado
        if artifact.formal_proof_ref is not None:
            proof_ok, proof_reasons, proof_detail = self._verify_formal_proof(
                submission,
                artifact.formal_proof_ref,
            )
            if not proof_ok:
                return self._build_verdict(
                    submission,
                    admitted=False,
                    status=Ag8GateStatus.REJECTED_UNVERIFIED_FORMAL_PROOF_REF,
                    invariants_checked=invariants_checked,
                    derived_epistemic_state=Ag8EpistemicState.REJECTED,
                    reason_codes=proof_reasons,
                    detail=proof_detail,
                    artifact_hash=artifact.artifact_hash,
                )
            derived_state = Ag8EpistemicState.FORMALLY_VERIFIED
        else:
            derived_state = Ag8EpistemicState.EMPIRICALLY_BOUNDED
        if (
            submission.claimed_epistemic_state is Ag8EpistemicState.FORMALLY_VERIFIED
            and derived_state is not Ag8EpistemicState.FORMALLY_VERIFIED
        ):
            return self._build_verdict(
                submission,
                admitted=False,
                status=Ag8GateStatus.REJECTED_UNLABELED_CLAIM,
                invariants_checked=invariants_checked,
                derived_epistemic_state=Ag8EpistemicState.REJECTED,
                reason_codes=("REJECTED_UNLABELED_CLAIM", "AACA-I9"),
                detail="Reivindicação FORMALLY_VERIFIED sem formal_proof_ref no artefato.",
                artifact_hash=artifact.artifact_hash,
            )

        s3_rejection = self._evaluate_calibration_conformal(
            submission,
            invariants_checked,
            artifact_hash=artifact.artifact_hash,
        )
        if s3_rejection is not None:
            return s3_rejection

        return self._build_verdict(
            submission,
            admitted=True,
            status=Ag8GateStatus.ADMITTED,
            invariants_checked=invariants_checked,
            derived_epistemic_state=derived_state,
            reason_codes=("ADMITTED_A_G8", "AACA-I6"),
            detail=f"Modelo {submission.algorithm_id.value} verificado e admitido pelo gate A-G8.",
            artifact_hash=artifact.artifact_hash,
        )


__all__ = [
    "AG8_DECISION_DIGEST_DOMAIN",
    "AG8_GATE_ID",
    "AG8_SCHEMA_VERSION",
    "DEFAULT_MIN_RL_PROBABILISTIC_SAFETY",
    "DEFAULT_MIN_RNN_RETENTION_ACCURACY",
    "DEFAULT_MIN_RNN_SEQUENCE_LENGTH",
    "DEFAULT_VANILLA_GAP_TOLERANCE",
    "AacaEpistemicState",
    "AacaGateId",
    "Ag8AlgorithmFamily",
    "Ag8AlgorithmId",
    "Ag8EpistemicState",
    "Ag8FormalProofVerifier",
    "Ag8GateError",
    "Ag8GateStatus",
    "Ag8GateVerdict",
    "Ag8ModelSubmission",
    "Ag8NeuralRlGate",
    "Ag8NeuralRlGateProtocol",
    "ConformalCoverageReport",
    "EceReport",
    "NeuralVerificationArtifact",
    "NeuralVerificationMethod",
    "RlPolicyVerification",
    "RlVerificationMode",
    "RnnLongSequenceMemoryReport",
    "VanillaGapReport",
    "_is_valid_sha256_hex",
    "compute_ag8_decision_digest",
]
