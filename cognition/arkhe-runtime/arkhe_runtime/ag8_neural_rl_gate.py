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

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Protocol, runtime_checkable

AG8_SCHEMA_VERSION = "arkhe.aaca.ag8-neural-rl-gate.v1"
AG8_GATE_ID = "A-G8"
AG8_DECISION_DIGEST_DOMAIN = "ARKHE:AACA:A-G8:DECISION:v1"

DEFAULT_VANILLA_GAP_TOLERANCE = Decimal("0.0001")
DEFAULT_MIN_RNN_SEQUENCE_LENGTH = 256
DEFAULT_MIN_RNN_RETENTION_ACCURACY = Decimal("0.80")
DEFAULT_MIN_RL_PROBABILISTIC_SAFETY = Decimal("0.95")

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


class Ag8GateError(ValueError):
    """Erro fail-closed em contratos ou validação de entrada do gate `A-G8`."""

    def __init__(self, message: str, *, reason: str = "invalid_ag8_contract") -> None:
        super().__init__(message)
        self.reason = reason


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


class Ag8EpistemicState(str, Enum):
    """Estado epistêmico derivado exclusivamente de artefatos verificados (`AACA-I9`)."""

    FORMALLY_VERIFIED = "FORMALLY_VERIFIED"
    PROBABILISTICALLY_VERIFIED = "PROBABILISTICALLY_VERIFIED"
    EMPIRICALLY_BOUNDED = "EMPIRICALLY_BOUNDED"
    UNVERIFIED = "UNVERIFIED"
    REJECTED = "REJECTED"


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


@dataclass(frozen=True)
class RobustnessVanillaGapReport:
    """Relatório explícito de `vanilla_gap` para modelos robustos (`A20` CNN, `AACA-I5`).

    Registra a diferença `robust_clean_accuracy - vanilla_clean_accuracy` (tipicamente
    negativa, ex.: `-0.077` a `-0.295` em proporção ou `-7.7` a `-29.5 pp`) para impedir
    a omissão do custo de robustez sobre dados limpos.
    """

    vanilla_clean_accuracy: Decimal
    robust_clean_accuracy: Decimal
    robust_adversarial_accuracy: Decimal
    vanilla_gap: Decimal
    perturbation_norm: str
    perturbation_epsilon: Decimal
    benchmark_name: str
    evaluated_samples: int
    explicitly_reported: bool = True

    def __post_init__(self) -> None:
        v_clean = _coerce_decimal(
            self.vanilla_clean_accuracy,
            field_name="vanilla_clean_accuracy",
        )
        r_clean = _coerce_decimal(
            self.robust_clean_accuracy,
            field_name="robust_clean_accuracy",
        )
        r_adv = _coerce_decimal(
            self.robust_adversarial_accuracy,
            field_name="robust_adversarial_accuracy",
        )
        v_gap = _coerce_decimal(self.vanilla_gap, field_name="vanilla_gap")
        eps = _coerce_decimal(self.perturbation_epsilon, field_name="perturbation_epsilon")

        for metric_name, metric_val in (
            ("vanilla_clean_accuracy", v_clean),
            ("robust_clean_accuracy", r_clean),
            ("robust_adversarial_accuracy", r_adv),
        ):
            if metric_val < Decimal("0") or metric_val > Decimal("1"):
                raise Ag8GateError(
                    f"Campo '{metric_name}' deve estar no intervalo [0, 1].",
                    reason=f"out_of_range_{metric_name}",
                )
        if eps <= Decimal("0"):
            raise Ag8GateError(
                "perturbation_epsilon deve ser estritamente positivo.",
                reason="invalid_perturbation_epsilon",
            )
        if isinstance(self.evaluated_samples, bool) or self.evaluated_samples <= 0:
            raise Ag8GateError(
                "evaluated_samples deve ser um inteiro estritamente positivo.",
                reason="invalid_evaluated_samples",
            )
        if not isinstance(self.explicitly_reported, bool):
            raise Ag8GateError(
                "explicitly_reported deve ser booleano.",
                reason="invalid_explicitly_reported",
            )
        norm = _require_non_empty_text(self.perturbation_norm, field_name="perturbation_norm")
        bench = _require_non_empty_text(self.benchmark_name, field_name="benchmark_name")

        object.__setattr__(self, "vanilla_clean_accuracy", v_clean)
        object.__setattr__(self, "robust_clean_accuracy", r_clean)
        object.__setattr__(self, "robust_adversarial_accuracy", r_adv)
        object.__setattr__(self, "vanilla_gap", v_gap)
        object.__setattr__(self, "perturbation_epsilon", eps)
        object.__setattr__(self, "perturbation_norm", norm)
        object.__setattr__(self, "benchmark_name", bench)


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
    vanilla_gap_report: RobustnessVanillaGapReport | None = None
    rnn_memory_report: RnnLongSequenceMemoryReport | None = None
    rl_verification: RlPolicyVerification | None = None
    claimed_epistemic_state: Ag8EpistemicState | None = None
    inferred_from_gate: str | None = None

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
        if self.claimed_epistemic_state is not None and not isinstance(
            self.claimed_epistemic_state,
            Ag8EpistemicState,
        ):
            raise Ag8GateError(
                "claimed_epistemic_state deve ser uma instância de Ag8EpistemicState.",
                reason="invalid_claimed_epistemic_state",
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
class Ag8NeuralRlGateProtocol(Protocol):
    """Interface estável do gate `A-G8` para admissão de modelos `A19–A23`."""

    def evaluate(self, submission: Ag8ModelSubmission) -> Ag8GateVerdict:
        """Avalia uma submissão `A19–A23` em modo estritamente fail-closed."""
        ...


__all__ = [
    "AG8_DECISION_DIGEST_DOMAIN",
    "AG8_GATE_ID",
    "AG8_SCHEMA_VERSION",
    "DEFAULT_MIN_RL_PROBABILISTIC_SAFETY",
    "DEFAULT_MIN_RNN_RETENTION_ACCURACY",
    "DEFAULT_MIN_RNN_SEQUENCE_LENGTH",
    "DEFAULT_VANILLA_GAP_TOLERANCE",
    "Ag8AlgorithmFamily",
    "Ag8AlgorithmId",
    "Ag8EpistemicState",
    "Ag8GateError",
    "Ag8GateStatus",
    "Ag8GateVerdict",
    "Ag8ModelSubmission",
    "Ag8NeuralRlGateProtocol",
    "NeuralVerificationArtifact",
    "NeuralVerificationMethod",
    "RlPolicyVerification",
    "RlVerificationMode",
    "RnnLongSequenceMemoryReport",
    "RobustnessVanillaGapReport",
    "_is_valid_sha256_hex",
]
