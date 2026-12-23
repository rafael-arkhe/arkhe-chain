"""Contratos e implementação de deduplicação CAPI (`event_id` determinístico) e validação A/B.

Escopo restrito a `M-S15`–`M-S17`:
- `M-S15`: envelope CAPI com `event_id` determinístico e deduplicação idempotente entre canais
  (`browser_pixel` e `server_capi`), falhando fechado em caso de conflito de payload.
- `M-S16`: cálculo de tamanho amostral mínimo por variante `n` incluindo explicitamente `z_beta`.
- `M-S17`: validação de experimento A/B em horizonte fixo sem *peeking*.

Gates de ICP/PMF e UTM ficam explicitamente fora deste módulo (PR subsequente).
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from enum import Enum
from statistics import NormalDist
from typing import Any, Literal, Protocol

_CAPI_EVENT_ID_DOMAIN = "arkhe.capi.event_id.v1"
_CAPI_PAYLOAD_DIGEST_DOMAIN = "arkhe.capi.payload_digest.v1"
_STANDARD_NORMAL = NormalDist(mu=0.0, sigma=1.0)
_VALID_VARIANTS = frozenset({"control", "treatment"})


class GrowthExperimentError(ValueError):
    """Erro base *fail-closed* para contratos de deduplicação CAPI e A/B."""


class CapiValidationError(GrowthExperimentError):
    """Lançado quando um envelope CAPI viola o contrato de `event_id` ou campos."""


class CapiPayloadConflictError(GrowthExperimentError):
    """Lançado quando o mesmo `event_id` chega com payload divergente."""


class AbExperimentConfigError(GrowthExperimentError):
    """Lançado quando `AbExperimentSpec` possui parâmetros estatísticos inválidos."""


class CapiChannel(str, Enum):
    """Canal de origem do evento de conversão CAPI/Pixel."""

    BROWSER_PIXEL = "browser_pixel"
    SERVER_CAPI = "server_capi"


class CapiDedupStatus(str, Enum):
    """Resultado determinístico da ingestão de um evento no deduplicador CAPI."""

    ACCEPTED = "accepted"
    DUPLICATE_DROPPED = "duplicate_dropped"


class AbVerdictStatus(str, Enum):
    """Veredito de validação do experimento A/B sob horizonte fixo."""

    VALID_FIXED_HORIZON = "valid_fixed_horizon"
    REJECTED_EXPERIMENT_MISMATCH = "rejected_experiment_mismatch"
    REJECTED_PEEKING_VIOLATION = "rejected_peeking_violation"
    REJECTED_HORIZON_INCOMPLETE = "rejected_horizon_incomplete"
    REJECTED_UNDERPOWERED_SAMPLE = "rejected_underpowered_sample"


ExperimentVariant = Literal["control", "treatment"]


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    error_cls: type[GrowthExperimentError],
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_cls(f"Campo obrigatório '{field_name}' deve ser texto não vazio.")
    return value.strip()


def _require_strict_int(
    value: Any,
    field_name: str,
    *,
    min_value: int,
    error_cls: type[GrowthExperimentError],
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise error_cls(f"Campo '{field_name}' deve ser inteiro estrito (não booleano).")
    if value < min_value:
        raise error_cls(f"Campo '{field_name}' deve ser >= {min_value} (recebido {value}).")
    return value


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    error_cls: type[GrowthExperimentError],
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise error_cls(f"Campo '{field_name}' deve ser numérico finito (não booleano).")
    numeric = float(value)
    if not math.isfinite(numeric):
        raise error_cls(f"Campo '{field_name}' deve ser finito (recebido {value!r}).")
    return numeric


def _canonical_json_bytes(payload: Any) -> bytes:
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def compute_deterministic_event_id(
    *,
    event_name: str,
    subject_id: str,
    transaction_id: str,
    event_time_s: int,
) -> str:
    """Deriva um `event_id` CAPI determinístico via SHA-256 com separação de domínio."""
    normalized_name = _require_non_empty_str(
        event_name, "event_name", error_cls=CapiValidationError
    )
    normalized_subject = _require_non_empty_str(
        subject_id, "subject_id", error_cls=CapiValidationError
    )
    normalized_tx = _require_non_empty_str(
        transaction_id, "transaction_id", error_cls=CapiValidationError
    )
    validated_time = _require_strict_int(
        event_time_s, "event_time_s", min_value=1, error_cls=CapiValidationError
    )
    canonical = _canonical_json_bytes(
        {
            "domain": _CAPI_EVENT_ID_DOMAIN,
            "event_name": normalized_name,
            "subject_id": normalized_subject,
            "transaction_id": normalized_tx,
            "event_time_s": validated_time,
        }
    )
    return f"capi_{hashlib.sha256(canonical).hexdigest()[:32]}"


@dataclass(frozen=True, slots=True)
class CapiEventEnvelope:
    """Envelope canônico de evento CAPI com `event_id` determinístico obrigatório.

    Não existe caminho de emissão sem `event_id`: qualquer tentativa de construir
    um envelope sem `event_id` válido ou divergente do hash determinístico falha fechado.
    """

    event_id: str
    event_name: str
    channel: CapiChannel
    subject_id: str
    transaction_id: str
    event_time_s: int
    value_cents: int = 0
    currency: str = "BRL"
    experiment_id: str | None = None
    variant: ExperimentVariant | None = None

    def __post_init__(self) -> None:
        event_id = _require_non_empty_str(self.event_id, "event_id", error_cls=CapiValidationError)
        event_name = _require_non_empty_str(
            self.event_name, "event_name", error_cls=CapiValidationError
        )
        if not isinstance(self.channel, CapiChannel):
            raise CapiValidationError("Campo 'channel' deve ser uma instância de CapiChannel.")
        subject_id = _require_non_empty_str(
            self.subject_id, "subject_id", error_cls=CapiValidationError
        )
        transaction_id = _require_non_empty_str(
            self.transaction_id, "transaction_id", error_cls=CapiValidationError
        )
        event_time_s = _require_strict_int(
            self.event_time_s, "event_time_s", min_value=1, error_cls=CapiValidationError
        )
        _require_strict_int(
            self.value_cents, "value_cents", min_value=0, error_cls=CapiValidationError
        )
        currency = _require_non_empty_str(self.currency, "currency", error_cls=CapiValidationError)
        if len(currency) != 3 or not currency.isascii() or not currency.isupper():
            raise CapiValidationError(
                f"Campo 'currency' deve ser código ISO 4217 com 3 letras maiúsculas (recebido {currency!r})."
            )
        if (self.experiment_id is None) != (self.variant is None):
            raise CapiValidationError(
                "Campos 'experiment_id' e 'variant' devem ser informados em conjunto ou ambos omitidos."
            )
        if self.experiment_id is not None:
            _require_non_empty_str(
                self.experiment_id, "experiment_id", error_cls=CapiValidationError
            )
        if self.variant is not None and self.variant not in _VALID_VARIANTS:
            raise CapiValidationError(
                f"Campo 'variant' inválido: esperado 'control' ou 'treatment' (recebido {self.variant!r})."
            )

        expected_event_id = compute_deterministic_event_id(
            event_name=event_name,
            subject_id=subject_id,
            transaction_id=transaction_id,
            event_time_s=event_time_s,
        )
        if event_id != expected_event_id:
            raise CapiValidationError(
                "event_id não determinístico ou divergente do envelope canônico: "
                f"esperado {expected_event_id}, recebido {event_id}."
            )

    @classmethod
    def build(
        cls,
        *,
        event_name: str,
        channel: CapiChannel,
        subject_id: str,
        transaction_id: str,
        event_time_s: int,
        value_cents: int = 0,
        currency: str = "BRL",
        experiment_id: str | None = None,
        variant: ExperimentVariant | None = None,
    ) -> CapiEventEnvelope:
        """Constrói um envelope CAPI derivando o `event_id` determinístico."""
        normalized_name = _require_non_empty_str(
            event_name, "event_name", error_cls=CapiValidationError
        )
        normalized_subject = _require_non_empty_str(
            subject_id, "subject_id", error_cls=CapiValidationError
        )
        normalized_tx = _require_non_empty_str(
            transaction_id, "transaction_id", error_cls=CapiValidationError
        )
        validated_time = _require_strict_int(
            event_time_s, "event_time_s", min_value=1, error_cls=CapiValidationError
        )
        event_id = compute_deterministic_event_id(
            event_name=normalized_name,
            subject_id=normalized_subject,
            transaction_id=normalized_tx,
            event_time_s=validated_time,
        )
        normalized_experiment_id = (
            _require_non_empty_str(experiment_id, "experiment_id", error_cls=CapiValidationError)
            if experiment_id is not None
            else None
        )
        return cls(
            event_id=event_id,
            event_name=normalized_name,
            channel=channel,
            subject_id=normalized_subject,
            transaction_id=normalized_tx,
            event_time_s=validated_time,
            value_cents=value_cents,
            currency=currency.strip().upper() if isinstance(currency, str) else currency,
            experiment_id=normalized_experiment_id,
            variant=variant,
        )


@dataclass(frozen=True, slots=True)
class CapiDedupDecision:
    """Decisão retornada pelo deduplicador CAPI para cada evento ingerido."""

    status: CapiDedupStatus
    event_id: str
    counted: bool
    channels_seen: tuple[CapiChannel, ...]
    duplicate_count: int


@dataclass(frozen=True, slots=True)
class AbExperimentSpec:
    """Especificação pré-registrada de experimento A/B em horizonte fixo (`M-S16`–`M-S17`)."""

    experiment_id: str
    baseline_rate: float
    mde_absolute: float
    fixed_horizon_days: int
    alpha: float = 0.05
    power: float = 0.80
    min_sample_per_variant: int | None = None
    allow_peeking: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_str(
            self.experiment_id, "experiment_id", error_cls=AbExperimentConfigError
        )
        p0 = _require_finite_float(
            self.baseline_rate, "baseline_rate", error_cls=AbExperimentConfigError
        )
        if not (0.0 < p0 < 1.0):
            raise AbExperimentConfigError(f"baseline_rate deve estar em (0, 1) (recebido {p0}).")
        mde = _require_finite_float(
            self.mde_absolute, "mde_absolute", error_cls=AbExperimentConfigError
        )
        if mde <= 0.0 or (p0 + mde) >= 1.0:
            raise AbExperimentConfigError(
                "mde_absolute deve ser > 0 e satisfazer baseline_rate + mde_absolute < 1."
            )
        alpha = _require_finite_float(self.alpha, "alpha", error_cls=AbExperimentConfigError)
        if not (0.0 < alpha < 0.5):
            raise AbExperimentConfigError(f"alpha deve estar em (0, 0.5) (recebido {alpha}).")
        power = _require_finite_float(self.power, "power", error_cls=AbExperimentConfigError)
        if not (0.5 < power < 1.0):
            raise AbExperimentConfigError(
                f"power (1 - beta) deve estar em (0.5, 1.0) para garantir z_beta > 0 (recebido {power})."
            )
        _require_strict_int(
            self.fixed_horizon_days,
            "fixed_horizon_days",
            min_value=1,
            error_cls=AbExperimentConfigError,
        )
        if not isinstance(self.allow_peeking, bool) or self.allow_peeking:
            raise AbExperimentConfigError(
                "M-S17 proíbe peeking em experimento de horizonte fixo (allow_peeking deve ser False)."
            )
        if self.min_sample_per_variant is not None:
            min_n = _require_strict_int(
                self.min_sample_per_variant,
                "min_sample_per_variant",
                min_value=1,
                error_cls=AbExperimentConfigError,
            )
            required = required_sample_size_per_variant(self)
            if min_n < required.n_per_variant:
                raise AbExperimentConfigError(
                    f"min_sample_per_variant ({min_n}) é inferior ao mínimo exigido com z_beta "
                    f"({required.n_per_variant})."
                )


@dataclass(frozen=True, slots=True)
class SampleSizeCalculation:
    """Resultado do dimensionamento amostral `n` por variante incluindo `z_beta`."""

    n_per_variant: int
    total_sample_size: int
    z_alpha_over_2: float
    z_beta: float
    baseline_rate: float
    target_rate: float
    alpha: float
    power: float


@dataclass(frozen=True, slots=True)
class AbExperimentObservation:
    """Snapshot observado de um experimento A/B para validação em horizonte fixo."""

    experiment_id: str
    elapsed_days: int
    control_exposures: int
    control_conversions: int
    treatment_exposures: int
    treatment_conversions: int
    interim_peeks_performed: int = 0
    early_stop_requested: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_str(
            self.experiment_id, "experiment_id", error_cls=AbExperimentConfigError
        )
        _require_strict_int(
            self.elapsed_days, "elapsed_days", min_value=0, error_cls=AbExperimentConfigError
        )
        ctrl_exp = _require_strict_int(
            self.control_exposures,
            "control_exposures",
            min_value=0,
            error_cls=AbExperimentConfigError,
        )
        ctrl_conv = _require_strict_int(
            self.control_conversions,
            "control_conversions",
            min_value=0,
            error_cls=AbExperimentConfigError,
        )
        treat_exp = _require_strict_int(
            self.treatment_exposures,
            "treatment_exposures",
            min_value=0,
            error_cls=AbExperimentConfigError,
        )
        treat_conv = _require_strict_int(
            self.treatment_conversions,
            "treatment_conversions",
            min_value=0,
            error_cls=AbExperimentConfigError,
        )
        _require_strict_int(
            self.interim_peeks_performed,
            "interim_peeks_performed",
            min_value=0,
            error_cls=AbExperimentConfigError,
        )
        if not isinstance(self.early_stop_requested, bool):
            raise AbExperimentConfigError("Campo 'early_stop_requested' deve ser booleano.")
        if ctrl_conv > ctrl_exp:
            raise AbExperimentConfigError(
                f"control_conversions ({ctrl_conv}) excede control_exposures ({ctrl_exp})."
            )
        if treat_conv > treat_exp:
            raise AbExperimentConfigError(
                f"treatment_conversions ({treat_conv}) excede treatment_exposures ({treat_exp})."
            )


@dataclass(frozen=True, slots=True)
class AbExperimentVerdict:
    """Veredito *fail-closed* do validador de experimento A/B em horizonte fixo."""

    status: AbVerdictStatus
    experiment_id: str
    valid: bool
    required_n_per_variant: int
    z_alpha_over_2: float
    z_beta: float
    observed_control_rate: float
    observed_treatment_rate: float
    observed_lift: float
    z_stat: float | None
    p_value: float | None
    statistically_significant: bool
    reasons: tuple[str, ...]


class CapiDeduplicatorProtocol(Protocol):
    """Protocolo do deduplicador CAPI por `event_id` determinístico."""

    @property
    def unique_count(self) -> int: ...

    @property
    def duplicates_dropped(self) -> int: ...

    def ingest(self, envelope: CapiEventEnvelope) -> CapiDedupDecision: ...


def required_sample_size_per_variant(spec: AbExperimentSpec) -> SampleSizeCalculation:
    """Calcula o tamanho amostral mínimo `n` por variante incluindo `z_alpha/2` e `z_beta`.

    Utiliza a aproximação normal padrão de duas proporções (teste bilateral):
        n = ceil((z_{alpha/2} * sqrt(2 * p_bar * (1 - p_bar))
                  + z_beta * sqrt(p0 * (1 - p0) + p1 * (1 - p1)))^2 / (p1 - p0)^2)
    """
    p0 = float(spec.baseline_rate)
    p1 = p0 + float(spec.mde_absolute)
    p_bar = 0.5 * (p0 + p1)
    z_alpha_over_2 = _STANDARD_NORMAL.inv_cdf(1.0 - float(spec.alpha) / 2.0)
    z_beta = _STANDARD_NORMAL.inv_cdf(float(spec.power))

    pooled_term = z_alpha_over_2 * math.sqrt(2.0 * p_bar * (1.0 - p_bar))
    unpooled_term = z_beta * math.sqrt(p0 * (1.0 - p0) + p1 * (1.0 - p1))
    n_per_variant = math.ceil(((pooled_term + unpooled_term) ** 2) / ((p1 - p0) ** 2))

    return SampleSizeCalculation(
        n_per_variant=n_per_variant,
        total_sample_size=2 * n_per_variant,
        z_alpha_over_2=z_alpha_over_2,
        z_beta=z_beta,
        baseline_rate=p0,
        target_rate=p1,
        alpha=float(spec.alpha),
        power=float(spec.power),
    )


def validate_ab_experiment(
    spec: AbExperimentSpec,
    observation: AbExperimentObservation,
) -> AbExperimentVerdict:
    """Valida horizonte fixo sem *peeking* e tamanho amostral mínimo `n` com `z_beta`."""
    calc = required_sample_size_per_variant(spec)
    required_n = (
        max(calc.n_per_variant, spec.min_sample_per_variant)
        if spec.min_sample_per_variant is not None
        else calc.n_per_variant
    )
    control_rate = (
        observation.control_conversions / observation.control_exposures
        if observation.control_exposures > 0
        else 0.0
    )
    treatment_rate = (
        observation.treatment_conversions / observation.treatment_exposures
        if observation.treatment_exposures > 0
        else 0.0
    )
    observed_lift = treatment_rate - control_rate

    if observation.experiment_id != spec.experiment_id:
        return AbExperimentVerdict(
            status=AbVerdictStatus.REJECTED_EXPERIMENT_MISMATCH,
            experiment_id=observation.experiment_id,
            valid=False,
            required_n_per_variant=required_n,
            z_alpha_over_2=calc.z_alpha_over_2,
            z_beta=calc.z_beta,
            observed_control_rate=control_rate,
            observed_treatment_rate=treatment_rate,
            observed_lift=observed_lift,
            z_stat=None,
            p_value=None,
            statistically_significant=False,
            reasons=(
                f"experiment_id divergente: esperado '{spec.experiment_id}', "
                f"recebido '{observation.experiment_id}'.",
            ),
        )

    if observation.interim_peeks_performed > 0 or observation.early_stop_requested:
        reasons: list[str] = []
        if observation.interim_peeks_performed > 0:
            reasons.append(
                f"peeking detectado: {observation.interim_peeks_performed} inspeção(ões) "
                "intermediária(s) violam o contrato de horizonte fixo (M-S17)."
            )
        if observation.early_stop_requested:
            reasons.append(
                "parada precoce solicitada antes do encerramento do horizonte fixo (M-S17)."
            )
        return AbExperimentVerdict(
            status=AbVerdictStatus.REJECTED_PEEKING_VIOLATION,
            experiment_id=spec.experiment_id,
            valid=False,
            required_n_per_variant=required_n,
            z_alpha_over_2=calc.z_alpha_over_2,
            z_beta=calc.z_beta,
            observed_control_rate=control_rate,
            observed_treatment_rate=treatment_rate,
            observed_lift=observed_lift,
            z_stat=None,
            p_value=None,
            statistically_significant=False,
            reasons=tuple(reasons),
        )

    if observation.elapsed_days < spec.fixed_horizon_days:
        return AbExperimentVerdict(
            status=AbVerdictStatus.REJECTED_HORIZON_INCOMPLETE,
            experiment_id=spec.experiment_id,
            valid=False,
            required_n_per_variant=required_n,
            z_alpha_over_2=calc.z_alpha_over_2,
            z_beta=calc.z_beta,
            observed_control_rate=control_rate,
            observed_treatment_rate=treatment_rate,
            observed_lift=observed_lift,
            z_stat=None,
            p_value=None,
            statistically_significant=False,
            reasons=(
                f"horizonte fixo incompleto: {observation.elapsed_days} de "
                f"{spec.fixed_horizon_days} dia(s) decorrido(s).",
            ),
        )

    if observation.control_exposures < required_n or observation.treatment_exposures < required_n:
        return AbExperimentVerdict(
            status=AbVerdictStatus.REJECTED_UNDERPOWERED_SAMPLE,
            experiment_id=spec.experiment_id,
            valid=False,
            required_n_per_variant=required_n,
            z_alpha_over_2=calc.z_alpha_over_2,
            z_beta=calc.z_beta,
            observed_control_rate=control_rate,
            observed_treatment_rate=treatment_rate,
            observed_lift=observed_lift,
            z_stat=None,
            p_value=None,
            statistically_significant=False,
            reasons=(
                f"amostra insuficiente por variante: controle={observation.control_exposures}, "
                f"tratamento={observation.treatment_exposures}, mínimo com z_beta={required_n}.",
            ),
        )

    pooled_p = (observation.control_conversions + observation.treatment_conversions) / (
        observation.control_exposures + observation.treatment_exposures
    )
    se = math.sqrt(
        pooled_p
        * (1.0 - pooled_p)
        * ((1.0 / observation.control_exposures) + (1.0 / observation.treatment_exposures))
    )
    if se == 0.0:
        z_stat = 0.0
        p_value = 1.0
    else:
        z_stat = observed_lift / se
        p_value = 2.0 * _STANDARD_NORMAL.cdf(-abs(z_stat))

    return AbExperimentVerdict(
        status=AbVerdictStatus.VALID_FIXED_HORIZON,
        experiment_id=spec.experiment_id,
        valid=True,
        required_n_per_variant=required_n,
        z_alpha_over_2=calc.z_alpha_over_2,
        z_beta=calc.z_beta,
        observed_control_rate=control_rate,
        observed_treatment_rate=treatment_rate,
        observed_lift=observed_lift,
        z_stat=z_stat,
        p_value=p_value,
        statistically_significant=p_value < spec.alpha,
        reasons=(),
    )


@dataclass(slots=True)
class _DedupRecord:
    payload_digest: str
    channels_seen: list[CapiChannel]
    duplicate_count: int = 0


def _canonical_payload_digest(envelope: CapiEventEnvelope) -> str:
    """Calcula digest canônico independente de canal para detecção de conflitos no `event_id`."""
    canonical = _canonical_json_bytes(
        {
            "domain": _CAPI_PAYLOAD_DIGEST_DOMAIN,
            "event_name": envelope.event_name,
            "subject_id": envelope.subject_id,
            "transaction_id": envelope.transaction_id,
            "event_time_s": envelope.event_time_s,
            "value_cents": envelope.value_cents,
            "currency": envelope.currency,
            "experiment_id": envelope.experiment_id,
            "variant": envelope.variant,
        }
    )
    return hashlib.sha256(canonical).hexdigest()


class CapiDeduplicator:
    """Deduplicador CAPI determinístico *fail-closed* por `event_id`."""

    def __init__(self) -> None:
        self._records: dict[str, _DedupRecord] = {}
        self._duplicates_dropped = 0

    @property
    def unique_count(self) -> int:
        return len(self._records)

    @property
    def duplicates_dropped(self) -> int:
        return self._duplicates_dropped

    def ingest(self, envelope: CapiEventEnvelope) -> CapiDedupDecision:
        if not isinstance(envelope, CapiEventEnvelope):
            raise CapiValidationError(
                "Evento ingerido deve ser uma instância de CapiEventEnvelope."
            )
        expected_id = compute_deterministic_event_id(
            event_name=envelope.event_name,
            subject_id=envelope.subject_id,
            transaction_id=envelope.transaction_id,
            event_time_s=envelope.event_time_s,
        )
        if envelope.event_id != expected_id:
            raise CapiValidationError(
                f"event_id divergente do hash determinístico: esperado {expected_id}, recebido {envelope.event_id}."
            )

        digest = _canonical_payload_digest(envelope)
        existing = self._records.get(envelope.event_id)
        if existing is None:
            record = _DedupRecord(payload_digest=digest, channels_seen=[envelope.channel])
            self._records[envelope.event_id] = record
            return CapiDedupDecision(
                status=CapiDedupStatus.ACCEPTED,
                event_id=envelope.event_id,
                counted=True,
                channels_seen=tuple(record.channels_seen),
                duplicate_count=0,
            )

        if existing.payload_digest != digest:
            raise CapiPayloadConflictError(
                f"Conflito de payload para event_id={envelope.event_id}: "
                "duplicata com atributos divergentes rejeitada em modo fail-closed."
            )

        if envelope.channel not in existing.channels_seen:
            existing.channels_seen.append(envelope.channel)
        existing.duplicate_count += 1
        self._duplicates_dropped += 1
        return CapiDedupDecision(
            status=CapiDedupStatus.DUPLICATE_DROPPED,
            event_id=envelope.event_id,
            counted=False,
            channels_seen=tuple(existing.channels_seen),
            duplicate_count=existing.duplicate_count,
        )


class GrowthExperimentConsumer:
    """Consumidor de growth/experimentação que integra deduplicação CAPI e validação A/B."""

    def __init__(self, spec: AbExperimentSpec) -> None:
        if not isinstance(spec, AbExperimentSpec):
            raise AbExperimentConfigError("spec deve ser uma instância de AbExperimentSpec.")
        self.spec = spec
        self.deduplicator = CapiDeduplicator()
        self._conversions: dict[ExperimentVariant, int] = {
            "control": 0,
            "treatment": 0,
        }

    @property
    def control_conversions(self) -> int:
        return self._conversions["control"]

    @property
    def treatment_conversions(self) -> int:
        return self._conversions["treatment"]

    def record_capi_conversion(self, envelope: CapiEventEnvelope) -> CapiDedupDecision:
        if envelope.experiment_id != self.spec.experiment_id:
            raise CapiValidationError(
                f"Envelope CAPI pertence ao experimento '{envelope.experiment_id}', "
                f"esperado '{self.spec.experiment_id}'."
            )
        if envelope.variant not in _VALID_VARIANTS:
            raise CapiValidationError(
                "Envelope CAPI de experimento deve informar variant 'control' ou 'treatment'."
            )
        decision = self.deduplicator.ingest(envelope)
        if decision.counted:
            self._conversions[envelope.variant] += 1
        return decision

    def evaluate(
        self,
        *,
        elapsed_days: int,
        control_exposures: int,
        treatment_exposures: int,
        interim_peeks_performed: int = 0,
        early_stop_requested: bool = False,
    ) -> AbExperimentVerdict:
        observation = AbExperimentObservation(
            experiment_id=self.spec.experiment_id,
            elapsed_days=elapsed_days,
            control_exposures=control_exposures,
            control_conversions=self._conversions["control"],
            treatment_exposures=treatment_exposures,
            treatment_conversions=self._conversions["treatment"],
            interim_peeks_performed=interim_peeks_performed,
            early_stop_requested=early_stop_requested,
        )
        return validate_ab_experiment(self.spec, observation)


__all__ = [
    "AbExperimentConfigError",
    "AbExperimentObservation",
    "AbExperimentSpec",
    "AbExperimentVerdict",
    "AbVerdictStatus",
    "CapiChannel",
    "CapiDedupDecision",
    "CapiDedupStatus",
    "CapiDeduplicator",
    "CapiDeduplicatorProtocol",
    "CapiEventEnvelope",
    "CapiPayloadConflictError",
    "CapiValidationError",
    "ExperimentVariant",
    "GrowthExperimentConsumer",
    "GrowthExperimentError",
    "SampleSizeCalculation",
    "compute_deterministic_event_id",
    "required_sample_size_per_variant",
    "validate_ab_experiment",
]
