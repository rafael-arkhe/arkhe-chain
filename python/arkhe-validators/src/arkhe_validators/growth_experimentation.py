"""Contratos de deduplicação CAPI (`event_id` determinístico) e validação A/B.

Escopo restrito a `M-S15`–`M-S17`:
- `M-S15`: envelope CAPI com `event_id` determinístico e deduplicação idempotente entre canais
  (`browser_pixel` e `server_capi`), falhando fechado em caso de conflito de payload.
- `M-S16`: cálculo de tamanho amostral mínimo por variante `n` incluindo explicitamente `z_beta`.
- `M-S17`: validação de experimento A/B em horizonte fixo sem *peeking*.

Gates de ICP/PMF e UTM ficam explicitamente fora deste módulo (PR subsequente).
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Literal, Protocol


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
        raise NotImplementedError("Implementação será entregue no commit 2.")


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


def compute_deterministic_event_id(
    *,
    event_name: str,
    subject_id: str,
    transaction_id: str,
    event_time_s: int,
) -> str:
    """Deriva um `event_id` CAPI determinístico via SHA-256 com separação de domínio."""
    raise NotImplementedError("Implementação será entregue no commit 2.")


def required_sample_size_per_variant(spec: AbExperimentSpec) -> SampleSizeCalculation:
    """Calcula o tamanho amostral mínimo `n` por variante incluindo `z_alpha/2` e `z_beta`."""
    raise NotImplementedError("Implementação será entregue no commit 2.")


def validate_ab_experiment(
    spec: AbExperimentSpec,
    observation: AbExperimentObservation,
) -> AbExperimentVerdict:
    """Valida horizonte fixo sem *peeking* e tamanho amostral mínimo `n` com `z_beta`."""
    raise NotImplementedError("Implementação será entregue no commit 2.")


class CapiDeduplicator:
    """Deduplicador CAPI determinístico *fail-closed* por `event_id`."""

    @property
    def unique_count(self) -> int:
        raise NotImplementedError("Implementação será entregue no commit 2.")

    @property
    def duplicates_dropped(self) -> int:
        raise NotImplementedError("Implementação será entregue no commit 2.")

    def ingest(self, envelope: CapiEventEnvelope) -> CapiDedupDecision:
        raise NotImplementedError("Implementação será entregue no commit 2.")


class GrowthExperimentConsumer:
    """Consumidor de growth/experimentação que integra deduplicação CAPI e validação A/B."""

    def __init__(self, spec: AbExperimentSpec) -> None:
        raise NotImplementedError("Implementação será entregue no commit 2.")

    def record_capi_conversion(self, envelope: CapiEventEnvelope) -> CapiDedupDecision:
        raise NotImplementedError("Implementação será entregue no commit 2.")

    def evaluate(
        self,
        *,
        elapsed_days: int,
        control_exposures: int,
        treatment_exposures: int,
        interim_peeks_performed: int = 0,
        early_stop_requested: bool = False,
    ) -> AbExperimentVerdict:
        raise NotImplementedError("Implementação será entregue no commit 2.")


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
