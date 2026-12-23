"""Contratos e portões fail-closed de Growth, Descoberta e CRO (F1, F4, F7, F8).

Ancora os invariantes `M-S1`–`M-S4`, `M-S15`–`M-S18` e `M-S26`–`M-S28`:
- `M-S15` (F4): CAPI deduplicado por `event_id` determinístico + janela browser/server;
- `M-S16`, `M-S17` (F7): experimento A/B com `z_alpha` ($z_{\\alpha/2}$), `z_beta` ($z_\\beta$)
  e tamanho amostral `fixed_horizon_n` pré-exigido, bloqueando peeking/parada antecipada;
- `M-S1`–`M-S4`, `M-S18` (F1): portão ICP/PMF/PLG-SLG que bloqueia declaração de PMF
  quando churn mensal >= 0,5%/mês (ou anual >= 6%/ano) e exige movimento GTM (`PLG` ou `SLG`);
- `M-S26`–`M-S28` (F8): sanitização de PII em UTMs, URLs e metadados de atribuição.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from enum import Enum
from types import MappingProxyType
from typing import Any

GROWTH_CRO_GATES_SCHEMA_VERSION = "arkhe.growth-cro-gates.v1"
CAPI_EVENT_ID_DOMAIN = "ARKHE:CAPI:EVENT_ID:v1"
DEFAULT_CAPI_DEDUP_WINDOW_SECONDS = 172_800  # 48 horas (janela padrão browser/server)

MAX_PMF_MONTHLY_CHURN_RATE = Decimal("0.005")  # 0,5% ao mês (bloqueia >= 0,5%)
MAX_PMF_ANNUAL_CHURN_RATE = Decimal("0.06")  # 6,0% ao ano (bloqueia >= 6,0%)
DEFAULT_MIN_ICP_EVIDENCE_COUNT = 5

CANONICAL_UTM_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "utm_source",
        "utm_medium",
        "utm_campaign",
        "utm_term",
        "utm_content",
        "utm_id",
        "ref",
        "landing_path",
    }
)


class GrowthCroGateError(ValueError):
    """Erro fail-closed em contratos ou portões de Growth, Descoberta e CRO."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "growth_cro_gate_violation",
        invariant: str = "M-S0",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class CapiSourceChannel(str, Enum):
    """Canal emissor do evento CAPI para deduplicação browser/server (`M-S15`)."""

    BROWSER = "browser"
    SERVER = "server"


class CapiDedupStatus(str, Enum):
    """Status fail-closed de ingestão e deduplicação CAPI (`M-S15`)."""

    ACCEPTED_PRIMARY = "ACCEPTED_PRIMARY"
    DEDUPLICATED_WITHIN_WINDOW = "DEDUPLICATED_WITHIN_WINDOW"
    REJECTED_NON_DETERMINISTIC_EVENT_ID = "REJECTED_NON_DETERMINISTIC_EVENT_ID"
    REJECTED_OUTSIDE_DEDUP_WINDOW = "REJECTED_OUTSIDE_DEDUP_WINDOW"
    REJECTED_PII_IN_PAYLOAD = "REJECTED_PII_IN_PAYLOAD"


class AbGateStatus(str, Enum):
    """Status fail-closed de avaliação A/B Fixed Horizon (`M-S16`, `M-S17`)."""

    APPROVED_FIXED_HORIZON = "APPROVED_FIXED_HORIZON"
    REJECTED_INVALID_SPEC = "REJECTED_INVALID_SPEC"
    REJECTED_UNDERPOWERED_SAMPLE_SIZE = "REJECTED_UNDERPOWERED_SAMPLE_SIZE"
    REJECTED_PEEKING_OR_EARLY_STOP = "REJECTED_PEEKING_OR_EARLY_STOP"
    REJECTED_HORIZON_NOT_REACHED = "REJECTED_HORIZON_NOT_REACHED"


class GtmMotion(str, Enum):
    """Movimento go-to-market obrigatório (`M-S18`): PLG ou SLG."""

    PLG = "PLG"
    SLG = "SLG"


class PmfGateStatus(str, Enum):
    """Status fail-closed do portão ICP/PMF/PLG-SLG (`M-S1`–`M-S4`, `M-S18`)."""

    APPROVED_PMF_GATE = "APPROVED_PMF_GATE"
    REJECTED_MISSING_ICP_DECLARATION = "REJECTED_MISSING_ICP_DECLARATION"
    REJECTED_INSUFFICIENT_DISCOVERY_EVIDENCE = "REJECTED_INSUFFICIENT_DISCOVERY_EVIDENCE"
    REJECTED_MISSING_GTM_MOTION = "REJECTED_MISSING_GTM_MOTION"
    REJECTED_CHURN_ABOVE_PMF_THRESHOLD = "REJECTED_CHURN_ABOVE_PMF_THRESHOLD"
    REJECTED_INCONSISTENT_CHURN_METRICS = "REJECTED_INCONSISTENT_CHURN_METRICS"
    REJECTED_INVALID_COHORT = "REJECTED_INVALID_COHORT"


@dataclass(frozen=True)
class CapiEventEnvelope:
    """Envelope canônico de evento CAPI com `event_id` determinístico (`M-S15`)."""

    event_name: str
    source_channel: CapiSourceChannel
    event_time_utc: int
    session_or_transaction_key: str
    event_id: str
    dedup_window_seconds: int = DEFAULT_CAPI_DEDUP_WINDOW_SECONDS
    payload_metadata: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))

    @staticmethod
    def compute_deterministic_event_id(
        event_name: str,
        session_or_transaction_key: str,
        *,
        domain: str = CAPI_EVENT_ID_DOMAIN,
    ) -> str:
        """Calcula o `event_id` SHA-256 determinístico compartilhado por browser e server."""
        raise NotImplementedError("Implementado no commit de implementação dos portões.")


@dataclass(frozen=True)
class CapiDedupVerdict:
    """Veredito fail-closed da ingestão CAPI deduplicada (`M-S15`)."""

    accepted: bool
    deduplicated: bool
    status: CapiDedupStatus
    event_id: str
    source_channel: CapiSourceChannel
    unique_event_count: int
    reason: str
    invariant: str = "M-S15"


@dataclass(frozen=True)
class AbExperimentSpec:
    """Especificação pré-registrada de teste A/B Fixed Horizon (`M-S16`, `M-S17`)."""

    experiment_id: str
    baseline_rate: Decimal
    minimum_detectable_effect: Decimal
    z_alpha: Decimal
    z_beta: Decimal
    fixed_horizon_n: int
    allow_peeking: bool = False


@dataclass(frozen=True)
class AbExperimentObservation:
    """Observação consolidada de um experimento A/B submetida ao portão (`M-S16`, `M-S17`)."""

    experiment_id: str
    control_n: int
    treatment_n: int
    control_conversions: int
    treatment_conversions: int
    interim_look_count: int = 0
    early_stop_requested: bool = False


@dataclass(frozen=True)
class AbGateVerdict:
    """Veredito fail-closed do portão A/B Fixed Horizon (`M-S16`, `M-S17`)."""

    passed: bool
    status: AbGateStatus
    experiment_id: str
    required_n_per_variant: int
    declared_fixed_horizon_n: int
    observed_control_n: int
    observed_treatment_n: int
    z_statistic: Decimal | None
    reason: str
    violated_invariants: tuple[str, ...] = ()


@dataclass(frozen=True)
class PmfGateEvidence:
    """Evidência estruturada para avaliação dos portões ICP/PMF/PLG-SLG (`M-S1`–`M-S4`, `M-S18`)."""

    icp_segment_id: str
    icp_pain_evidence_count: int
    gtm_motion: GtmMotion | None
    monthly_churn_rate: Decimal
    annual_churn_rate: Decimal
    active_cohort_months: int
    cohort_customer_count: int
    pmf_claimed: bool = True


@dataclass(frozen=True)
class PmfGateVerdict:
    """Veredito fail-closed do portão ICP/PMF/PLG-SLG (`M-S1`–`M-S4`, `M-S18`)."""

    passed: bool
    pmf_allowed: bool
    status: PmfGateStatus
    icp_segment_id: str
    gtm_motion: GtmMotion | None
    monthly_churn_rate: Decimal
    annual_churn_rate: Decimal
    reason: str
    violated_invariants: tuple[str, ...] = ()


@dataclass(frozen=True)
class UtmSanitizationResult:
    """Resultado determinístico da sanitização de PII em UTMs/URLs (`M-S26`–`M-S28`)."""

    sanitized_params: Mapping[str, str]
    stripped_keys: tuple[str, ...]
    pii_detected: bool
    findings: tuple[str, ...]
    sanitized_url: str | None = None
    violated_invariants: tuple[str, ...] = ()


class UtmAttributionSanitizer:
    """Sanitizador fail-closed de PII em UTMs e eventos de atribuição (`M-S26`–`M-S28`)."""

    def __init__(
        self,
        *,
        allowed_keys: frozenset[str] = CANONICAL_UTM_ALLOWED_KEYS,
    ) -> None:
        self.allowed_keys = allowed_keys

    def sanitize_params(self, params: Mapping[str, Any]) -> UtmSanitizationResult:
        """Remove chaves e valores contaminados por PII preservando UTMs limpos."""
        raise NotImplementedError("Implementado no commit de implementação dos portões.")

    def sanitize_url(self, url: str) -> UtmSanitizationResult:
        """Sanitiza query string e fragmento de uma URL removendo qualquer PII."""
        raise NotImplementedError("Implementado no commit de implementação dos portões.")

    def assert_no_pii(self, params: Mapping[str, Any]) -> None:
        """Falha de forma fechada (`GrowthCroGateError`) se houver PII em `params`."""
        raise NotImplementedError("Implementado no commit de implementação dos portões.")


def compute_fixed_horizon_sample_size(
    baseline_rate: Decimal | float | int | str,
    minimum_detectable_effect: Decimal | float | int | str,
    z_alpha: Decimal | float | int | str,
    z_beta: Decimal | float | int | str,
) -> int:
    """Calcula `n` mínimo por variante usando $z_{\\alpha/2}$ e $z_\\beta$ (`M-S16`)."""
    raise NotImplementedError("Implementado no commit de implementação dos portões.")


class CapiDeduplicationGate:
    """Portão fail-closed de deduplicação CAPI browser/server (`M-S15`)."""

    def __init__(
        self,
        *,
        sanitizer: UtmAttributionSanitizer | None = None,
    ) -> None:
        self._sanitizer = sanitizer or UtmAttributionSanitizer()

    @property
    def unique_event_count(self) -> int:
        """Quantidade de eventos únicos contabilizados após deduplicação."""
        raise NotImplementedError("Implementado no commit de implementação dos portões.")

    def ingest(self, envelope: CapiEventEnvelope) -> CapiDedupVerdict:
        """Valida `event_id` determinístico, PII e janela de deduplicação browser/server."""
        raise NotImplementedError("Implementado no commit de implementação dos portões.")


class AbExperimentGate:
    """Portão fail-closed para experimentos A/B com $z_\\beta$ e Fixed Horizon (`M-S16`, `M-S17`)."""

    def evaluate(
        self,
        spec: AbExperimentSpec,
        observation: AbExperimentObservation,
    ) -> AbGateVerdict:
        """Valida dimensionamento prévio com $z_\\beta$ e bloqueia peeking/parada antecipada."""
        raise NotImplementedError("Implementado no commit de implementação dos portões.")


class PmfDiscoveryGate:
    """Portão fail-closed de ICP, Descoberta, PMF e PLG/SLG (`M-S1`–`M-S4`, `M-S18`)."""

    def __init__(
        self,
        *,
        min_icp_evidence_count: int = DEFAULT_MIN_ICP_EVIDENCE_COUNT,
        max_monthly_churn_rate: Decimal = MAX_PMF_MONTHLY_CHURN_RATE,
        max_annual_churn_rate: Decimal = MAX_PMF_ANNUAL_CHURN_RATE,
    ) -> None:
        self.min_icp_evidence_count = min_icp_evidence_count
        self.max_monthly_churn_rate = max_monthly_churn_rate
        self.max_annual_churn_rate = max_annual_churn_rate

    def evaluate(self, evidence: PmfGateEvidence) -> PmfGateVerdict:
        """Avalia evidências de ICP, movimento GTM e limiares de churn para PMF."""
        raise NotImplementedError("Implementado no commit de implementação dos portões.")


__all__ = [
    "CANONICAL_UTM_ALLOWED_KEYS",
    "CAPI_EVENT_ID_DOMAIN",
    "DEFAULT_CAPI_DEDUP_WINDOW_SECONDS",
    "DEFAULT_MIN_ICP_EVIDENCE_COUNT",
    "GROWTH_CRO_GATES_SCHEMA_VERSION",
    "MAX_PMF_ANNUAL_CHURN_RATE",
    "MAX_PMF_MONTHLY_CHURN_RATE",
    "AbExperimentGate",
    "AbExperimentObservation",
    "AbExperimentSpec",
    "AbGateStatus",
    "AbGateVerdict",
    "CapiDedupStatus",
    "CapiDedupVerdict",
    "CapiDeduplicationGate",
    "CapiEventEnvelope",
    "CapiSourceChannel",
    "GrowthCroGateError",
    "GtmMotion",
    "PmfDiscoveryGate",
    "PmfGateEvidence",
    "PmfGateStatus",
    "PmfGateVerdict",
    "UtmAttributionSanitizer",
    "UtmSanitizationResult",
    "compute_fixed_horizon_sample_size",
]
