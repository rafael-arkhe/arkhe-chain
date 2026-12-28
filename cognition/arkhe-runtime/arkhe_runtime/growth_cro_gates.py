"""Contratos e portões fail-closed de Growth, Descoberta e CRO (F1, F4, F7, F8).

Ancora o catálogo canônico `RevenueGateId` (`S-G1`–`S-G15`) e os invariantes
`M-S1`–`M-S10`, `M-S15`–`M-S18` e `M-S26`–`M-S28`:
- `M-S1`–`M-S4`, `M-S18` (F1): portão ICP/PMF/PLG-SLG que bloqueia declaração de PMF
  quando churn mensal >= 0,5%/mês (ou anual >= 6%/ano) e exige movimento GTM (`PLG` ou `SLG`);
- `M-S5`, `M-S6` (F1): critério objetivo de kill/pivot de MVP e qualificação primária de ICP;
- `M-S7`, `M-S8` (F7): declaração explícita de movimento GTM (`PLG`/`SLG`) e critérios de escala;
- `M-S9`, `M-S10` (F8): instrumentação versionada com schema imutável e bloqueio de drift;
- `M-S15` (F4): CAPI deduplicado por `event_id` determinístico + janela browser/server;
- `M-S16`, `M-S17` (F7): experimento A/B com `z_alpha` ($z_{\\alpha/2}$), `z_beta` ($z_\\beta$)
  e tamanho amostral `fixed_horizon_n` pré-exigido, bloqueando peeking/parada antecipada;
- `M-S26`–`M-S28` (F8): sanitização de PII em UTMs, URLs e metadados de atribuição.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from decimal import ROUND_CEILING, Decimal, InvalidOperation, localcontext
from enum import Enum
from statistics import NormalDist
from types import MappingProxyType
from typing import Any
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit

GROWTH_CRO_GATES_SCHEMA_VERSION = "arkhe.growth-cro-gates.v1"
CAPI_EVENT_ID_DOMAIN = "ARKHE:CAPI:EVENT_ID:v1"
DEFAULT_CAPI_DEDUP_WINDOW_SECONDS = 172_800  # 48 horas (janela padrão browser/server)

MAX_PMF_MONTHLY_CHURN_RATE = Decimal("0.005")  # 0,5% ao mês (bloqueia >= 0,5%)
MAX_PMF_ANNUAL_CHURN_RATE = Decimal("0.06")  # 6,0% ao ano (bloqueia >= 6,0%)
DEFAULT_MIN_ICP_EVIDENCE_COUNT = 5
_CHURN_CONSISTENCY_TOLERANCE = Decimal("0.001")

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

_FORBIDDEN_PII_NORMALIZED_KEYS: frozenset[str] = frozenset(
    {
        "email",
        "mail",
        "useremail",
        "leademail",
        "customeremail",
        "cpf",
        "cnpj",
        "rg",
        "phone",
        "telefone",
        "tel",
        "cel",
        "celular",
        "whatsapp",
        "mobile",
        "name",
        "nome",
        "fullname",
        "firstname",
        "lastname",
        "sobrenome",
        "address",
        "endereco",
        "cep",
        "ssn",
        "passport",
        "creditcard",
        "cardnumber",
        "ip",
        "ipaddress",
    }
)

_PII_VALUE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "email",
        re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"),
    ),
    (
        "cpf",
        re.compile(r"(?<!\d)\d{3}\.\d{3}\.\d{3}-\d{2}(?!\d)|(?<!\d)\d{11}(?!\d)"),
    ),
    (
        "cnpj",
        re.compile(r"(?<!\d)\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}(?!\d)|(?<!\d)\d{14}(?!\d)"),
    ),
    (
        "phone",
        re.compile(
            r"(?<!\w)\+\d{1,3}[\s.-]?\(?\d{2,3}\)?[\s.-]?\d{4,5}[\s.-]?\d{4}(?!\d)"
            r"|(?<!\d)\(\d{2,3}\)\s?\d{4,5}-\d{4}(?!\d)"
            r"|(?<!\d)\d{2}[\s.-]\d{4,5}-\d{4}(?!\d)"
        ),
    ),
    (
        "ipv4",
        re.compile(
            r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)"
        ),
    ),
    (
        "credit_card",
        re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),
    ),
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


def _to_finite_decimal(value: Any, field_name: str, *, invariant: str) -> Decimal:
    """Converte número para `Decimal` finito, rejeitando `bool`, `NaN` e `Inf`."""
    if isinstance(value, bool) or not isinstance(value, (Decimal, int, float, str)):
        raise GrowthCroGateError(
            f"Campo '{field_name}' exige valor numérico finito; recebido {type(value).__name__}.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except InvalidOperation as exc:
        raise GrowthCroGateError(
            f"Campo '{field_name}' não pôde ser convertido para Decimal: {value!r}.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        ) from exc
    if not dec.is_finite():
        raise GrowthCroGateError(
            f"Campo '{field_name}' deve ser finito (NaN/Inf proibido): {value!r}.",
            reason=f"non_finite_{field_name}",
            invariant=invariant,
        )
    return dec


def _require_non_empty_str(value: Any, field_name: str, *, invariant: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GrowthCroGateError(
            f"Campo obrigatório '{field_name}' ausente ou vazio.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value.strip()


def _require_int(value: Any, field_name: str, *, min_value: int, invariant: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise GrowthCroGateError(
            f"Campo '{field_name}' deve ser inteiro >= {min_value}; recebido {value!r}.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        )
    return value


def _normalize_key_for_pii(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.strip().lower())


def _iterative_unquote(raw: str, *, max_rounds: int = 3) -> str:
    current = raw
    for _ in range(max_rounds):
        decoded = unquote_plus(current)
        if decoded == current:
            break
        current = decoded
    return current


def _detect_pii_in_text(text: str) -> tuple[str, ...]:
    """Detecta categorias de PII no texto bruto e decodificado (percent-encoding)."""
    candidates = (text, _iterative_unquote(text))
    hits: list[str] = []
    for label, pattern in _PII_VALUE_PATTERNS:
        for candidate in candidates:
            match = pattern.search(candidate)
            if match is None:
                continue
            if label == "credit_card":
                digits_only = re.sub(r"\D", "", match.group(0))
                if not (13 <= len(digits_only) <= 19):
                    continue
            if label not in hits:
                hits.append(label)
            break
    return tuple(hits)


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

    def __post_init__(self) -> None:
        cleaned_name = _require_non_empty_str(self.event_name, "event_name", invariant="M-S15")
        if not isinstance(self.source_channel, CapiSourceChannel):
            raise GrowthCroGateError(
                f"Canal CAPI inválido: {self.source_channel!r}.",
                reason="invalid_source_channel",
                invariant="M-S15",
            )
        _require_int(self.event_time_utc, "event_time_utc", min_value=1, invariant="M-S15")
        cleaned_key = _require_non_empty_str(
            self.session_or_transaction_key,
            "session_or_transaction_key",
            invariant="M-S15",
        )
        if not isinstance(self.event_id, str):
            raise GrowthCroGateError(
                "Campo 'event_id' deve ser string.",
                reason="invalid_event_id",
                invariant="M-S15",
            )
        _require_int(
            self.dedup_window_seconds,
            "dedup_window_seconds",
            min_value=1,
            invariant="M-S15",
        )
        if not isinstance(self.payload_metadata, Mapping):
            raise GrowthCroGateError(
                "Campo 'payload_metadata' deve ser um mapeamento.",
                reason="invalid_payload_metadata",
                invariant="M-S15",
            )
        normalized_meta: dict[str, str] = {}
        for k, v in self.payload_metadata.items():
            if not isinstance(k, str) or not isinstance(v, str):
                raise GrowthCroGateError(
                    "Metadados CAPI aceitam apenas pares string -> string.",
                    reason="invalid_payload_metadata_entry",
                    invariant="M-S15",
                )
            normalized_meta[k] = v

        object.__setattr__(self, "event_name", cleaned_name)
        object.__setattr__(self, "session_or_transaction_key", cleaned_key)
        object.__setattr__(self, "event_id", self.event_id.strip().lower())
        object.__setattr__(self, "payload_metadata", MappingProxyType(normalized_meta))

    @staticmethod
    def compute_deterministic_event_id(
        event_name: str,
        session_or_transaction_key: str,
        *,
        domain: str = CAPI_EVENT_ID_DOMAIN,
    ) -> str:
        """Calcula o `event_id` SHA-256 determinístico compartilhado por browser e server."""
        clean_domain = _require_non_empty_str(domain, "domain", invariant="M-S15")
        clean_name = _require_non_empty_str(event_name, "event_name", invariant="M-S15").lower()
        clean_key = _require_non_empty_str(
            session_or_transaction_key,
            "session_or_transaction_key",
            invariant="M-S15",
        )
        canonical = f"{clean_domain}\x00{clean_name}\x00{clean_key}".encode()
        return hashlib.sha256(canonical).hexdigest()

    @classmethod
    def from_canonical(
        cls,
        *,
        event_name: str,
        source_channel: CapiSourceChannel,
        event_time_utc: int,
        session_or_transaction_key: str,
        dedup_window_seconds: int = DEFAULT_CAPI_DEDUP_WINDOW_SECONDS,
        payload_metadata: Mapping[str, str] | None = None,
    ) -> CapiEventEnvelope:
        """Constrói um envelope CAPI já vinculado ao `event_id` determinístico canônico."""
        event_id = cls.compute_deterministic_event_id(event_name, session_or_transaction_key)
        return cls(
            event_name=event_name,
            source_channel=source_channel,
            event_time_utc=event_time_utc,
            session_or_transaction_key=session_or_transaction_key,
            event_id=event_id,
            dedup_window_seconds=dedup_window_seconds,
            payload_metadata=payload_metadata or {},
        )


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

    def __post_init__(self) -> None:
        cleaned_id = _require_non_empty_str(self.experiment_id, "experiment_id", invariant="M-S16")
        baseline = _to_finite_decimal(self.baseline_rate, "baseline_rate", invariant="M-S16")
        mde = _to_finite_decimal(
            self.minimum_detectable_effect,
            "minimum_detectable_effect",
            invariant="M-S16",
        )
        z_a = _to_finite_decimal(self.z_alpha, "z_alpha", invariant="M-S16")
        z_b = _to_finite_decimal(self.z_beta, "z_beta", invariant="M-S16")
        horizon_n = _require_int(
            self.fixed_horizon_n,
            "fixed_horizon_n",
            min_value=0,
            invariant="M-S16",
        )
        if not isinstance(self.allow_peeking, bool):
            raise GrowthCroGateError(
                "Campo 'allow_peeking' deve ser booleano explícito.",
                reason="invalid_allow_peeking",
                invariant="M-S17",
            )
        object.__setattr__(self, "experiment_id", cleaned_id)
        object.__setattr__(self, "baseline_rate", baseline)
        object.__setattr__(self, "minimum_detectable_effect", mde)
        object.__setattr__(self, "z_alpha", z_a)
        object.__setattr__(self, "z_beta", z_b)
        object.__setattr__(self, "fixed_horizon_n", horizon_n)

    @classmethod
    def from_alpha_power(
        cls,
        *,
        experiment_id: str,
        baseline_rate: Decimal | float | int | str,
        minimum_detectable_effect: Decimal | float | int | str,
        alpha: Decimal | float | int | str = Decimal("0.05"),
        power: Decimal | float | int | str = Decimal("0.80"),
        fixed_horizon_n: int | None = None,
        allow_peeking: bool = False,
    ) -> AbExperimentSpec:
        """Constrói `AbExperimentSpec` derivando `z_alpha` e `z_beta` a partir de `alpha`/`power`."""
        z_alpha, z_beta = compute_z_scores_from_alpha_power(alpha=alpha, power=power)
        required_n = compute_fixed_horizon_sample_size(
            baseline_rate=baseline_rate,
            minimum_detectable_effect=minimum_detectable_effect,
            z_alpha=z_alpha,
            z_beta=z_beta,
        )
        horizon = required_n if fixed_horizon_n is None else fixed_horizon_n
        return cls(
            experiment_id=experiment_id,
            baseline_rate=_to_finite_decimal(baseline_rate, "baseline_rate", invariant="M-S16"),
            minimum_detectable_effect=_to_finite_decimal(
                minimum_detectable_effect,
                "minimum_detectable_effect",
                invariant="M-S16",
            ),
            z_alpha=z_alpha,
            z_beta=z_beta,
            fixed_horizon_n=horizon,
            allow_peeking=allow_peeking,
        )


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

    def __post_init__(self) -> None:
        cleaned_id = _require_non_empty_str(self.experiment_id, "experiment_id", invariant="M-S16")
        _require_int(self.control_n, "control_n", min_value=0, invariant="M-S17")
        _require_int(self.treatment_n, "treatment_n", min_value=0, invariant="M-S17")
        _require_int(
            self.control_conversions, "control_conversions", min_value=0, invariant="M-S17"
        )
        _require_int(
            self.treatment_conversions,
            "treatment_conversions",
            min_value=0,
            invariant="M-S17",
        )
        _require_int(self.interim_look_count, "interim_look_count", min_value=0, invariant="M-S17")
        if not isinstance(self.early_stop_requested, bool):
            raise GrowthCroGateError(
                "Campo 'early_stop_requested' deve ser booleano explícito.",
                reason="invalid_early_stop_requested",
                invariant="M-S17",
            )
        object.__setattr__(self, "experiment_id", cleaned_id)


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

    def __post_init__(self) -> None:
        if not isinstance(self.icp_segment_id, str):
            raise GrowthCroGateError(
                "Campo 'icp_segment_id' deve ser string.",
                reason="invalid_icp_segment_id",
                invariant="M-S1",
            )
        _require_int(
            self.icp_pain_evidence_count,
            "icp_pain_evidence_count",
            min_value=0,
            invariant="M-S2",
        )
        monthly = _to_finite_decimal(
            self.monthly_churn_rate,
            "monthly_churn_rate",
            invariant="M-S3",
        )
        annual = _to_finite_decimal(
            self.annual_churn_rate,
            "annual_churn_rate",
            invariant="M-S4",
        )
        _require_int(
            self.active_cohort_months,
            "active_cohort_months",
            min_value=0,
            invariant="M-S3",
        )
        _require_int(
            self.cohort_customer_count,
            "cohort_customer_count",
            min_value=0,
            invariant="M-S3",
        )
        if not isinstance(self.pmf_claimed, bool):
            raise GrowthCroGateError(
                "Campo 'pmf_claimed' deve ser booleano explícito.",
                reason="invalid_pmf_claimed",
                invariant="M-S4",
            )
        object.__setattr__(self, "icp_segment_id", self.icp_segment_id.strip())
        object.__setattr__(self, "monthly_churn_rate", monthly)
        object.__setattr__(self, "annual_churn_rate", annual)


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
        self.allowed_keys = frozenset(k.strip().lower() for k in allowed_keys if k.strip())

    def sanitize_params(self, params: Mapping[str, Any]) -> UtmSanitizationResult:
        """Remove chaves e valores contaminados por PII preservando UTMs limpos."""
        if not isinstance(params, Mapping):
            raise GrowthCroGateError(
                "Parâmetros de atribuição devem ser um mapeamento.",
                reason="invalid_attribution_params",
                invariant="M-S26",
            )
        sanitized: dict[str, str] = {}
        stripped_keys: list[str] = []
        findings: list[str] = []
        violated: list[str] = []
        pii_detected = False

        for raw_key, raw_value in params.items():
            key_str = str(raw_key).strip()
            key_lower = key_str.lower()
            normalized_key = _normalize_key_for_pii(key_str)
            val_str = "" if raw_value is None else str(raw_value).strip()

            if normalized_key in _FORBIDDEN_PII_NORMALIZED_KEYS:
                pii_detected = True
                stripped_keys.append(key_str)
                findings.append(f"chave_pii_removida:{key_lower}")
                if "M-S26" not in violated:
                    violated.append("M-S26")
                continue

            value_pii = _detect_pii_in_text(val_str)
            if value_pii:
                pii_detected = True
                stripped_keys.append(key_str)
                findings.append(f"valor_pii_removido:{key_lower}:{','.join(value_pii)}")
                if "M-S27" not in violated:
                    violated.append("M-S27")
                continue

            if key_lower not in self.allowed_keys:
                stripped_keys.append(key_str)
                findings.append(f"chave_nao_permitida_removida:{key_lower}")
                if "M-S28" not in violated:
                    violated.append("M-S28")
                continue

            sanitized[key_lower] = val_str

        return UtmSanitizationResult(
            sanitized_params=MappingProxyType(sanitized),
            stripped_keys=tuple(stripped_keys),
            pii_detected=pii_detected,
            findings=tuple(findings),
            sanitized_url=None,
            violated_invariants=tuple(violated),
        )

    def sanitize_url(self, url: str) -> UtmSanitizationResult:
        """Sanitiza query string e fragmento de uma URL removendo qualquer PII."""
        clean_url = _require_non_empty_str(url, "url", invariant="M-S28")
        parsed = urlsplit(clean_url)
        query_pairs = parse_qsl(parsed.query, keep_blank_values=True)
        params_dict: dict[str, str] = {}
        for k, v in query_pairs:
            params_dict[k] = v

        base_result = self.sanitize_params(params_dict)
        findings = list(base_result.findings)
        violated = list(base_result.violated_invariants)
        stripped_keys = list(base_result.stripped_keys)
        pii_detected = base_result.pii_detected

        fragment = parsed.fragment
        if fragment:
            frag_pii = _detect_pii_in_text(fragment)
            frag_keys_have_pii = any(
                _normalize_key_for_pii(k) in _FORBIDDEN_PII_NORMALIZED_KEYS
                for k, _ in parse_qsl(fragment, keep_blank_values=True)
            )
            if frag_pii or frag_keys_have_pii:
                pii_detected = True
                stripped_keys.append("#fragment")
                findings.append(
                    f"fragmento_pii_removido:{','.join(frag_pii) if frag_pii else 'key'}"
                )
                if "M-S28" not in violated:
                    violated.append("M-S28")
                fragment = ""

        rebuilt_query = urlencode(sorted(base_result.sanitized_params.items()))
        rebuilt_url = urlunsplit(
            (parsed.scheme, parsed.netloc, parsed.path, rebuilt_query, fragment)
        )

        return UtmSanitizationResult(
            sanitized_params=base_result.sanitized_params,
            stripped_keys=tuple(stripped_keys),
            pii_detected=pii_detected,
            findings=tuple(findings),
            sanitized_url=rebuilt_url,
            violated_invariants=tuple(violated),
        )

    def assert_no_pii(self, params: Mapping[str, Any]) -> None:
        """Falha de forma fechada (`GrowthCroGateError`) se houver PII em `params`."""
        result = self.sanitize_params(params)
        if result.pii_detected:
            raise GrowthCroGateError(
                f"PII detectada em parâmetros de atribuição/UTM: {', '.join(result.findings)}.",
                reason="pii_detected_in_attribution",
                invariant=result.violated_invariants[0] if result.violated_invariants else "M-S26",
            )


def compute_z_scores_from_alpha_power(
    *,
    alpha: Decimal | float | int | str = Decimal("0.05"),
    power: Decimal | float | int | str = Decimal("0.80"),
) -> tuple[Decimal, Decimal]:
    """Deriva `(z_alpha/2, z_beta)` a partir de `alpha` e `power`, rejeitando `power <= 0.5` (`M-S16`)."""
    alpha_dec = _to_finite_decimal(alpha, "alpha", invariant="M-S16")
    power_dec = _to_finite_decimal(power, "power", invariant="M-S16")
    if not (Decimal(0) < alpha_dec < Decimal(1)):
        raise GrowthCroGateError(
            f"alpha deve estar em (0, 1); recebido {alpha_dec}.",
            reason="invalid_alpha",
            invariant="M-S16",
        )
    if not (Decimal("0.5") < power_dec < Decimal(1)):
        raise GrowthCroGateError(
            f"power deve estar em (0.5, 1) para garantir z_beta > 0; recebido {power_dec}.",
            reason="invalid_power",
            invariant="M-S16",
        )
    std_norm = NormalDist(mu=0.0, sigma=1.0)
    z_alpha = Decimal(str(std_norm.inv_cdf(1.0 - float(alpha_dec) / 2.0)))
    z_beta = Decimal(str(std_norm.inv_cdf(float(power_dec))))
    return (z_alpha, z_beta)


def compute_fixed_horizon_sample_size(
    baseline_rate: Decimal | float | int | str,
    minimum_detectable_effect: Decimal | float | int | str,
    z_alpha: Decimal | float | int | str,
    z_beta: Decimal | float | int | str,
) -> int:
    """Calcula `n` mínimo por variante usando $z_{\\alpha/2}$ e $z_\\beta$ (`M-S16`).

    Fórmula canônica para teste bilateral de duas proporções (Fixed Horizon):
        n = ceil( (z_alpha * sqrt(2 * p_bar * (1 - p_bar))
                   + z_beta * sqrt(p1 * (1 - p1) + p2 * (1 - p2)))^2 / mde^2 )
    """
    p1 = _to_finite_decimal(baseline_rate, "baseline_rate", invariant="M-S16")
    mde = _to_finite_decimal(
        minimum_detectable_effect,
        "minimum_detectable_effect",
        invariant="M-S16",
    )
    z_a = _to_finite_decimal(z_alpha, "z_alpha", invariant="M-S16")
    z_b = _to_finite_decimal(z_beta, "z_beta", invariant="M-S16")

    if not (Decimal(0) < p1 < Decimal(1)):
        raise GrowthCroGateError(
            f"baseline_rate deve estar em (0, 1); recebido {p1}.",
            reason="invalid_baseline_rate",
            invariant="M-S16",
        )
    if mde <= Decimal(0):
        raise GrowthCroGateError(
            f"minimum_detectable_effect deve ser > 0; recebido {mde}.",
            reason="invalid_mde",
            invariant="M-S16",
        )
    p2 = p1 + mde
    if not (Decimal(0) < p2 < Decimal(1)):
        raise GrowthCroGateError(
            f"baseline_rate + minimum_detectable_effect deve estar em (0, 1); obtido {p2}.",
            reason="invalid_target_rate",
            invariant="M-S16",
        )
    if z_a <= Decimal(0):
        raise GrowthCroGateError(
            f"z_alpha deve ser estritamente positivo; recebido {z_a}.",
            reason="invalid_z_alpha",
            invariant="M-S16",
        )
    if z_b <= Decimal(0):
        raise GrowthCroGateError(
            f"z_beta (poder estatístico) é obrigatório e deve ser > 0; recebido {z_b}.",
            reason="missing_or_invalid_z_beta",
            invariant="M-S16",
        )

    with localcontext() as ctx:
        ctx.prec = 34
        one = Decimal(1)
        two = Decimal(2)
        p_bar = (p1 + p2) / two
        pooled_sd = (two * p_bar * (one - p_bar)).sqrt()
        unpooled_sd = (p1 * (one - p1) + p2 * (one - p2)).sqrt()
        numerator = (z_a * pooled_sd + z_b * unpooled_sd) ** 2
        n_exact = numerator / (mde**2)
        return int(n_exact.to_integral_value(rounding=ROUND_CEILING))


@dataclass
class _CapiSeenRecord:
    first_seen_time_utc: int
    dedup_window_seconds: int
    channels: set[CapiSourceChannel]


class CapiDeduplicationGate:
    """Portão fail-closed de deduplicação CAPI browser/server (`M-S15`)."""

    def __init__(
        self,
        *,
        sanitizer: UtmAttributionSanitizer | None = None,
    ) -> None:
        self._sanitizer = sanitizer or UtmAttributionSanitizer()
        self._seen: dict[str, _CapiSeenRecord] = {}

    @property
    def unique_event_count(self) -> int:
        """Quantidade de eventos únicos contabilizados após deduplicação."""
        return len(self._seen)

    def ingest(self, envelope: CapiEventEnvelope) -> CapiDedupVerdict:
        """Valida `event_id` determinístico, PII e janela de deduplicação browser/server."""
        expected_id = CapiEventEnvelope.compute_deterministic_event_id(
            envelope.event_name,
            envelope.session_or_transaction_key,
        )
        if not envelope.event_id or not hmac.compare_digest(envelope.event_id, expected_id):
            return CapiDedupVerdict(
                accepted=False,
                deduplicated=False,
                status=CapiDedupStatus.REJECTED_NON_DETERMINISTIC_EVENT_ID,
                event_id=envelope.event_id,
                source_channel=envelope.source_channel,
                unique_event_count=self.unique_event_count,
                reason="event_id ausente ou divergente do hash determinístico canônico",
                invariant="M-S15",
            )

        if envelope.payload_metadata:
            sanitization = self._sanitizer.sanitize_params(envelope.payload_metadata)
            if sanitization.pii_detected:
                return CapiDedupVerdict(
                    accepted=False,
                    deduplicated=False,
                    status=CapiDedupStatus.REJECTED_PII_IN_PAYLOAD,
                    event_id=envelope.event_id,
                    source_channel=envelope.source_channel,
                    unique_event_count=self.unique_event_count,
                    reason=(
                        "PII detectada em payload_metadata do evento CAPI: "
                        f"{', '.join(sanitization.findings)}"
                    ),
                    invariant="M-S26",
                )

        existing = self._seen.get(envelope.event_id)
        if existing is None:
            self._seen[envelope.event_id] = _CapiSeenRecord(
                first_seen_time_utc=envelope.event_time_utc,
                dedup_window_seconds=envelope.dedup_window_seconds,
                channels={envelope.source_channel},
            )
            return CapiDedupVerdict(
                accepted=True,
                deduplicated=False,
                status=CapiDedupStatus.ACCEPTED_PRIMARY,
                event_id=envelope.event_id,
                source_channel=envelope.source_channel,
                unique_event_count=self.unique_event_count,
                reason="evento primário aceito e registrado na janela de deduplicação",
                invariant="M-S15",
            )

        effective_window = min(existing.dedup_window_seconds, envelope.dedup_window_seconds)
        delta_seconds = abs(envelope.event_time_utc - existing.first_seen_time_utc)
        if delta_seconds <= effective_window:
            existing.channels.add(envelope.source_channel)
            return CapiDedupVerdict(
                accepted=True,
                deduplicated=True,
                status=CapiDedupStatus.DEDUPLICATED_WITHIN_WINDOW,
                event_id=envelope.event_id,
                source_channel=envelope.source_channel,
                unique_event_count=self.unique_event_count,
                reason=(
                    f"evento deduplicado dentro da janela de {effective_window}s "
                    f"(delta={delta_seconds}s)"
                ),
                invariant="M-S15",
            )

        return CapiDedupVerdict(
            accepted=False,
            deduplicated=False,
            status=CapiDedupStatus.REJECTED_OUTSIDE_DEDUP_WINDOW,
            event_id=envelope.event_id,
            source_channel=envelope.source_channel,
            unique_event_count=self.unique_event_count,
            reason=(
                f"replay de event_id fora da janela de deduplicação "
                f"(delta={delta_seconds}s > janela={effective_window}s)"
            ),
            invariant="M-S15",
        )


class AbExperimentGate:
    """Portão fail-closed para experimentos A/B com $z_\\beta$ e Fixed Horizon (`M-S16`, `M-S17`)."""

    def evaluate(
        self,
        spec: AbExperimentSpec,
        observation: AbExperimentObservation,
    ) -> AbGateVerdict:
        """Valida dimensionamento prévio com $z_\\beta$ e bloqueia peeking/parada antecipada."""
        if spec.experiment_id != observation.experiment_id:
            return AbGateVerdict(
                passed=False,
                status=AbGateStatus.REJECTED_INVALID_SPEC,
                experiment_id=spec.experiment_id,
                required_n_per_variant=0,
                declared_fixed_horizon_n=spec.fixed_horizon_n,
                observed_control_n=observation.control_n,
                observed_treatment_n=observation.treatment_n,
                z_statistic=None,
                reason=(
                    f"experiment_id divergente entre spec ({spec.experiment_id}) "
                    f"e observação ({observation.experiment_id})"
                ),
                violated_invariants=("M-S16",),
            )

        try:
            required_n = compute_fixed_horizon_sample_size(
                spec.baseline_rate,
                spec.minimum_detectable_effect,
                spec.z_alpha,
                spec.z_beta,
            )
        except GrowthCroGateError as exc:
            return AbGateVerdict(
                passed=False,
                status=AbGateStatus.REJECTED_INVALID_SPEC,
                experiment_id=spec.experiment_id,
                required_n_per_variant=0,
                declared_fixed_horizon_n=spec.fixed_horizon_n,
                observed_control_n=observation.control_n,
                observed_treatment_n=observation.treatment_n,
                z_statistic=None,
                reason=str(exc),
                violated_invariants=(exc.invariant,),
            )

        if spec.fixed_horizon_n < required_n:
            return AbGateVerdict(
                passed=False,
                status=AbGateStatus.REJECTED_UNDERPOWERED_SAMPLE_SIZE,
                experiment_id=spec.experiment_id,
                required_n_per_variant=required_n,
                declared_fixed_horizon_n=spec.fixed_horizon_n,
                observed_control_n=observation.control_n,
                observed_treatment_n=observation.treatment_n,
                z_statistic=None,
                reason=(
                    f"fixed_horizon_n ({spec.fixed_horizon_n}) é inferior ao mínimo "
                    f"exigido com z_alpha={spec.z_alpha} e z_beta={spec.z_beta} ({required_n})"
                ),
                violated_invariants=("M-S16",),
            )

        if (
            spec.allow_peeking
            or observation.early_stop_requested
            or observation.interim_look_count > 0
        ):
            return AbGateVerdict(
                passed=False,
                status=AbGateStatus.REJECTED_PEEKING_OR_EARLY_STOP,
                experiment_id=spec.experiment_id,
                required_n_per_variant=required_n,
                declared_fixed_horizon_n=spec.fixed_horizon_n,
                observed_control_n=observation.control_n,
                observed_treatment_n=observation.treatment_n,
                z_statistic=None,
                reason=(
                    "peeking ou parada antecipada bloqueada sob protocolo Fixed Horizon "
                    f"(allow_peeking={spec.allow_peeking}, "
                    f"interim_look_count={observation.interim_look_count}, "
                    f"early_stop_requested={observation.early_stop_requested})"
                ),
                violated_invariants=("M-S17",),
            )

        if (
            observation.control_n < spec.fixed_horizon_n
            or observation.treatment_n < spec.fixed_horizon_n
        ):
            return AbGateVerdict(
                passed=False,
                status=AbGateStatus.REJECTED_HORIZON_NOT_REACHED,
                experiment_id=spec.experiment_id,
                required_n_per_variant=required_n,
                declared_fixed_horizon_n=spec.fixed_horizon_n,
                observed_control_n=observation.control_n,
                observed_treatment_n=observation.treatment_n,
                z_statistic=None,
                reason=(
                    f"horizonte fixo não atingido (control_n={observation.control_n}, "
                    f"treatment_n={observation.treatment_n}, exigido={spec.fixed_horizon_n})"
                ),
                violated_invariants=("M-S17",),
            )

        if (
            observation.control_conversions > observation.control_n
            or observation.treatment_conversions > observation.treatment_n
        ):
            return AbGateVerdict(
                passed=False,
                status=AbGateStatus.REJECTED_INVALID_SPEC,
                experiment_id=spec.experiment_id,
                required_n_per_variant=required_n,
                declared_fixed_horizon_n=spec.fixed_horizon_n,
                observed_control_n=observation.control_n,
                observed_treatment_n=observation.treatment_n,
                z_statistic=None,
                reason="número de conversões excede o tamanho amostral observado",
                violated_invariants=("M-S16",),
            )

        with localcontext() as ctx:
            ctx.prec = 28
            n_c = Decimal(observation.control_n)
            n_t = Decimal(observation.treatment_n)
            p_c = Decimal(observation.control_conversions) / n_c
            p_t = Decimal(observation.treatment_conversions) / n_t
            p_pool = Decimal(
                observation.control_conversions + observation.treatment_conversions
            ) / (n_c + n_t)
            se_sq = p_pool * (Decimal(1) - p_pool) * (Decimal(1) / n_c + Decimal(1) / n_t)
            z_stat = Decimal("0") if se_sq <= Decimal(0) else (p_t - p_c) / se_sq.sqrt()

        return AbGateVerdict(
            passed=True,
            status=AbGateStatus.APPROVED_FIXED_HORIZON,
            experiment_id=spec.experiment_id,
            required_n_per_variant=required_n,
            declared_fixed_horizon_n=spec.fixed_horizon_n,
            observed_control_n=observation.control_n,
            observed_treatment_n=observation.treatment_n,
            z_statistic=z_stat.quantize(Decimal("0.0001")),
            reason="experimento A/B aprovado com poder z_beta e horizonte fixo concluído",
            violated_invariants=(),
        )


class PmfDiscoveryGate:
    """Portão fail-closed de ICP, Descoberta, PMF e PLG/SLG (`M-S1`–`M-S4`, `M-S18`)."""

    def __init__(
        self,
        *,
        min_icp_evidence_count: int = DEFAULT_MIN_ICP_EVIDENCE_COUNT,
        max_monthly_churn_rate: Decimal = MAX_PMF_MONTHLY_CHURN_RATE,
        max_annual_churn_rate: Decimal = MAX_PMF_ANNUAL_CHURN_RATE,
    ) -> None:
        self.min_icp_evidence_count = _require_int(
            min_icp_evidence_count,
            "min_icp_evidence_count",
            min_value=1,
            invariant="M-S2",
        )
        self.max_monthly_churn_rate = _to_finite_decimal(
            max_monthly_churn_rate,
            "max_monthly_churn_rate",
            invariant="M-S3",
        )
        self.max_annual_churn_rate = _to_finite_decimal(
            max_annual_churn_rate,
            "max_annual_churn_rate",
            invariant="M-S4",
        )

    def evaluate(self, evidence: PmfGateEvidence) -> PmfGateVerdict:
        """Avalia evidências de ICP, movimento GTM e limiares de churn para PMF."""
        if not evidence.icp_segment_id:
            return PmfGateVerdict(
                passed=False,
                pmf_allowed=False,
                status=PmfGateStatus.REJECTED_MISSING_ICP_DECLARATION,
                icp_segment_id=evidence.icp_segment_id,
                gtm_motion=evidence.gtm_motion,
                monthly_churn_rate=evidence.monthly_churn_rate,
                annual_churn_rate=evidence.annual_churn_rate,
                reason="declaração de segmento ICP (icp_segment_id) obrigatória",
                violated_invariants=("M-S1",),
            )

        if evidence.icp_pain_evidence_count < self.min_icp_evidence_count:
            return PmfGateVerdict(
                passed=False,
                pmf_allowed=False,
                status=PmfGateStatus.REJECTED_INSUFFICIENT_DISCOVERY_EVIDENCE,
                icp_segment_id=evidence.icp_segment_id,
                gtm_motion=evidence.gtm_motion,
                monthly_churn_rate=evidence.monthly_churn_rate,
                annual_churn_rate=evidence.annual_churn_rate,
                reason=(
                    f"evidências de descoberta insuficientes ({evidence.icp_pain_evidence_count} "
                    f"< mínimo {self.min_icp_evidence_count})"
                ),
                violated_invariants=("M-S2",),
            )

        if not isinstance(evidence.gtm_motion, GtmMotion):
            return PmfGateVerdict(
                passed=False,
                pmf_allowed=False,
                status=PmfGateStatus.REJECTED_MISSING_GTM_MOTION,
                icp_segment_id=evidence.icp_segment_id,
                gtm_motion=None,
                monthly_churn_rate=evidence.monthly_churn_rate,
                annual_churn_rate=evidence.annual_churn_rate,
                reason="declaração explícita de movimento GTM (PLG ou SLG) obrigatória",
                violated_invariants=("M-S18",),
            )

        if evidence.active_cohort_months < 1 or evidence.cohort_customer_count < 1:
            return PmfGateVerdict(
                passed=False,
                pmf_allowed=False,
                status=PmfGateStatus.REJECTED_INVALID_COHORT,
                icp_segment_id=evidence.icp_segment_id,
                gtm_motion=evidence.gtm_motion,
                monthly_churn_rate=evidence.monthly_churn_rate,
                annual_churn_rate=evidence.annual_churn_rate,
                reason="coorte ativa e contagem de clientes devem ser >= 1",
                violated_invariants=("M-S3",),
            )

        if not (Decimal(0) <= evidence.monthly_churn_rate <= Decimal(1)) or not (
            Decimal(0) <= evidence.annual_churn_rate <= Decimal(1)
        ):
            return PmfGateVerdict(
                passed=False,
                pmf_allowed=False,
                status=PmfGateStatus.REJECTED_INCONSISTENT_CHURN_METRICS,
                icp_segment_id=evidence.icp_segment_id,
                gtm_motion=evidence.gtm_motion,
                monthly_churn_rate=evidence.monthly_churn_rate,
                annual_churn_rate=evidence.annual_churn_rate,
                reason="taxas de churn mensal e anual devem estar no intervalo [0, 1]",
                violated_invariants=("M-S3", "M-S4"),
            )

        compounded_annual_floor = Decimal(1) - (Decimal(1) - evidence.monthly_churn_rate) ** 12
        if evidence.annual_churn_rate + _CHURN_CONSISTENCY_TOLERANCE < compounded_annual_floor:
            return PmfGateVerdict(
                passed=False,
                pmf_allowed=False,
                status=PmfGateStatus.REJECTED_INCONSISTENT_CHURN_METRICS,
                icp_segment_id=evidence.icp_segment_id,
                gtm_motion=evidence.gtm_motion,
                monthly_churn_rate=evidence.monthly_churn_rate,
                annual_churn_rate=evidence.annual_churn_rate,
                reason=(
                    f"churn anual ({evidence.annual_churn_rate}) incompatível com "
                    f"composição anual do churn mensal ({compounded_annual_floor:.4f})"
                ),
                violated_invariants=("M-S4",),
            )

        violated_churn: list[str] = []
        if evidence.monthly_churn_rate >= self.max_monthly_churn_rate:
            violated_churn.append("M-S3")
        if evidence.annual_churn_rate >= self.max_annual_churn_rate:
            violated_churn.append("M-S4")

        if violated_churn:
            return PmfGateVerdict(
                passed=False,
                pmf_allowed=False,
                status=PmfGateStatus.REJECTED_CHURN_ABOVE_PMF_THRESHOLD,
                icp_segment_id=evidence.icp_segment_id,
                gtm_motion=evidence.gtm_motion,
                monthly_churn_rate=evidence.monthly_churn_rate,
                annual_churn_rate=evidence.annual_churn_rate,
                reason=(
                    "declaração de PMF bloqueada: churn acima do teto permitido "
                    f"(mensal={evidence.monthly_churn_rate:.4%} >= {self.max_monthly_churn_rate:.2%} "
                    f"ou anual={evidence.annual_churn_rate:.2%} >= {self.max_annual_churn_rate:.2%})"
                ),
                violated_invariants=tuple(violated_churn),
            )

        return PmfGateVerdict(
            passed=True,
            pmf_allowed=True,
            status=PmfGateStatus.APPROVED_PMF_GATE,
            icp_segment_id=evidence.icp_segment_id,
            gtm_motion=evidence.gtm_motion,
            monthly_churn_rate=evidence.monthly_churn_rate,
            annual_churn_rate=evidence.annual_churn_rate,
            reason="portões ICP, PMF e PLG/SLG aprovados dentro dos limiares de retenção",
            violated_invariants=(),
        )


class RevenueGateId(str, Enum):
    """Identificador canônico do catálogo de portões de receita SaaS (`S-G1`–`S-G15`)."""

    SG1 = "S-G1"
    SG2 = "S-G2"
    SG3 = "S-G3"
    SG4 = "S-G4"
    SG5 = "S-G5"
    SG6 = "S-G6"
    SG7 = "S-G7"
    SG8 = "S-G8"
    SG9 = "S-G9"
    SG10 = "S-G10"
    SG11 = "S-G11"
    SG12 = "S-G12"
    SG13 = "S-G13"
    SG14 = "S-G14"
    SG15 = "S-G15"


@dataclass(frozen=True)
class RevenueGateDescriptor:
    """Metadados canônicos de rastreabilidade de um portão `S-G1`–`S-G15`."""

    gate_id: RevenueGateId
    phase: str
    title: str
    invariants: tuple[str, ...]
    canonical_module: str
    consumer_test: str


REVENUE_GATE_CATALOG: Mapping[RevenueGateId, RevenueGateDescriptor] = MappingProxyType(
    {
        RevenueGateId.SG1: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG1,
            phase="F1",
            title="Declaração de ICP e dor verificável",
            invariants=("M-S1", "M-S2", "M-S6"),
            canonical_module="cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
            consumer_test="cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_pmf_gate_blocks_churn_above_05_pct_monthly",
        ),
        RevenueGateId.SG2: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG2,
            phase="F1",
            title="Critério objetivo de kill/pivot de MVP",
            invariants=("M-S5",),
            canonical_module="packaging/core/crates/arkhe-platform/src/saas_governance.rs",
            consumer_test="packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_revenue_gates_sg1_sg15_and_ms5_ms10_fail_closed",
        ),
        RevenueGateId.SG3: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG3,
            phase="F1",
            title="Retenção e teto de churn para declaração de PMF",
            invariants=("M-S3", "M-S4"),
            canonical_module="cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
            consumer_test="cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_pmf_gate_blocks_churn_above_05_pct_monthly",
        ),
        RevenueGateId.SG4: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG4,
            phase="F2",
            title="Registro versionado e imutável de definições de métricas SaaS",
            invariants=("M-S11",),
            canonical_module="packaging/core/crates/arkhe-platform/src/saas_governance.rs",
            consumer_test="packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_metrics_require_version_and_contribution_margin",
        ),
        RevenueGateId.SG5: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG5,
            phase="F3",
            title="Margem de contribuição líquida (PSP, impostos e inferência IA)",
            invariants=("M-S12",),
            canonical_module="packaging/core/crates/arkhe-platform/src/saas_governance.rs",
            consumer_test="packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_metrics_require_version_and_contribution_margin",
        ),
        RevenueGateId.SG6: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG6,
            phase="F3",
            title="Retenção GRR/NRR calculada em margem de contribuição",
            invariants=("M-S13",),
            canonical_module="packaging/core/crates/arkhe-platform/src/saas_governance.rs",
            consumer_test="packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_metrics_require_version_and_contribution_margin",
        ),
        RevenueGateId.SG7: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG7,
            phase="F3",
            title="LTV/CAC e CAC payback sem fórmula ingênua 1/churn",
            invariants=("M-S14",),
            canonical_module="packaging/core/crates/arkhe-platform/src/saas_governance.rs",
            consumer_test="packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_metrics_require_version_and_contribution_margin",
        ),
        RevenueGateId.SG8: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG8,
            phase="F4",
            title="Deduplicação CAPI por event_id determinístico browser/server",
            invariants=("M-S15",),
            canonical_module="cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
            consumer_test="cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_capi_dedup_by_deterministic_event_id",
        ),
        RevenueGateId.SG9: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG9,
            phase="F5",
            title="Grandfathering contínuo por coorte sem predicado de data",
            invariants=("M-S19",),
            canonical_module="packaging/core/crates/arkhe-platform/src/saas_governance.rs",
            consumer_test="packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_grandfathering_continuous_cohort_vs_expiring_grant",
        ),
        RevenueGateId.SG10: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG10,
            phase="F5",
            title="Exceções pontuais via ExpiringGrant com expiração obrigatória",
            invariants=("M-S20",),
            canonical_module="packaging/core/crates/arkhe-platform/src/saas_governance.rs",
            consumer_test="packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_grandfathering_continuous_cohort_vs_expiring_grant",
        ),
        RevenueGateId.SG11: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG11,
            phase="F6",
            title="Validação fail-closed de flags de pricing e grandfathering no boot",
            invariants=("M-S21",),
            canonical_module="packaging/core/crates/arkhe-provenance-mcp/src/lib.rs",
            consumer_test="packaging/core/crates/arkhe-provenance-mcp/tests/billing_gateway_routes.rs::test_boot_rejects_expired_pricing_flag_and_redundant_grandfathering",
        ),
        RevenueGateId.SG12: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG12,
            phase="F7",
            title="Movimento GTM PLG/SLG declarado e critérios de escala",
            invariants=("M-S7", "M-S8", "M-S18"),
            canonical_module="packaging/core/crates/arkhe-platform/src/saas_governance.rs",
            consumer_test="packaging/core/crates/arkhe-platform/tests/saas_governance.rs::test_revenue_gates_sg1_sg15_and_ms5_ms10_fail_closed",
        ),
        RevenueGateId.SG13: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG13,
            phase="F7",
            title="Experimento A/B com z_beta e Fixed Horizon anti-peeking",
            invariants=("M-S16", "M-S17"),
            canonical_module="cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
            consumer_test="cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_ab_test_requires_z_beta_sample_size_and_rejects_peeking",
        ),
        RevenueGateId.SG14: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG14,
            phase="F8",
            title="Instrumentação versionada e bloqueio de drift de schema",
            invariants=("M-S9", "M-S10"),
            canonical_module="cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
            consumer_test="cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_growth_gates_canonical_single_source",
        ),
        RevenueGateId.SG15: RevenueGateDescriptor(
            gate_id=RevenueGateId.SG15,
            phase="F8",
            title="Sanitização fail-closed de PII em UTMs e atribuição",
            invariants=("M-S26", "M-S27", "M-S28"),
            canonical_module="cognition/arkhe-runtime/arkhe_runtime/growth_cro_gates.py",
            consumer_test="cognition/arkhe-runtime/tests/test_growth_cro_gates.py::test_utm_attribution_strips_pii",
        ),
    }
)


def get_revenue_gate_descriptor(gate_id: RevenueGateId) -> RevenueGateDescriptor:
    """Retorna o descritor canônico de um portão `S-G1`–`S-G15`."""
    if not isinstance(gate_id, RevenueGateId):
        raise GrowthCroGateError(
            f"gate_id inválido: esperado RevenueGateId, recebido {gate_id!r}.",
            reason="invalid_revenue_gate_id",
            invariant="S-G0",
        )
    return REVENUE_GATE_CATALOG[gate_id]


@dataclass(frozen=True)
class MvpKillCriteriaSpec:
    """Contrato de critério objetivo de kill/pivot de MVP (`M-S5`, F1)."""

    experiment_id: str
    hypothesis: str
    kill_metric_name: str
    kill_threshold_bps: int
    observed_metric_bps: int
    evaluation_window_days: int
    elapsed_days: int
    kill_or_pivot_executed: bool = False


@dataclass(frozen=True)
class DiscoveryIcpSpec:
    """Contrato de qualificação de ICP e evidência primária de descoberta (`M-S6`, F1)."""

    icp_segment_id: str
    problem_statement: str
    primary_interviews_count: int
    willingness_to_pay_evidence_count: int
    min_primary_interviews: int = 5
    min_willingness_to_pay_evidence: int = 3


@dataclass(frozen=True)
class GtmMotionDeclaration:
    """Contrato de declaração explícita e escala PLG/SLG (`M-S7`, `M-S8`, F7)."""

    motion: GtmMotion | None
    self_serve_activation_enabled: bool
    sales_playbook_ref: str | None
    target_acv_minor: int
    observed_cohort_size: int
    observed_activation_rate_bps: int
    min_cohort_size: int = 20
    min_activation_rate_bps: int = 2_000


@dataclass(frozen=True)
class VersionedInstrumentationSpec:
    """Contrato de instrumentação versionada com schema imutável (`M-S9`, F8)."""

    event_name: str
    schema_version: str
    owner: str
    required_fields: frozenset[str]
    pii_scrubbed: bool = True


def validate_mvp_kill_criteria(spec: MvpKillCriteriaSpec) -> None:
    """Valida fail-closed o contrato `M-S5` (critério de kill/pivot de MVP)."""
    _require_non_empty_str(spec.experiment_id, "experiment_id", invariant="M-S5")
    _require_non_empty_str(spec.hypothesis, "hypothesis", invariant="M-S5")
    _require_non_empty_str(spec.kill_metric_name, "kill_metric_name", invariant="M-S5")
    kill_threshold = _require_int(
        spec.kill_threshold_bps, "kill_threshold_bps", min_value=1, invariant="M-S5"
    )
    if kill_threshold > 10_000:
        raise GrowthCroGateError(
            f"kill_threshold_bps ({kill_threshold}) deve estar em 1..=10000.",
            reason="invalid_kill_threshold_bps",
            invariant="M-S5",
        )
    observed = _require_int(
        spec.observed_metric_bps, "observed_metric_bps", min_value=0, invariant="M-S5"
    )
    if observed > 10_000:
        raise GrowthCroGateError(
            f"observed_metric_bps ({observed}) deve estar em 0..=10000.",
            reason="invalid_observed_metric_bps",
            invariant="M-S5",
        )
    window = _require_int(
        spec.evaluation_window_days, "evaluation_window_days", min_value=1, invariant="M-S5"
    )
    elapsed = _require_int(spec.elapsed_days, "elapsed_days", min_value=0, invariant="M-S5")
    if not isinstance(spec.kill_or_pivot_executed, bool):
        raise GrowthCroGateError(
            "kill_or_pivot_executed deve ser booleano explícito.",
            reason="invalid_kill_or_pivot_executed",
            invariant="M-S5",
        )
    if elapsed >= window and observed < kill_threshold and not spec.kill_or_pivot_executed:
        raise GrowthCroGateError(
            f"janela de avaliação encerrada ({elapsed}/{window} dias) com métrica "
            f"'{spec.kill_metric_name}' abaixo do limiar ({observed} < {kill_threshold} bps) "
            "sem execução de kill/pivot.",
            reason="mvp_kill_criteria_breached",
            invariant="M-S5",
        )


def validate_discovery_icp(spec: DiscoveryIcpSpec) -> None:
    """Valida fail-closed o contrato `M-S6` (ICP e evidência primária de descoberta)."""
    _require_non_empty_str(spec.icp_segment_id, "icp_segment_id", invariant="M-S6")
    _require_non_empty_str(spec.problem_statement, "problem_statement", invariant="M-S6")
    min_interviews = _require_int(
        spec.min_primary_interviews, "min_primary_interviews", min_value=1, invariant="M-S6"
    )
    min_wtp = _require_int(
        spec.min_willingness_to_pay_evidence,
        "min_willingness_to_pay_evidence",
        min_value=1,
        invariant="M-S6",
    )
    interviews = _require_int(
        spec.primary_interviews_count, "primary_interviews_count", min_value=0, invariant="M-S6"
    )
    wtp = _require_int(
        spec.willingness_to_pay_evidence_count,
        "willingness_to_pay_evidence_count",
        min_value=0,
        invariant="M-S6",
    )
    if interviews < min_interviews:
        raise GrowthCroGateError(
            f"entrevistas primárias insuficientes ({interviews} < mínimo {min_interviews}).",
            reason="insufficient_primary_interviews",
            invariant="M-S6",
        )
    if wtp < min_wtp:
        raise GrowthCroGateError(
            f"evidências de disposição a pagar insuficientes ({wtp} < mínimo {min_wtp}).",
            reason="insufficient_wtp_evidence",
            invariant="M-S6",
        )


def validate_gtm_motion_declaration(spec: GtmMotionDeclaration) -> None:
    """Valida fail-closed os contratos `M-S7` e `M-S8` (PLG/SLG declarado e escala)."""
    if not isinstance(spec.motion, GtmMotion):
        raise GrowthCroGateError(
            "movimento GTM (PLG ou SLG) deve ser explicitamente declarado.",
            reason="missing_gtm_motion",
            invariant="M-S7",
        )
    if not isinstance(spec.self_serve_activation_enabled, bool):
        raise GrowthCroGateError(
            "self_serve_activation_enabled deve ser booleano explícito.",
            reason="invalid_self_serve_flag",
            invariant="M-S7",
        )
    _require_int(spec.target_acv_minor, "target_acv_minor", min_value=1, invariant="M-S7")
    if spec.motion is GtmMotion.PLG and not spec.self_serve_activation_enabled:
        raise GrowthCroGateError(
            "movimento PLG exige self_serve_activation_enabled=True.",
            reason="plg_requires_self_serve",
            invariant="M-S7",
        )
    if spec.motion is GtmMotion.SLG and (
        not isinstance(spec.sales_playbook_ref, str) or not spec.sales_playbook_ref.strip()
    ):
        raise GrowthCroGateError(
            "movimento SLG exige sales_playbook_ref não vazio.",
            reason="slg_requires_sales_playbook",
            invariant="M-S7",
        )

    min_cohort = _require_int(
        spec.min_cohort_size, "min_cohort_size", min_value=1, invariant="M-S8"
    )
    min_activation = _require_int(
        spec.min_activation_rate_bps, "min_activation_rate_bps", min_value=1, invariant="M-S8"
    )
    if min_activation > 10_000:
        raise GrowthCroGateError(
            f"min_activation_rate_bps ({min_activation}) deve estar em 1..=10000.",
            reason="invalid_min_activation_rate_bps",
            invariant="M-S8",
        )
    observed_cohort = _require_int(
        spec.observed_cohort_size, "observed_cohort_size", min_value=0, invariant="M-S8"
    )
    observed_activation = _require_int(
        spec.observed_activation_rate_bps,
        "observed_activation_rate_bps",
        min_value=0,
        invariant="M-S8",
    )
    if observed_activation > 10_000:
        raise GrowthCroGateError(
            f"observed_activation_rate_bps ({observed_activation}) deve estar em 0..=10000.",
            reason="invalid_observed_activation_rate_bps",
            invariant="M-S8",
        )
    if observed_cohort < min_cohort:
        raise GrowthCroGateError(
            f"amostra de coorte insuficiente ({observed_cohort} < mínimo {min_cohort}).",
            reason="insufficient_gtm_cohort_size",
            invariant="M-S8",
        )
    if observed_activation < min_activation:
        raise GrowthCroGateError(
            f"taxa de ativação abaixo do mínimo para escala "
            f"({observed_activation} < {min_activation} bps).",
            reason="insufficient_gtm_activation_rate",
            invariant="M-S8",
        )


def validate_versioned_instrumentation(spec: VersionedInstrumentationSpec) -> None:
    """Valida fail-closed o contrato `M-S9` (instrumentação versionada)."""
    _require_non_empty_str(spec.event_name, "event_name", invariant="M-S9")
    schema_version = _require_non_empty_str(spec.schema_version, "schema_version", invariant="M-S9")
    if not schema_version.startswith("v") and "." not in schema_version:
        raise GrowthCroGateError(
            f"schema_version '{schema_version}' inválido (esperado formato versionado como 'v1' ou '1.0.0').",
            reason="invalid_schema_version",
            invariant="M-S9",
        )
    _require_non_empty_str(spec.owner, "owner", invariant="M-S9")
    if not isinstance(spec.pii_scrubbed, bool) or not spec.pii_scrubbed:
        raise GrowthCroGateError(
            "pii_scrubbed deve ser True para qualquer evento instrumentado.",
            reason="pii_not_scrubbed",
            invariant="M-S9",
        )
    if not spec.required_fields:
        raise GrowthCroGateError(
            "required_fields deve declarar ao menos um campo obrigatório.",
            reason="empty_required_fields",
            invariant="M-S9",
        )
    for field_name in spec.required_fields:
        cleaned = _require_non_empty_str(field_name, "required_fields[]", invariant="M-S9")
        if _normalize_key_for_pii(cleaned) in _FORBIDDEN_PII_NORMALIZED_KEYS:
            raise GrowthCroGateError(
                f"campo de PII proibido na instrumentação: '{cleaned}'.",
                reason="pii_field_in_instrumentation",
                invariant="M-S9",
            )


def validate_instrumentation_evolution(
    previous: VersionedInstrumentationSpec,
    next_spec: VersionedInstrumentationSpec,
    *,
    breaking_change_approved: bool = False,
) -> None:
    """Valida fail-closed o contrato `M-S10` (evolução de schema sem drift silencioso)."""
    validate_versioned_instrumentation(previous)
    validate_versioned_instrumentation(next_spec)
    if previous.event_name.strip() != next_spec.event_name.strip():
        raise GrowthCroGateError(
            f"event_name divergente na evolução ('{previous.event_name}' vs '{next_spec.event_name}').",
            reason="instrumentation_event_mismatch",
            invariant="M-S10",
        )
    fields_changed = previous.required_fields != next_spec.required_fields
    if fields_changed and previous.schema_version.strip() == next_spec.schema_version.strip():
        raise GrowthCroGateError(
            f"drift silencioso detectado em '{next_spec.event_name}': required_fields mudou sem "
            f"incremento de schema_version ('{next_spec.schema_version}').",
            reason="silent_schema_drift",
            invariant="M-S10",
        )
    removed_fields = previous.required_fields - next_spec.required_fields
    if removed_fields and not breaking_change_approved:
        raise GrowthCroGateError(
            f"remoção não aprovada de campos obrigatórios em '{next_spec.event_name}': "
            f"{sorted(removed_fields)}.",
            reason="unapproved_breaking_schema_removal",
            invariant="M-S10",
        )


class OrganicSeoGateStatus(str, Enum):
    """Status fail-closed do portão de SEO orgânico do funil SSR."""

    APPROVED_ORGANIC_SEO_GATE = "APPROVED_ORGANIC_SEO_GATE"
    REJECTED_LEGACY_CSR_SITE_PRESENT = "REJECTED_LEGACY_CSR_SITE_PRESENT"
    REJECTED_NON_SSR_LANDING = "REJECTED_NON_SSR_LANDING"
    REJECTED_CANONICAL_DIVERGENCE = "REJECTED_CANONICAL_DIVERGENCE"
    REJECTED_MISSING_ROUTE_METADATA = "REJECTED_MISSING_ROUTE_METADATA"
    REJECTED_NOINDEX_ON_FUNNEL_ROUTE = "REJECTED_NOINDEX_ON_FUNNEL_ROUTE"
    REJECTED_MISSING_SITEMAP_COVERAGE = "REJECTED_MISSING_SITEMAP_COVERAGE"
    REJECTED_MISSING_SEARCH_VERIFICATION = "REJECTED_MISSING_SEARCH_VERIFICATION"
    REJECTED_MISSING_SOCIAL_META = "REJECTED_MISSING_SOCIAL_META"
    REJECTED_MISSING_JSON_LD = "REJECTED_MISSING_JSON_LD"
    REJECTED_BROKEN_LINKS = "REJECTED_BROKEN_LINKS"


DEFAULT_REQUIRED_ORGANIC_FUNNEL_PATHS: tuple[str, ...] = (
    "/",
    "/faturamento",
    "/registro",
)


@dataclass(frozen=True)
class OrganicRouteSeoSpec:
    """Contrato de metadados e indexabilidade de uma rota do funil orgânico."""

    path: str
    title: str
    description: str
    canonical: str
    ssr_rendered: bool = True
    robots_index: bool = True
    in_sitemap: bool = True
    has_og_and_x_cards: bool = True
    has_json_ld: bool = True
    broken_link_count: int = 0

    def __post_init__(self) -> None:
        cleaned_path = _require_non_empty_str(self.path, "path", invariant="M-SEO-1")
        if not cleaned_path.startswith("/"):
            raise GrowthCroGateError(
                f"Campo 'path' deve iniciar com '/'; recebido {self.path!r}.",
                reason="invalid_route_path",
                invariant="M-SEO-1",
            )
        if not isinstance(self.title, str):
            raise GrowthCroGateError(
                "Campo 'title' deve ser string.",
                reason="invalid_title",
                invariant="M-SEO-2",
            )
        if not isinstance(self.description, str):
            raise GrowthCroGateError(
                "Campo 'description' deve ser string.",
                reason="invalid_description",
                invariant="M-SEO-2",
            )
        if not isinstance(self.canonical, str):
            raise GrowthCroGateError(
                "Campo 'canonical' deve ser string.",
                reason="invalid_canonical",
                invariant="M-SEO-1",
            )
        for flag_name in (
            "ssr_rendered",
            "robots_index",
            "in_sitemap",
            "has_og_and_x_cards",
            "has_json_ld",
        ):
            if not isinstance(getattr(self, flag_name), bool):
                raise GrowthCroGateError(
                    f"Campo '{flag_name}' deve ser booleano explícito.",
                    reason=f"invalid_{flag_name}",
                    invariant="M-SEO-2",
                )
        _require_int(
            self.broken_link_count,
            "broken_link_count",
            min_value=0,
            invariant="M-SEO-2",
        )
        object.__setattr__(self, "path", cleaned_path)
        object.__setattr__(self, "title", self.title.strip())
        object.__setattr__(self, "description", self.description.strip())
        object.__setattr__(self, "canonical", self.canonical.strip())


@dataclass(frozen=True)
class OrganicFunnelSeoSpec:
    """Contrato do portão fail-closed de SEO orgânico para landing SSR e funil de conversão."""

    canonical_origin: str
    landing_route: str
    routes: tuple[OrganicRouteSeoSpec, ...]
    legacy_csr_site_present: bool = False
    google_site_verification: str | None = None
    bing_site_verification: str | None = None
    require_search_verification: bool = False
    required_funnel_paths: tuple[str, ...] = DEFAULT_REQUIRED_ORGANIC_FUNNEL_PATHS

    def __post_init__(self) -> None:
        cleaned_origin = _require_non_empty_str(
            self.canonical_origin,
            "canonical_origin",
            invariant="M-SEO-1",
        )
        cleaned_landing = _require_non_empty_str(
            self.landing_route,
            "landing_route",
            invariant="M-SEO-1",
        )
        if not cleaned_landing.startswith("/"):
            raise GrowthCroGateError(
                f"Campo 'landing_route' deve iniciar com '/'; recebido {self.landing_route!r}.",
                reason="invalid_landing_route",
                invariant="M-SEO-1",
            )
        if not isinstance(self.routes, tuple) or not all(
            isinstance(r, OrganicRouteSeoSpec) for r in self.routes
        ):
            raise GrowthCroGateError(
                "Campo 'routes' deve ser tupla de OrganicRouteSeoSpec.",
                reason="invalid_routes",
                invariant="M-SEO-2",
            )
        if not isinstance(self.legacy_csr_site_present, bool):
            raise GrowthCroGateError(
                "Campo 'legacy_csr_site_present' deve ser booleano explícito.",
                reason="invalid_legacy_csr_site_present",
                invariant="M-SEO-1",
            )
        if not isinstance(self.require_search_verification, bool):
            raise GrowthCroGateError(
                "Campo 'require_search_verification' deve ser booleano explícito.",
                reason="invalid_require_search_verification",
                invariant="M-SEO-4",
            )
        if not isinstance(self.required_funnel_paths, tuple) or not self.required_funnel_paths:
            raise GrowthCroGateError(
                "Campo 'required_funnel_paths' deve ser tupla não vazia de caminhos.",
                reason="invalid_required_funnel_paths",
                invariant="M-SEO-2",
            )
        normalized_required: list[str] = []
        for req_path in self.required_funnel_paths:
            cleaned_req = _require_non_empty_str(
                req_path,
                "required_funnel_paths[]",
                invariant="M-SEO-2",
            )
            if not cleaned_req.startswith("/"):
                raise GrowthCroGateError(
                    f"Caminho obrigatório '{req_path}' deve iniciar com '/'.",
                    reason="invalid_required_funnel_path",
                    invariant="M-SEO-2",
                )
            normalized_required.append(cleaned_req)
        object.__setattr__(self, "canonical_origin", cleaned_origin.rstrip("/"))
        object.__setattr__(self, "landing_route", cleaned_landing)
        object.__setattr__(self, "required_funnel_paths", tuple(normalized_required))


@dataclass(frozen=True)
class OrganicSeoGateVerdict:
    """Veredito fail-closed do portão de SEO orgânico do funil SSR."""

    passed: bool
    status: OrganicSeoGateStatus
    canonical_origin: str
    landing_route: str
    checked_paths: tuple[str, ...]
    reason: str
    violated_invariants: tuple[str, ...] = ()


def _build_expected_canonical(canonical_origin: str, route_path: str) -> str:
    """Constrói a URL canônica esperada a partir da origem e do caminho de rota."""
    base = canonical_origin.rstrip("/")
    if route_path == "/":
        return f"{base}/"
    return f"{base}/{route_path.lstrip('/')}"


def _canonical_matches(declared: str, expected: str, route_path: str) -> bool:
    """Compara canonical declarada (absoluta ou relativa) com o destino esperado sem divergência de subpath."""
    cleaned = declared.strip()
    if not cleaned:
        return False
    if cleaned.startswith("/"):
        normalized_declared = "/" if cleaned == "/" else cleaned.rstrip("/")
        normalized_route = "/" if route_path == "/" else route_path.rstrip("/")
        return normalized_declared == normalized_route
    parsed_declared = urlsplit(cleaned)
    parsed_expected = urlsplit(expected)
    if parsed_declared.scheme != "https" or parsed_declared.netloc != parsed_expected.netloc:
        return False
    decl_path = "/" if parsed_declared.path in ("", "/") else parsed_declared.path.rstrip("/")
    exp_path = "/" if parsed_expected.path in ("", "/") else parsed_expected.path.rstrip("/")
    return decl_path == exp_path and not parsed_declared.query and not parsed_declared.fragment


def evaluate_organic_funnel_seo_gate(spec: OrganicFunnelSeoSpec) -> OrganicSeoGateVerdict:
    """Avalia fail-closed o contrato de SEO orgânico da landing SSR e do funil de conversão."""
    if not isinstance(spec, OrganicFunnelSeoSpec):
        raise GrowthCroGateError(
            "spec deve ser instância de OrganicFunnelSeoSpec.",
            reason="invalid_organic_seo_spec",
            invariant="M-SEO-1",
        )

    checked_paths = tuple(route.path for route in spec.routes)

    if spec.legacy_csr_site_present:
        return OrganicSeoGateVerdict(
            passed=False,
            status=OrganicSeoGateStatus.REJECTED_LEGACY_CSR_SITE_PRESENT,
            canonical_origin=spec.canonical_origin,
            landing_route=spec.landing_route,
            checked_paths=checked_paths,
            reason=(
                "pacote legado Vite CSR (site/) ainda presente; "
                "aposente site/ e consolide a landing em SSR Next.js"
            ),
            violated_invariants=("M-SEO-1",),
        )

    parsed_origin = urlsplit(spec.canonical_origin)
    if (
        parsed_origin.scheme != "https"
        or not parsed_origin.netloc
        or parsed_origin.path not in ("", "/")
        or parsed_origin.query
        or parsed_origin.fragment
    ):
        return OrganicSeoGateVerdict(
            passed=False,
            status=OrganicSeoGateStatus.REJECTED_CANONICAL_DIVERGENCE,
            canonical_origin=spec.canonical_origin,
            landing_route=spec.landing_route,
            checked_paths=checked_paths,
            reason=(
                f"canonical_origin '{spec.canonical_origin}' inválido ou com subpath divergente "
                "(exigido esquema https sem subpath/query/fragmento)"
            ),
            violated_invariants=("M-SEO-1",),
        )

    routes_by_path: dict[str, OrganicRouteSeoSpec] = {route.path: route for route in spec.routes}
    required_paths: list[str] = list(
        dict.fromkeys((*spec.required_funnel_paths, spec.landing_route))
    )

    missing_paths = [p for p in required_paths if p not in routes_by_path]
    if missing_paths:
        return OrganicSeoGateVerdict(
            passed=False,
            status=OrganicSeoGateStatus.REJECTED_MISSING_ROUTE_METADATA,
            canonical_origin=spec.canonical_origin,
            landing_route=spec.landing_route,
            checked_paths=checked_paths,
            reason=f"rotas obrigatórias ausentes na especificação de SEO: {', '.join(missing_paths)}",
            violated_invariants=("M-SEO-2",),
        )

    landing_spec = routes_by_path[spec.landing_route]
    if not landing_spec.ssr_rendered:
        return OrganicSeoGateVerdict(
            passed=False,
            status=OrganicSeoGateStatus.REJECTED_NON_SSR_LANDING,
            canonical_origin=spec.canonical_origin,
            landing_route=spec.landing_route,
            checked_paths=checked_paths,
            reason=f"landing pública '{spec.landing_route}' exige renderização SSR nativa (ssr_rendered=True)",
            violated_invariants=("M-SEO-1",),
        )

    for path in required_paths:
        route = routes_by_path[path]
        if not route.title or not route.description:
            return OrganicSeoGateVerdict(
                passed=False,
                status=OrganicSeoGateStatus.REJECTED_MISSING_ROUTE_METADATA,
                canonical_origin=spec.canonical_origin,
                landing_route=spec.landing_route,
                checked_paths=checked_paths,
                reason=f"rota '{path}' sem metadados obrigatórios (title/description)",
                violated_invariants=("M-SEO-2",),
            )
        if not route.robots_index:
            return OrganicSeoGateVerdict(
                passed=False,
                status=OrganicSeoGateStatus.REJECTED_NOINDEX_ON_FUNNEL_ROUTE,
                canonical_origin=spec.canonical_origin,
                landing_route=spec.landing_route,
                checked_paths=checked_paths,
                reason=f"rota orgânica '{path}' bloqueada com noindex (robots_index=False)",
                violated_invariants=("M-SEO-2",),
            )
        if route.broken_link_count > 0:
            return OrganicSeoGateVerdict(
                passed=False,
                status=OrganicSeoGateStatus.REJECTED_BROKEN_LINKS,
                canonical_origin=spec.canonical_origin,
                landing_route=spec.landing_route,
                checked_paths=checked_paths,
                reason=f"{route.broken_link_count} link(s) quebrado(s) detectado(s) na rota '{path}'",
                violated_invariants=("M-SEO-2",),
            )
        if not route.has_og_and_x_cards:
            return OrganicSeoGateVerdict(
                passed=False,
                status=OrganicSeoGateStatus.REJECTED_MISSING_SOCIAL_META,
                canonical_origin=spec.canonical_origin,
                landing_route=spec.landing_route,
                checked_paths=checked_paths,
                reason=f"metadados Open Graph e X Cards obrigatórios ausentes na rota '{path}'",
                violated_invariants=("M-SEO-2",),
            )
        if not route.has_json_ld:
            return OrganicSeoGateVerdict(
                passed=False,
                status=OrganicSeoGateStatus.REJECTED_MISSING_JSON_LD,
                canonical_origin=spec.canonical_origin,
                landing_route=spec.landing_route,
                checked_paths=checked_paths,
                reason=f"dados estruturados JSON-LD ausentes na rota '{path}'",
                violated_invariants=("M-SEO-2",),
            )
        expected_canonical = _build_expected_canonical(spec.canonical_origin, path)
        if not _canonical_matches(route.canonical, expected_canonical, path):
            return OrganicSeoGateVerdict(
                passed=False,
                status=OrganicSeoGateStatus.REJECTED_CANONICAL_DIVERGENCE,
                canonical_origin=spec.canonical_origin,
                landing_route=spec.landing_route,
                checked_paths=checked_paths,
                reason=(
                    f"canonical divergente na rota '{path}': declarado {route.canonical!r}, "
                    f"esperado {expected_canonical!r} ou '{path}'"
                ),
                violated_invariants=("M-SEO-1",),
            )
        if not route.in_sitemap:
            return OrganicSeoGateVerdict(
                passed=False,
                status=OrganicSeoGateStatus.REJECTED_MISSING_SITEMAP_COVERAGE,
                canonical_origin=spec.canonical_origin,
                landing_route=spec.landing_route,
                checked_paths=checked_paths,
                reason=f"rota orgânica '{path}' ausente do sitemap.xml",
                violated_invariants=("M-SEO-3",),
            )

    google_token = (spec.google_site_verification or "").strip()
    bing_token = (spec.bing_site_verification or "").strip()
    if spec.require_search_verification and not (google_token or bing_token):
        return OrganicSeoGateVerdict(
            passed=False,
            status=OrganicSeoGateStatus.REJECTED_MISSING_SEARCH_VERIFICATION,
            canonical_origin=spec.canonical_origin,
            landing_route=spec.landing_route,
            checked_paths=checked_paths,
            reason=(
                "verificação de mecanismos de busca (GSC/Bing) obrigatória não configurada "
                "via variáveis de ambiente"
            ),
            violated_invariants=("M-SEO-4",),
        )

    return OrganicSeoGateVerdict(
        passed=True,
        status=OrganicSeoGateStatus.APPROVED_ORGANIC_SEO_GATE,
        canonical_origin=spec.canonical_origin,
        landing_route=spec.landing_route,
        checked_paths=tuple(required_paths),
        reason="funil orgânico SSR, canonicals, sitemap, OG/X Cards, JSON-LD e metadados aprovados sem noindex",
        violated_invariants=(),
    )


__all__ = [
    "CANONICAL_UTM_ALLOWED_KEYS",
    "CAPI_EVENT_ID_DOMAIN",
    "DEFAULT_CAPI_DEDUP_WINDOW_SECONDS",
    "DEFAULT_MIN_ICP_EVIDENCE_COUNT",
    "DEFAULT_REQUIRED_ORGANIC_FUNNEL_PATHS",
    "GROWTH_CRO_GATES_SCHEMA_VERSION",
    "MAX_PMF_ANNUAL_CHURN_RATE",
    "MAX_PMF_MONTHLY_CHURN_RATE",
    "REVENUE_GATE_CATALOG",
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
    "DiscoveryIcpSpec",
    "GrowthCroGateError",
    "GtmMotion",
    "GtmMotionDeclaration",
    "MvpKillCriteriaSpec",
    "OrganicFunnelSeoSpec",
    "OrganicRouteSeoSpec",
    "OrganicSeoGateStatus",
    "OrganicSeoGateVerdict",
    "PmfDiscoveryGate",
    "PmfGateEvidence",
    "PmfGateStatus",
    "PmfGateVerdict",
    "RevenueGateDescriptor",
    "RevenueGateId",
    "UtmAttributionSanitizer",
    "UtmSanitizationResult",
    "VersionedInstrumentationSpec",
    "compute_fixed_horizon_sample_size",
    "compute_z_scores_from_alpha_power",
    "evaluate_organic_funnel_seo_gate",
    "get_revenue_gate_descriptor",
    "validate_discovery_icp",
    "validate_gtm_motion_declaration",
    "validate_instrumentation_evolution",
    "validate_mvp_kill_criteria",
    "validate_versioned_instrumentation",
]
