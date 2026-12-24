"""Contrato de Observatório de Economia Política Fail-Closed (Fase F4).

Reutiliza o formato canônico de observatório/evidência (`experiment_contract.py`,
`agi_eval_protocol.py`, `eval_receipt.py` e `viability_observatory.py`) para:

- Coletar métricas de concentração de mercado, compute e dados
  (`ConcentrationMetrics`);
- Identificar regime econômico nas quatro dimensões obrigatórias (`adoption`,
  `employment`, `wages`, `concentration`) com instrumento declarado
  (`RegimeInstrument`);
- Medir atrofia de habilidades humanas (`SkillAtrophyMetrics`);
- Registrar detentores e participação de `residual claims`
  (`ResidualClaimRecord`);
- Validar relatórios em modo fail-closed e agregar deterministicamente por
  região e setor (`RegionSectorAggregate`, `PoliticalEconomyAggregationReport`).

Invariantes preservados:
- Nenhum relatório de economia política concede autoridade operacional
  (`F0-I07`) nem declara AGI global (`F0-I02`);
- Ausência de instrumento declarado, métricas de concentração, medição de
  atrofia ou detentores de `residual claims` resulta em recusa fail-closed
  (`F0-I05`, `F0-I08`).
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal

from arkhe_runtime.agi_eval_protocol import ProtocolVerdictStatus
from arkhe_runtime.eval_receipt import sha256_canonical
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
)

POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION = "arkhe.f4.political-economy-observatory.v1"
POLITICAL_ECONOMY_DIGEST_DOMAIN = "ARKHE:F4:POLITICAL_ECONOMY_REPORT:v1"
POLITICAL_ECONOMY_OBSERVATORY_VERSION = "arkhe.f4.avc-viability-observatory.v1"


class EconomicRegimeDimension(str, Enum):
    """Dimensões obrigatórias para identificação do regime econômico."""

    ADOPTION = "adoption"
    EMPLOYMENT = "employment"
    WAGES = "wages"
    CONCENTRATION = "concentration"


REQUIRED_REGIME_DIMENSIONS: frozenset[EconomicRegimeDimension] = frozenset(
    {
        EconomicRegimeDimension.ADOPTION,
        EconomicRegimeDimension.EMPLOYMENT,
        EconomicRegimeDimension.WAGES,
        EconomicRegimeDimension.CONCENTRATION,
    }
)


class PoliticalEconomyReportError(ExperimentContractError):
    """Erro fail-closed na validação ou agregação de `PoliticalEconomyReport`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "political_economy_contract_violation",
        invariant: str = "F0-I05",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


@dataclass(frozen=True)
class RegimeInstrument:
    """Instrumento empírico declarado para identificação do regime econômico."""

    instrument_id: str
    instrument_name: str
    methodology: str
    covered_dimensions: tuple[EconomicRegimeDimension, ...]
    source_uri: str
    instrument_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o instrumento declarado em dicionário canônico determinístico."""
        dims = sorted(
            dim.value if isinstance(dim, EconomicRegimeDimension) else str(dim)
            for dim in self.covered_dimensions
        )
        return {
            "covered_dimensions": dims,
            "instrument_digest": self.instrument_digest,
            "instrument_id": self.instrument_id,
            "instrument_name": self.instrument_name,
            "methodology": self.methodology,
            "source_uri": self.source_uri,
        }


@dataclass(frozen=True)
class ConcentrationMetrics:
    """Métricas normalizadas (`[0.0, 1.0]`) de concentração de mercado, compute e dados."""

    market_hhi: float
    compute_hhi: float
    data_hhi: float
    top_k_market_share: float
    top_k_compute_share: float
    top_k_data_share: float
    top_k: int = 4

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa as métricas de concentração em dicionário canônico determinístico."""
        return {
            "compute_hhi": round(float(self.compute_hhi), 6),
            "data_hhi": round(float(self.data_hhi), 6),
            "market_hhi": round(float(self.market_hhi), 6),
            "top_k": int(self.top_k),
            "top_k_compute_share": round(float(self.top_k_compute_share), 6),
            "top_k_data_share": round(float(self.top_k_data_share), 6),
            "top_k_market_share": round(float(self.top_k_market_share), 6),
        }


@dataclass(frozen=True)
class SkillAtrophyMetrics:
    """Medição empírica de atrofia de habilidades humanas e capacidade de retomada."""

    baseline_proficiency: float
    observed_proficiency: float
    atrophy_rate: float
    human_override_success_rate: float
    assessed_cohort_size: int
    measurement_window_days: int

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a medição de atrofia de habilidades em dicionário canônico."""
        return {
            "assessed_cohort_size": int(self.assessed_cohort_size),
            "atrophy_rate": round(float(self.atrophy_rate), 6),
            "baseline_proficiency": round(float(self.baseline_proficiency), 6),
            "human_override_success_rate": round(float(self.human_override_success_rate), 6),
            "measurement_window_days": int(self.measurement_window_days),
            "observed_proficiency": round(float(self.observed_proficiency), 6),
        }


@dataclass(frozen=True)
class ResidualClaimRecord:
    """Registro verificável de detentor e escopo de `residual claims`."""

    claim_id: str
    holder_id: str
    holder_class: str
    claim_scope: str
    share_fraction: float
    governance_rights: tuple[str, ...]
    provenance_digest: str

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o registro de `residual claim` em dicionário canônico determinístico."""
        return {
            "claim_id": self.claim_id,
            "claim_scope": self.claim_scope,
            "governance_rights": sorted(self.governance_rights),
            "holder_class": self.holder_class,
            "holder_id": self.holder_id,
            "provenance_digest": self.provenance_digest,
            "share_fraction": round(float(self.share_fraction), 6),
        }


@dataclass(frozen=True)
class PoliticalEconomyReport:
    """Relatório observacional de economia política acoplado ao formato do Observatório F4."""

    report_id: str
    region: str
    sector: str
    period_start_at: int
    period_end_at: int
    recorded_at: int
    regime_signals: Mapping[EconomicRegimeDimension | str, float]
    regime_label: str
    regime_instrument: RegimeInstrument | None
    concentration: ConcentrationMetrics | None
    skill_atrophy: SkillAtrophyMetrics | None
    residual_claims: tuple[ResidualClaimRecord, ...]
    provenance_digests: tuple[str, ...]
    schema_version: str = POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION
    observatory_version: str = POLITICAL_ECONOMY_OBSERVATORY_VERSION
    artifact_kind: Literal["measurement"] = ArtifactKind.MEASUREMENT.value
    can_grant_authority: Literal[False] = False
    operational_authority_granted: Literal[False] = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False

    def to_canonical_payload(self) -> dict[str, Any]:
        """Retorna payload canônico determinístico do relatório sem digest externo."""
        signals_dict = {
            (key.value if isinstance(key, EconomicRegimeDimension) else str(key)): round(
                float(val), 6
            )
            for key, val in sorted(
                self.regime_signals.items(),
                key=lambda item: (
                    item[0].value if isinstance(item[0], EconomicRegimeDimension) else str(item[0])
                ),
            )
        }
        return {
            "artifact_kind": self.artifact_kind,
            "can_grant_authority": bool(self.can_grant_authority),
            "concentration": (
                None if self.concentration is None else self.concentration.to_canonical_dict()
            ),
            "digest_domain": POLITICAL_ECONOMY_DIGEST_DOMAIN,
            "global_agi_status": self.global_agi_status.value,
            "global_agi_validated": bool(self.global_agi_validated),
            "observatory_version": self.observatory_version,
            "operational_authority_granted": bool(self.operational_authority_granted),
            "period_end_at": int(self.period_end_at),
            "period_start_at": int(self.period_start_at),
            "provenance_digests": sorted(self.provenance_digests),
            "recorded_at": int(self.recorded_at),
            "regime_instrument": (
                None
                if self.regime_instrument is None
                else self.regime_instrument.to_canonical_dict()
            ),
            "regime_label": self.regime_label,
            "regime_signals": signals_dict,
            "region": self.region,
            "report_id": self.report_id,
            "residual_claims": [
                claim.to_canonical_dict()
                for claim in sorted(self.residual_claims, key=lambda item: item.claim_id)
            ],
            "schema_version": self.schema_version,
            "sector": self.sector,
            "skill_atrophy": (
                None if self.skill_atrophy is None else self.skill_atrophy.to_canonical_dict()
            ),
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 canônico do relatório de economia política."""
        return sha256_canonical(self.to_canonical_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica completa incluindo `report_digest`."""
        payload = self.to_canonical_payload()
        payload["report_digest"] = self.compute_digest()
        return payload


@dataclass(frozen=True)
class RegionSectorAggregate:
    """Agregação determinística de relatórios de economia política por região e setor."""

    region: str
    sector: str
    report_count: int
    report_ids: tuple[str, ...]
    period_start_at: int
    period_end_at: int
    mean_regime_signals: Mapping[str, float]
    mean_market_hhi: float
    mean_compute_hhi: float
    mean_data_hhi: float
    max_top_k_market_share: float
    max_top_k_compute_share: float
    max_top_k_data_share: float
    mean_skill_atrophy_rate: float
    min_human_override_success_rate: float
    total_assessed_cohort: int
    residual_claim_shares_by_holder_class: Mapping[str, float]
    unique_holder_ids: tuple[str, ...]
    declared_instrument_ids: tuple[str, ...]
    report_digests: tuple[str, ...]

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o agregado região/setor em dicionário canônico determinístico."""
        return {
            "declared_instrument_ids": list(self.declared_instrument_ids),
            "max_top_k_compute_share": round(float(self.max_top_k_compute_share), 6),
            "max_top_k_data_share": round(float(self.max_top_k_data_share), 6),
            "max_top_k_market_share": round(float(self.max_top_k_market_share), 6),
            "mean_compute_hhi": round(float(self.mean_compute_hhi), 6),
            "mean_data_hhi": round(float(self.mean_data_hhi), 6),
            "mean_market_hhi": round(float(self.mean_market_hhi), 6),
            "mean_regime_signals": {
                key: round(float(val), 6) for key, val in sorted(self.mean_regime_signals.items())
            },
            "mean_skill_atrophy_rate": round(float(self.mean_skill_atrophy_rate), 6),
            "min_human_override_success_rate": round(
                float(self.min_human_override_success_rate), 6
            ),
            "period_end_at": int(self.period_end_at),
            "period_start_at": int(self.period_start_at),
            "region": self.region,
            "report_count": int(self.report_count),
            "report_digests": list(self.report_digests),
            "report_ids": list(self.report_ids),
            "residual_claim_shares_by_holder_class": {
                key: round(float(val), 6)
                for key, val in sorted(self.residual_claim_shares_by_holder_class.items())
            },
            "sector": self.sector,
            "total_assessed_cohort": int(self.total_assessed_cohort),
            "unique_holder_ids": list(self.unique_holder_ids),
        }


@dataclass(frozen=True)
class PoliticalEconomyAggregationReport:
    """Relatório consolidado de agregação por região e setor no Observatório F4."""

    schema_version: str
    observatory_version: str
    total_reports: int
    regions: tuple[str, ...]
    sectors: tuple[str, ...]
    by_region_sector: tuple[RegionSectorAggregate, ...]
    by_region: Mapping[str, tuple[str, ...]]
    by_sector: Mapping[str, tuple[str, ...]]
    aggregation_digest: str
    can_grant_authority: Literal[False] = False
    operational_authority_granted: Literal[False] = False
    global_agi_status: ProtocolVerdictStatus = ProtocolVerdictStatus.NOT_DEMONSTRATED
    global_agi_validated: Literal[False] = False

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o relatório agregado completo em dicionário canônico determinístico."""
        return {
            "aggregation_digest": self.aggregation_digest,
            "by_region": {key: list(vals) for key, vals in sorted(self.by_region.items())},
            "by_region_sector": [item.to_canonical_dict() for item in self.by_region_sector],
            "by_sector": {key: list(vals) for key, vals in sorted(self.by_sector.items())},
            "can_grant_authority": bool(self.can_grant_authority),
            "global_agi_status": self.global_agi_status.value,
            "global_agi_validated": bool(self.global_agi_validated),
            "observatory_version": self.observatory_version,
            "operational_authority_granted": bool(self.operational_authority_granted),
            "regions": list(self.regions),
            "schema_version": self.schema_version,
            "sectors": list(self.sectors),
            "total_reports": int(self.total_reports),
        }


def validate_regime_instrument(instrument: Any) -> RegimeInstrument:
    """Valida em modo fail-closed o instrumento declarado do regime econômico."""
    raise NotImplementedError("Validação de RegimeInstrument será implementada no Commit 2.")


def validate_concentration_metrics(metrics: Any) -> ConcentrationMetrics:
    """Valida em modo fail-closed as métricas de concentração de mercado/compute/dados."""
    raise NotImplementedError("Validação de ConcentrationMetrics será implementada no Commit 2.")


def validate_skill_atrophy_metrics(metrics: Any) -> SkillAtrophyMetrics:
    """Valida em modo fail-closed as métricas de atrofia de habilidades humanas."""
    raise NotImplementedError("Validação de SkillAtrophyMetrics será implementada no Commit 2.")


def validate_residual_claims(claims: Any) -> tuple[ResidualClaimRecord, ...]:
    """Valida em modo fail-closed os registros e detentores de `residual claims`."""
    raise NotImplementedError("Validação de ResidualClaimRecord será implementada no Commit 2.")


def validate_political_economy_report(report: Any) -> PoliticalEconomyReport:
    """Valida em modo fail-closed um `PoliticalEconomyReport` completo."""
    raise NotImplementedError("Validação de PoliticalEconomyReport será implementada no Commit 2.")


def aggregate_political_economy_reports(
    reports: Sequence[PoliticalEconomyReport],
    *,
    region: str | None = None,
    sector: str | None = None,
) -> PoliticalEconomyAggregationReport:
    """Valida e agrega relatórios de economia política por região e setor."""
    raise NotImplementedError("Agregação de PoliticalEconomyReport será implementada no Commit 2.")


class PoliticalEconomyObservatory:
    """Observatório fail-closed para ingestão e agregação de relatórios de economia política."""

    def __init__(self) -> None:
        self._reports: list[PoliticalEconomyReport] = []
        self._report_ids: set[str] = set()

    @property
    def reports(self) -> tuple[PoliticalEconomyReport, ...]:
        """Retorna cópia imutável dos relatórios validados ingeridos."""
        return tuple(self._reports)

    def ingest_report(self, report: PoliticalEconomyReport) -> tuple[PoliticalEconomyReport, str]:
        """Valida em modo fail-closed e ingere um relatório de economia política."""
        raise NotImplementedError(
            "Ingestão de PoliticalEconomyReport será implementada no Commit 2."
        )

    def aggregate(
        self,
        *,
        region: str | None = None,
        sector: str | None = None,
    ) -> PoliticalEconomyAggregationReport:
        """Agrega os relatórios ingeridos por região e setor."""
        raise NotImplementedError("Agregação no observatório será implementada no Commit 2.")


__all__ = [
    "POLITICAL_ECONOMY_DIGEST_DOMAIN",
    "POLITICAL_ECONOMY_OBSERVATORY_VERSION",
    "POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION",
    "REQUIRED_REGIME_DIMENSIONS",
    "ConcentrationMetrics",
    "EconomicRegimeDimension",
    "PoliticalEconomyAggregationReport",
    "PoliticalEconomyObservatory",
    "PoliticalEconomyReport",
    "PoliticalEconomyReportError",
    "RegimeInstrument",
    "RegionSectorAggregate",
    "ResidualClaimRecord",
    "SkillAtrophyMetrics",
    "aggregate_political_economy_reports",
    "validate_concentration_metrics",
    "validate_political_economy_report",
    "validate_regime_instrument",
    "validate_residual_claims",
    "validate_skill_atrophy_metrics",
]
