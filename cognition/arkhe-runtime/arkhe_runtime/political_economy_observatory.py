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

import importlib.util
import math
import sys
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
from pathlib import Path
from types import ModuleType
from typing import Any, Literal
from urllib.parse import urlparse

from arkhe_runtime.agi_eval_protocol import ProtocolVerdictStatus
from arkhe_runtime.eval_receipt import sha256_canonical
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
    ForecastRecord,
    sha256_jcs_canonical,
)

POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION = "arkhe.f4.political-economy-observatory.v1"
POLITICAL_ECONOMY_DIGEST_DOMAIN = "ARKHE:F4:POLITICAL_ECONOMY_REPORT:v1"
POLITICAL_ECONOMY_OBSERVATORY_VERSION = "arkhe.f4.avc-viability-observatory.v1"
POL_G2_SCHEMA_VERSION = "arkhe.pol-g2.economic-regime.v1"
POL_G2_EVIDENCE_SCHEMA = "arkhe-evidence-political-economy-regime-observation/v1"
POL_G2_REQUIRED_DIMENSIONS: tuple[str, ...] = (
    "adoption",
    "employment",
    "wages",
    "concentration",
)
POL_G1_BPS_MAX = 10_000
POL_G1_FORBIDDEN_UNSEGMENTED_CODES: frozenset[str] = frozenset(
    {
        "",
        "001",
        "ALL",
        "ANY",
        "GLOBAL",
        "WORLD",
        "UNSEGMENTED",
        "UNKNOWN",
        "GENERAL",
        "N/A",
        "NA",
        "NONE",
        "TBD",
        "TODO",
        "PLACEHOLDER",
    }
)


class PowerConcentrationDimension(str, Enum):
    """Dimensões obrigatórias de concentração de poder avaliadas em POL-G1."""

    MARKET_SHARE = "market_share"
    COMPUTE_CONTROL = "compute_control"
    DATA_CONTROL = "data_control"
    BARGAINING_POWER = "bargaining_power"


REQUIRED_CONCENTRATION_DIMENSIONS: frozenset[PowerConcentrationDimension] = frozenset(
    {
        PowerConcentrationDimension.MARKET_SHARE,
        PowerConcentrationDimension.COMPUTE_CONTROL,
        PowerConcentrationDimension.DATA_CONTROL,
        PowerConcentrationDimension.BARGAINING_POWER,
    }
)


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


class EconomicRegimeKind(str, Enum):
    """Classificação empírica determinística do regime econômico observado (POL-G2)."""

    BASELINE_STABLE = "BASELINE_STABLE"
    DIFFUSION_AUGMENTATION = "DIFFUSION_AUGMENTATION"
    DISPLACEMENT_TRANSITION = "DISPLACEMENT_TRANSITION"
    CONCENTRATION_SHOCK = "CONCENTRATION_SHOCK"
    INDETERMINATE = "INDETERMINATE"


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


class PoliticalEconomyRegimeError(ExperimentContractError):
    """Rejeição fail-closed do gate POL-G2 (Identificação de Regime Econômico)."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "pol_g2_economic_regime_violation",
        invariant: str = "F0-I08",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


_POL_G2_FORBIDDEN_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "todo",
        "tbd",
        "placeholder",
        "fixture",
        "synthetic",
        "sintetic",
        "example",
        "exemplo",
        "mock",
        "dummy",
        "fake",
        "n/a",
        "none",
        "null",
        "unknown",
    }
)
_POL_G2_ALLOWED_URI_SCHEMES: frozenset[str] = frozenset({"https", "doi", "urn"})
_POL_G2_FORBIDDEN_HOSTS: frozenset[str] = frozenset(
    {"example.com", "example.org", "example.net", "localhost", "127.0.0.1", "0.0.0.0"}
)
_POL_G2_DIMENSION_BOUNDS: Mapping[str, tuple[float, float]] = {
    "adoption": (0.0, 1.0),
    "employment": (-1.0, 1.0),
    "wages": (-1.0, 1.0),
    "concentration": (0.0, 1.0),
}


def _load_release_governance_contract() -> ModuleType:
    """Carrega o contrato canônico `scripts/release_governance_contract.py` (fonte única POL-G2)."""
    existing = sys.modules.get("release_governance_contract")
    if existing is not None and hasattr(existing, "classify_pol_g2_regime"):
        return existing
    contract_path = (
        Path(__file__).resolve().parents[3] / "scripts" / "release_governance_contract.py"
    )
    if not contract_path.is_file():
        raise PoliticalEconomyRegimeError(
            f"Contrato canônico POL-G2 ausente: {contract_path}",
            reason="missing_release_governance_contract",
            invariant="F0-I08",
        )
    spec = importlib.util.spec_from_file_location("release_governance_contract", contract_path)
    if spec is None or spec.loader is None:
        raise PoliticalEconomyRegimeError(
            f"Falha ao carregar contrato canônico POL-G2: {contract_path}",
            reason="invalid_release_governance_contract",
            invariant="F0-I08",
        )
    module = importlib.util.module_from_spec(spec)
    sys.modules["release_governance_contract"] = module
    spec.loader.exec_module(module)
    return module


def _is_pol_g2_placeholder(value: str) -> bool:
    normalized = value.strip().lower()
    if not normalized or normalized in _POL_G2_FORBIDDEN_PLACEHOLDERS:
        return True
    if normalized.startswith(("todo:", "tbd:", "placeholder:", "mock:", "fake:")):
        return True
    return any(
        token in normalized
        for token in ("placeholder", "synthetic", "fixture", "rafael-arkhe", "gate0-lab")
    )


def _require_pol_g2_non_placeholder_str(
    value: Any,
    field_name: str,
    *,
    min_length: int = 1,
    reason: str = "invalid_pol_g2_field",
) -> str:
    if not isinstance(value, str) or len(value.strip()) < min_length:
        raise PoliticalEconomyRegimeError(
            f"Campo obrigatório '{field_name}' ausente ou inválido em POL-G2 (mínimo {min_length} caracteres).",
            reason=reason,
            invariant="F0-I08",
        )
    cleaned = value.strip()
    if _is_pol_g2_placeholder(cleaned):
        raise PoliticalEconomyRegimeError(
            f"Placeholder ou valor sintético rejeitado em '{field_name}' (POL-G2): {cleaned!r}.",
            reason="pol_g2_placeholder_rejected",
            invariant="F0-I08",
        )
    return cleaned


def _parse_pol_g2_utc_iso8601(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise PoliticalEconomyRegimeError(
            f"Timestamp UTC ISO-8601 obrigatório ausente em '{field_name}' (POL-G2).",
            reason="invalid_pol_g2_timestamp",
            invariant="F0-I08",
        )
    raw = value.strip()
    normalized = raw[:-1] + "+00:00" if raw.endswith("Z") else raw
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise PoliticalEconomyRegimeError(
            f"Timestamp UTC ISO-8601 inválido em '{field_name}': {raw!r}.",
            reason="invalid_pol_g2_timestamp",
            invariant="F0-I08",
        ) from exc
    offset = dt.utcoffset()
    if dt.tzinfo is None or offset is None or offset.total_seconds() != 0:
        raise PoliticalEconomyRegimeError(
            f"Timestamp em '{field_name}' deve estar explicitamente em UTC: {raw!r}.",
            reason="invalid_pol_g2_timestamp",
            invariant="F0-I08",
        )
    return dt


def _validate_pol_g2_source_uri(value: Any) -> str:
    uri = _require_pol_g2_non_placeholder_str(
        value,
        "source_uri",
        min_length=8,
        reason="invalid_measurement_instrument",
    )
    parsed = urlparse(uri)
    scheme = parsed.scheme.lower()
    if scheme not in _POL_G2_ALLOWED_URI_SCHEMES:
        raise PoliticalEconomyRegimeError(
            f"Esquema de URI não suportado em measurement_instrument.source_uri: {scheme!r} "
            f"(permitidos: {sorted(_POL_G2_ALLOWED_URI_SCHEMES)}).",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    if scheme == "https":
        host = (parsed.hostname or "").lower()
        if not host or host in _POL_G2_FORBIDDEN_HOSTS or host.endswith(".example.com"):
            raise PoliticalEconomyRegimeError(
                f"Host inválido ou de exemplo em measurement_instrument.source_uri: {host!r}.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
    elif not parsed.path.strip():
        raise PoliticalEconomyRegimeError(
            f"Identificador vazio em measurement_instrument.source_uri: {uri!r}.",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    return uri


def _validate_pol_g2_collection_window(value: Any) -> str:
    if not isinstance(value, str) or "/" not in value:
        raise PoliticalEconomyRegimeError(
            "measurement_instrument.collection_window_utc deve ser um intervalo ISO-8601 UTC '<inicio>/<fim>'.",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    parts = value.strip().split("/")
    if len(parts) != 2:
        raise PoliticalEconomyRegimeError(
            "measurement_instrument.collection_window_utc deve conter exatamente início e fim separados por '/'.",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    start_dt = _parse_pol_g2_utc_iso8601(parts[0], "collection_window_utc.start")
    end_dt = _parse_pol_g2_utc_iso8601(parts[1], "collection_window_utc.end")
    if end_dt <= start_dt:
        raise PoliticalEconomyRegimeError(
            f"Janela de coleta invertida ou vazia em collection_window_utc: {value!r}.",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    return f"{parts[0].strip()}/{parts[1].strip()}"


def _is_forecast_artifact(artifact: Any) -> bool:
    if isinstance(artifact, ForecastRecord):
        return True
    kind = getattr(artifact, "kind", None)
    artifact_kind = getattr(artifact, "artifact_kind", None)
    if kind == ArtifactKind.FORECAST.value or artifact_kind == ArtifactKind.FORECAST.value:
        return True
    if isinstance(artifact, Mapping):
        raw_kind = artifact.get("kind") or artifact.get("artifact_kind")
        if raw_kind == ArtifactKind.FORECAST.value:
            return True
    return False


_DEFAULT_COVERED_DIMENSIONS: tuple[EconomicRegimeDimension, ...] = (
    EconomicRegimeDimension.ADOPTION,
    EconomicRegimeDimension.EMPLOYMENT,
    EconomicRegimeDimension.WAGES,
    EconomicRegimeDimension.CONCENTRATION,
)


@dataclass(frozen=True)
class EmpiricalRegimeInstrument:
    """Abstração única e tipada de instrumento empírico de regime econômico (POL-G2).

    Unifica os metadados declarados de relatório (`PoliticalEconomyReport`) e a
    especificação de medição empírica (`EconomicRegimeObservation`) sem duplicidade
    de tipos, preservando serialização canônica determinística e digest RFC 8785.
    """

    instrument_id: str
    source_uri: str
    methodology: str
    instrument_name: str | None = None
    covered_dimensions: tuple[EconomicRegimeDimension, ...] = _DEFAULT_COVERED_DIMENSIONS
    instrument_digest: str | None = None
    economic_regime: str = "observed_empirical"
    cadence_days: int | None = None
    unit: str | None = None
    uncertainty_bps: int | None = None
    collection_window_utc: str | None = None

    def has_measurement_spec(self) -> bool:
        """Indica se todos os campos de medição POL-G2 estão preenchidos."""
        return (
            self.cadence_days is not None
            and self.unit is not None
            and self.uncertainty_bps is not None
            and self.collection_window_utc is not None
        )

    def has_report_metadata(self) -> bool:
        """Indica se os metadados obrigatórios de `PoliticalEconomyReport` estão preenchidos."""
        return self.instrument_name is not None and self.instrument_digest is not None

    def to_report_dict(self) -> dict[str, Any]:
        """Serializa os 7 campos canônicos do instrumento para `PoliticalEconomyReport`."""
        dims = sorted(
            dim.value if isinstance(dim, EconomicRegimeDimension) else str(dim)
            for dim in self.covered_dimensions
        )
        return {
            "covered_dimensions": dims,
            "economic_regime": self.economic_regime,
            "instrument_digest": self.instrument_digest,
            "instrument_id": self.instrument_id,
            "instrument_name": self.instrument_name,
            "methodology": self.methodology,
            "source_uri": self.source_uri,
        }

    def to_measurement_dict(self) -> dict[str, Any]:
        """Serializa os 7 campos canônicos fechados do instrumento de medição POL-G2."""
        if not self.has_measurement_spec():
            raise PoliticalEconomyRegimeError(
                "EmpiricalRegimeInstrument exige cadence_days, unit, uncertainty_bps e "
                "collection_window_utc para serialização POL-G2.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        assert self.cadence_days is not None
        assert self.uncertainty_bps is not None
        return {
            "cadence_days": int(self.cadence_days),
            "collection_window_utc": self.collection_window_utc,
            "instrument_id": self.instrument_id,
            "methodology": self.methodology,
            "source_uri": self.source_uri,
            "uncertainty_bps": int(self.uncertainty_bps),
            "unit": self.unit,
        }

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística preservando paridade de schema."""
        if self.has_measurement_spec():
            return self.to_measurement_dict()
        return self.to_report_dict()

    def with_measurement_spec(
        self,
        *,
        cadence_days: int,
        unit: str,
        uncertainty_bps: int,
        collection_window_utc: str,
    ) -> EmpiricalRegimeInstrument:
        """Retorna cópia unificada enriquecida com especificação de medição POL-G2 sem perda."""
        return replace(
            self,
            cadence_days=cadence_days,
            unit=unit,
            uncertainty_bps=uncertainty_bps,
            collection_window_utc=collection_window_utc,
        ).validate()

    def with_report_metadata(
        self,
        *,
        instrument_name: str,
        instrument_digest: str | None = None,
        covered_dimensions: tuple[EconomicRegimeDimension, ...] = _DEFAULT_COVERED_DIMENSIONS,
        economic_regime: str = "observed_empirical",
    ) -> EmpiricalRegimeInstrument:
        """Retorna cópia unificada enriquecida com metadados de `PoliticalEconomyReport` sem perda."""
        resolved_digest = instrument_digest
        if resolved_digest is None and self.has_measurement_spec():
            resolved_digest = sha256_jcs_canonical(self.to_measurement_dict())
        enriched = replace(
            self,
            instrument_name=instrument_name,
            instrument_digest=resolved_digest,
            covered_dimensions=tuple(covered_dimensions),
            economic_regime=economic_regime,
        )
        return validate_regime_instrument(enriched)

    @classmethod
    def from_measurement_dict(
        cls,
        data: Mapping[str, Any],
        *,
        instrument_name: str | None = None,
        covered_dimensions: tuple[EconomicRegimeDimension, ...] = _DEFAULT_COVERED_DIMENSIONS,
        instrument_digest: str | None = None,
        economic_regime: str = "observed_empirical",
    ) -> EmpiricalRegimeInstrument:
        """Reconstrói um instrumento validado a partir do objeto fechado POL-G2."""
        if not isinstance(data, Mapping):
            raise PoliticalEconomyRegimeError(
                "measurement_instrument deve ser um mapeamento JSON válido (POL-G2).",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        return cls(
            instrument_id=data.get("instrument_id"),  # type: ignore[arg-type]
            source_uri=data.get("source_uri"),  # type: ignore[arg-type]
            methodology=data.get("methodology"),  # type: ignore[arg-type]
            instrument_name=instrument_name,
            covered_dimensions=tuple(covered_dimensions),
            instrument_digest=instrument_digest,
            economic_regime=economic_regime,
            cadence_days=data.get("cadence_days"),
            unit=data.get("unit"),
            uncertainty_bps=data.get("uncertainty_bps"),
            collection_window_utc=data.get("collection_window_utc"),
        ).validate()

    @classmethod
    def from_report_dict(
        cls,
        data: Mapping[str, Any],
        *,
        cadence_days: int | None = None,
        unit: str | None = None,
        uncertainty_bps: int | None = None,
        collection_window_utc: str | None = None,
    ) -> EmpiricalRegimeInstrument:
        """Reconstrói um instrumento validado a partir da visão `PoliticalEconomyReport`."""
        if not isinstance(data, Mapping):
            raise PoliticalEconomyReportError(
                "regime_instrument deve ser um mapeamento JSON válido.",
                reason="invalid_regime_instrument",
                invariant="F0-I05",
            )
        raw_dims = data.get("covered_dimensions")
        dims: tuple[EconomicRegimeDimension, ...] = (
            tuple(_parse_regime_dimension(dim) for dim in raw_dims)
            if isinstance(raw_dims, Sequence) and not isinstance(raw_dims, (str, bytes))
            else ()
        )
        inst = cls(
            instrument_id=data.get("instrument_id"),  # type: ignore[arg-type]
            source_uri=data.get("source_uri"),  # type: ignore[arg-type]
            methodology=data.get("methodology"),  # type: ignore[arg-type]
            instrument_name=data.get("instrument_name"),
            covered_dimensions=dims,
            instrument_digest=data.get("instrument_digest"),
            economic_regime=data.get("economic_regime", "observed_empirical"),
            cadence_days=cadence_days,
            unit=unit,
            uncertainty_bps=uncertainty_bps,
            collection_window_utc=collection_window_utc,
        )
        return validate_regime_instrument(inst)

    def validate(self) -> EmpiricalRegimeInstrument:
        """Valida em modo fail-closed todos os 7 campos de medição empírica (POL-G2), preservando metadados."""
        clean_id = _require_pol_g2_non_placeholder_str(
            self.instrument_id,
            "instrument_id",
            min_length=3,
            reason="invalid_measurement_instrument",
        )
        clean_uri = _validate_pol_g2_source_uri(self.source_uri)
        clean_methodology = _require_pol_g2_non_placeholder_str(
            self.methodology,
            "methodology",
            min_length=5,
            reason="invalid_measurement_instrument",
        )
        if isinstance(self.cadence_days, bool) or not isinstance(self.cadence_days, int):
            raise PoliticalEconomyRegimeError(
                "measurement_instrument.cadence_days deve ser um inteiro positivo.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        if self.cadence_days < 1 or self.cadence_days > 3660:
            raise PoliticalEconomyRegimeError(
                f"measurement_instrument.cadence_days fora do intervalo [1, 3660]: {self.cadence_days}.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        clean_unit = _require_pol_g2_non_placeholder_str(
            self.unit,
            "unit",
            min_length=1,
            reason="invalid_measurement_instrument",
        )
        if isinstance(self.uncertainty_bps, bool) or not isinstance(self.uncertainty_bps, int):
            raise PoliticalEconomyRegimeError(
                "measurement_instrument.uncertainty_bps deve ser um inteiro em [0, 10000].",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        if self.uncertainty_bps < 0 or self.uncertainty_bps > 10_000:
            raise PoliticalEconomyRegimeError(
                f"measurement_instrument.uncertainty_bps fora do intervalo [0, 10000]: {self.uncertainty_bps}.",
                reason="invalid_measurement_instrument",
                invariant="F0-I08",
            )
        clean_window = _validate_pol_g2_collection_window(self.collection_window_utc)
        return EmpiricalRegimeInstrument(
            instrument_id=clean_id,
            source_uri=clean_uri,
            methodology=clean_methodology,
            instrument_name=self.instrument_name,
            covered_dimensions=self.covered_dimensions,
            instrument_digest=self.instrument_digest,
            economic_regime=self.economic_regime,
            cadence_days=self.cadence_days,
            unit=clean_unit,
            uncertainty_bps=self.uncertainty_bps,
            collection_window_utc=clean_window,
        )


# Aliases canônicos de compatibilidade para o instrumento empírico unificado (POL-G2).
RegimeInstrument = EmpiricalRegimeInstrument
MeasurementInstrument = EmpiricalRegimeInstrument


@dataclass(frozen=True)
class EconomicRegimeObservation:
    """Observação empírica fail-closed de regime econômico nas 4 dimensões POL-G2 (F0-I08)."""

    observation_id: str
    regime_kind: EconomicRegimeKind
    adoption: float
    employment: float
    wages: float
    concentration: float
    instrument: EmpiricalRegimeInstrument
    observed_at_utc: str
    observation_digest: str
    schema_version: str = POL_G2_SCHEMA_VERSION
    artifact_kind: Literal["measurement"] = ArtifactKind.MEASUREMENT.value
    counts_as_forecast: Literal[False] = False
    can_grant_authority: Literal[False] = False
    source_artifact_digests: tuple[str, ...] = ()

    @property
    def dimensions(self) -> dict[str, float]:
        """Retorna o mapa fechado das 4 dimensões econômicas obrigatórias."""
        return {
            "adoption": round(float(self.adoption), 6),
            "employment": round(float(self.employment), 6),
            "wages": round(float(self.wages), 6),
            "concentration": round(float(self.concentration), 6),
        }

    def to_canonical_payload(self) -> dict[str, Any]:
        """Retorna payload canônico determinístico sem `observation_digest`."""
        return {
            "artifact_kind": self.artifact_kind,
            "can_grant_authority": bool(self.can_grant_authority),
            "counts_as_forecast": bool(self.counts_as_forecast),
            "dimensions": self.dimensions,
            "measurement_instrument": self.instrument.to_measurement_dict(),
            "observation_id": self.observation_id,
            "observed_at_utc": self.observed_at_utc,
            "regime_kind": self.regime_kind.value,
            "schema_version": self.schema_version,
            "source_artifact_digests": list(self.source_artifact_digests),
        }

    def compute_digest(self) -> str:
        """Calcula o digest SHA-256 canônico via `UTF-8 -> NFC -> RFC 8785 JCS`."""
        return sha256_jcs_canonical(self.to_canonical_payload())

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica completa incluindo `observation_digest`."""
        payload = self.to_canonical_payload()
        payload["observation_digest"] = self.observation_digest
        return payload


def _classify_economic_regime_pol_g2(
    *,
    adoption: float,
    employment: float,
    wages: float,
    concentration: float,
    uncertainty_bps: int,
) -> EconomicRegimeKind:
    """Delega a classificação determinística de regime POL-G2 ao contrato canônico."""
    contract = _load_release_governance_contract()
    regime_label = contract.classify_pol_g2_regime(
        {
            "adoption": adoption,
            "employment": employment,
            "wages": wages,
            "concentration": concentration,
        },
        uncertainty_bps,
    )
    return EconomicRegimeKind(regime_label)


def identify_economic_regime_pol_g2(
    *,
    observation_id: str,
    dimensions: Mapping[str, float] | Any,
    instrument: EmpiricalRegimeInstrument | None,
    observed_at_utc: str,
    artifact_kind: ArtifactKind | str = ArtifactKind.MEASUREMENT,
    source_artifacts: Sequence[Any] = (),
) -> EconomicRegimeObservation:
    """Identifica o regime econômico observado em modo fail-closed (POL-G2, F0-I08)."""
    raw_kind = artifact_kind.value if isinstance(artifact_kind, ArtifactKind) else artifact_kind
    if raw_kind != ArtifactKind.MEASUREMENT.value:
        raise PoliticalEconomyRegimeError(
            f"POL-G2 exige estritamente artifact_kind={ArtifactKind.MEASUREMENT.value!r} "
            f"(recebido {raw_kind!r}); previsões nunca contam como regime observado (F0-I08).",
            reason="forecast_masquerading_as_observed_regime",
            invariant="F0-I08",
        )

    if _is_forecast_artifact(dimensions):
        raise PoliticalEconomyRegimeError(
            "ForecastRecord/artefato de previsão rejeitado como observação de regime econômico (F0-I08).",
            reason="forecast_masquerading_as_observed_regime",
            invariant="F0-I08",
        )

    collected_digests: list[str] = []
    for idx, artifact in enumerate(source_artifacts):
        if _is_forecast_artifact(artifact):
            raise PoliticalEconomyRegimeError(
                f"Artefato de origem [{idx}] é uma previsão (kind='forecast') e não pode embasar "
                "identificação de regime observado POL-G2 (F0-I08).",
                reason="forecast_masquerading_as_observed_regime",
                invariant="F0-I08",
            )
        digest = getattr(artifact, "measurement_digest", None)
        if isinstance(digest, str) and len(digest) == 64:
            collected_digests.append(digest)

    if instrument is None:
        raise PoliticalEconomyRegimeError(
            "POL-G2 exige declaração explícita de EmpiricalRegimeInstrument (recebido None).",
            reason="missing_measurement_instrument",
            invariant="F0-I08",
        )
    if not isinstance(instrument, EmpiricalRegimeInstrument):
        raise PoliticalEconomyRegimeError(
            f"POL-G2 exige instância tipada de EmpiricalRegimeInstrument (recebido {type(instrument).__name__}).",
            reason="invalid_measurement_instrument",
            invariant="F0-I08",
        )
    validated_instrument = instrument.validate()
    assert validated_instrument.uncertainty_bps is not None

    clean_obs_id = _require_pol_g2_non_placeholder_str(
        observation_id,
        "observation_id",
        min_length=3,
        reason="invalid_observation_id",
    )
    _parse_pol_g2_utc_iso8601(observed_at_utc, "observed_at_utc")
    clean_observed_at = observed_at_utc.strip()

    if not isinstance(dimensions, Mapping):
        raise PoliticalEconomyRegimeError(
            f"dimensions deve ser um mapeamento com as 4 dimensões obrigatórias {POL_G2_REQUIRED_DIMENSIONS}.",
            reason="invalid_economic_dimensions",
            invariant="F0-I08",
        )

    dim_keys = set(dimensions.keys())
    required_keys = set(POL_G2_REQUIRED_DIMENSIONS)
    missing_dims = sorted(required_keys - dim_keys)
    if missing_dims:
        raise PoliticalEconomyRegimeError(
            f"Dimensões econômicas obrigatórias ausentes em POL-G2: {missing_dims}.",
            reason="missing_economic_dimensions",
            invariant="F0-I08",
        )
    extra_dims = sorted(dim_keys - required_keys)
    if extra_dims:
        raise PoliticalEconomyRegimeError(
            f"Dimensões não declaradas no contrato fechado POL-G2: {extra_dims}.",
            reason="unexpected_economic_dimensions",
            invariant="F0-I08",
        )

    parsed_dims: dict[str, float] = {}
    for dim_name in POL_G2_REQUIRED_DIMENSIONS:
        raw_val = dimensions[dim_name]
        if _is_forecast_artifact(raw_val):
            raise PoliticalEconomyRegimeError(
                f"Dimensão '{dim_name}' recebeu artefato de previsão em vez de medição observada (F0-I08).",
                reason="forecast_masquerading_as_observed_regime",
                invariant="F0-I08",
            )
        if isinstance(raw_val, bool) or not isinstance(raw_val, (int, float)):
            raise PoliticalEconomyRegimeError(
                f"Dimensão '{dim_name}' deve ser numérica finita (recebido {type(raw_val).__name__}).",
                reason="invalid_economic_dimension_value",
                invariant="F0-I08",
            )
        val = float(raw_val)
        if not math.isfinite(val):
            raise PoliticalEconomyRegimeError(
                f"Dimensão '{dim_name}' deve ser finita (recebido {raw_val!r}).",
                reason="invalid_economic_dimension_value",
                invariant="F0-I08",
            )
        low, high = _POL_G2_DIMENSION_BOUNDS[dim_name]
        if val < low or val > high:
            raise PoliticalEconomyRegimeError(
                f"Dimensão '{dim_name}' fora do domínio permitido [{low}, {high}]: {val}.",
                reason="economic_dimension_out_of_bounds",
                invariant="F0-I08",
            )
        parsed_dims[dim_name] = round(val, 6)

    regime_kind = _classify_economic_regime_pol_g2(
        adoption=parsed_dims["adoption"],
        employment=parsed_dims["employment"],
        wages=parsed_dims["wages"],
        concentration=parsed_dims["concentration"],
        uncertainty_bps=validated_instrument.uncertainty_bps,
    )

    draft = EconomicRegimeObservation(
        observation_id=clean_obs_id,
        regime_kind=regime_kind,
        adoption=parsed_dims["adoption"],
        employment=parsed_dims["employment"],
        wages=parsed_dims["wages"],
        concentration=parsed_dims["concentration"],
        instrument=validated_instrument,
        observed_at_utc=clean_observed_at,
        observation_digest="",
        source_artifact_digests=tuple(collected_digests),
    )
    digest = draft.compute_digest()
    return replace(draft, observation_digest=digest)


@dataclass(frozen=True)
class ConcentrationMetrics:
    """Métricas normalizadas (`[0.0, 1.0]`) nas 4 dimensões POL-G1: mercado, compute, dados e poder de barganha."""

    market_hhi: float
    compute_hhi: float
    data_hhi: float
    top_k_market_share: float
    top_k_compute_share: float
    top_k_data_share: float
    bargaining_power_hhi: float
    top_k_bargaining_power_share: float
    top_k: int = 4

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa as métricas de concentração em dicionário canônico determinístico."""
        return {
            "bargaining_power_hhi": round(float(self.bargaining_power_hhi), 6),
            "compute_hhi": round(float(self.compute_hhi), 6),
            "data_hhi": round(float(self.data_hhi), 6),
            "market_hhi": round(float(self.market_hhi), 6),
            "top_k": int(self.top_k),
            "top_k_bargaining_power_share": round(float(self.top_k_bargaining_power_share), 6),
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
    """Registro verificável de detentor e escopo de `residual claims` (POL-G3, soma = 10_000 bps)."""

    claim_id: str
    holder_id: str
    holder_class: str
    claim_scope: str
    share_fraction: float
    governance_rights: tuple[str, ...]
    provenance_digest: str
    share_bps: int | None = None

    def resolved_share_bps(self) -> int:
        """Retorna a participação em pontos-base inteiros (`1..=10_000`)."""
        if self.share_bps is not None:
            return int(self.share_bps)
        return round(float(self.share_fraction) * POL_G1_BPS_MAX)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o registro de `residual claim` em dicionário canônico determinístico."""
        return {
            "claim_id": self.claim_id,
            "claim_scope": self.claim_scope,
            "governance_rights": sorted(self.governance_rights),
            "holder_class": self.holder_class,
            "holder_id": self.holder_id,
            "provenance_digest": self.provenance_digest,
            "share_bps": self.resolved_share_bps(),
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
    regime_instrument: EmpiricalRegimeInstrument | None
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
                None if self.regime_instrument is None else self.regime_instrument.to_report_dict()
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
    mean_bargaining_power_hhi: float
    max_top_k_market_share: float
    max_top_k_compute_share: float
    max_top_k_data_share: float
    max_top_k_bargaining_power_share: float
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
            "max_top_k_bargaining_power_share": round(
                float(self.max_top_k_bargaining_power_share), 6
            ),
            "max_top_k_compute_share": round(float(self.max_top_k_compute_share), 6),
            "max_top_k_data_share": round(float(self.max_top_k_data_share), 6),
            "max_top_k_market_share": round(float(self.max_top_k_market_share), 6),
            "mean_bargaining_power_hhi": round(float(self.mean_bargaining_power_hhi), 6),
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


_HEX_CHARS = frozenset("0123456789abcdefABCDEF")
_SHARE_SUM_TOLERANCE = 1e-6


def _require_non_empty_str(
    value: Any,
    field_name: str,
    *,
    reason: str = "invalid_required_string",
    invariant: str = "F0-I05",
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PoliticalEconomyReportError(
            f"Campo obrigatório '{field_name}' deve ser string não vazia.",
            reason=reason,
            invariant=invariant,
        )
    return value.strip()


def _require_hex64(
    value: Any,
    field_name: str,
    *,
    reason: str = "invalid_sha256_digest",
    invariant: str = "F0-I03",
) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(ch not in _HEX_CHARS for ch in value):
        raise PoliticalEconomyReportError(
            f"Campo '{field_name}' deve ser digest SHA-256 hexadecimal de 64 caracteres.",
            reason=reason,
            invariant=invariant,
        )
    return value.lower()


def _require_int(
    value: Any,
    field_name: str,
    *,
    min_value: int = 0,
    reason: str = "invalid_integer_field",
    invariant: str = "F0-I05",
) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < min_value:
        raise PoliticalEconomyReportError(
            f"Campo '{field_name}' deve ser inteiro >= {min_value}.",
            reason=reason,
            invariant=invariant,
        )
    return value


def _require_finite_float(
    value: Any,
    field_name: str,
    *,
    min_value: float | None = None,
    max_value: float | None = None,
    strict_min: bool = False,
    reason: str = "invalid_numeric_field",
    invariant: str = "F0-I05",
) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PoliticalEconomyReportError(
            f"Campo '{field_name}' deve ser numérico finito.",
            reason=reason,
            invariant=invariant,
        )
    fval = float(value)
    if not math.isfinite(fval):
        raise PoliticalEconomyReportError(
            f"Campo '{field_name}' não pode ser NaN ou infinito.",
            reason=reason,
            invariant=invariant,
        )
    if min_value is not None:
        if strict_min and fval <= min_value:
            raise PoliticalEconomyReportError(
                f"Campo '{field_name}' deve ser > {min_value} (recebido {fval}).",
                reason=reason,
                invariant=invariant,
            )
        if not strict_min and fval < min_value:
            raise PoliticalEconomyReportError(
                f"Campo '{field_name}' deve ser >= {min_value} (recebido {fval}).",
                reason=reason,
                invariant=invariant,
            )
    if max_value is not None and fval > max_value:
        raise PoliticalEconomyReportError(
            f"Campo '{field_name}' deve ser <= {max_value} (recebido {fval}).",
            reason=reason,
            invariant=invariant,
        )
    return 0.0 if fval == 0.0 else fval


def _parse_regime_dimension(raw: Any) -> EconomicRegimeDimension:
    if isinstance(raw, EconomicRegimeDimension):
        return raw
    if isinstance(raw, str):
        try:
            return EconomicRegimeDimension(raw.strip())
        except ValueError as exc:
            raise PoliticalEconomyReportError(
                f"Dimensão de regime econômico desconhecida: {raw!r}.",
                reason="unknown_regime_dimension",
                invariant="F0-I05",
            ) from exc
    raise PoliticalEconomyReportError(
        f"Dimensão de regime econômico inválida: {raw!r}.",
        reason="unknown_regime_dimension",
        invariant="F0-I05",
    )


def compute_hhi_from_shares(
    entity_shares: Mapping[str, float] | Sequence[tuple[str, float]],
    *,
    top_k: int = 4,
    share_sum_tolerance: float = _SHARE_SUM_TOLERANCE,
) -> tuple[float, float]:
    """Valida participações individuais em `(0.0, 1.0]` somando `1.0` e calcula `(hhi, top_k_share)`."""
    if isinstance(entity_shares, Mapping):
        pairs: Sequence[tuple[Any, Any]] = tuple(entity_shares.items())
    elif isinstance(entity_shares, (str, bytes)) or not isinstance(entity_shares, Sequence):
        raise PoliticalEconomyReportError(
            "entity_shares deve ser mapeamento ou sequência não vazia de pares (entity_id, share).",
            reason="invalid_entity_shares",
            invariant="F0-I03",
        )
    else:
        pairs = entity_shares

    if not pairs:
        raise PoliticalEconomyReportError(
            "entity_shares não pode ser vazio.",
            reason="empty_entity_shares",
            invariant="F0-I03",
        )

    _require_int(top_k, "top_k", min_value=1, reason="invalid_concentration_metric")

    seen: set[str] = set()
    shares: list[float] = []
    total_share = 0.0
    for item in pairs:
        if isinstance(item, (str, bytes)) or not isinstance(item, Sequence) or len(item) != 2:
            raise PoliticalEconomyReportError(
                "Cada entrada de entity_shares deve ser um par (entity_id, share).",
                reason="invalid_entity_shares",
                invariant="F0-I03",
            )
        eid = _require_non_empty_str(
            item[0], "entity_id", reason="invalid_entity_id", invariant="F0-I03"
        )
        if eid in seen:
            raise PoliticalEconomyReportError(
                f"Entidade duplicada em entity_shares: {eid!r}.",
                reason="duplicate_entity_id",
                invariant="F0-I03",
            )
        seen.add(eid)
        share = _require_finite_float(
            item[1],
            f"entity_shares[{eid}]",
            min_value=0.0,
            max_value=1.0,
            strict_min=True,
            reason="invalid_concentration_metric",
            invariant="F0-I03",
        )
        shares.append(share)
        total_share += share

    if abs(total_share - 1.0) > share_sum_tolerance:
        raise PoliticalEconomyReportError(
            f"Soma das participações em entity_shares deve ser 1.0 (±{share_sum_tolerance:g}), "
            f"observado {total_share:.6f}.",
            reason="entity_shares_sum_mismatch",
            invariant="F0-I03",
        )

    desc_shares = sorted(shares, reverse=True)
    hhi = round(sum(s * s for s in desc_shares), 6)
    top_k_share = round(min(1.0, sum(desc_shares[:top_k])), 6)
    return hhi, top_k_share


def validate_regime_instrument(instrument: Any) -> EmpiricalRegimeInstrument:
    """Valida em modo fail-closed o instrumento empírico declarado do regime econômico (POL-G2)."""
    if not isinstance(instrument, EmpiricalRegimeInstrument):
        raise PoliticalEconomyReportError(
            "Relatório de regime econômico exige EmpiricalRegimeInstrument declarado válido.",
            reason="missing_regime_instrument",
            invariant="F0-I05",
        )
    _require_non_empty_str(
        instrument.instrument_id,
        "regime_instrument.instrument_id",
        reason="invalid_regime_instrument",
    )
    _require_non_empty_str(
        instrument.instrument_name,
        "regime_instrument.instrument_name",
        reason="invalid_regime_instrument",
    )
    _require_non_empty_str(
        instrument.methodology,
        "regime_instrument.methodology",
        reason="invalid_regime_instrument",
    )
    _require_non_empty_str(
        instrument.source_uri,
        "regime_instrument.source_uri",
        reason="invalid_regime_instrument",
    )
    regime_norm = _require_non_empty_str(
        instrument.economic_regime,
        "regime_instrument.economic_regime",
        reason="invalid_regime_instrument",
    )
    if regime_norm.upper() in POL_G1_FORBIDDEN_UNSEGMENTED_CODES:
        raise PoliticalEconomyReportError(
            f"economic_regime contém placeholder proibido: {instrument.economic_regime!r}.",
            reason="invalid_regime_instrument",
            invariant="F0-I05",
        )
    _require_hex64(
        instrument.instrument_digest,
        "regime_instrument.instrument_digest",
        reason="invalid_regime_instrument_digest",
        invariant="F0-I03",
    )
    if (
        isinstance(instrument.covered_dimensions, (str, bytes))
        or not isinstance(instrument.covered_dimensions, Sequence)
        or not instrument.covered_dimensions
    ):
        raise PoliticalEconomyReportError(
            "EmpiricalRegimeInstrument deve declarar covered_dimensions não vazio.",
            reason="incomplete_regime_instrument_dimensions",
            invariant="F0-I05",
        )
    parsed_dims = {_parse_regime_dimension(dim) for dim in instrument.covered_dimensions}
    missing = REQUIRED_REGIME_DIMENSIONS - parsed_dims
    if missing:
        missing_sorted = ", ".join(sorted(dim.value for dim in missing))
        raise PoliticalEconomyReportError(
            f"EmpiricalRegimeInstrument omite dimensões obrigatórias do regime: {missing_sorted}.",
            reason="incomplete_regime_instrument_dimensions",
            invariant="F0-I05",
        )
    return instrument


def validate_concentration_metrics(metrics: Any) -> ConcentrationMetrics:
    """Valida em modo fail-closed as 4 dimensões POL-G1 (mercado, compute, dados e poder de barganha)."""
    if not isinstance(metrics, ConcentrationMetrics):
        raise PoliticalEconomyReportError(
            "Relatório de economia política exige ConcentrationMetrics válidas.",
            reason="missing_concentration_metrics",
            invariant="F0-I05",
        )
    for field_name in (
        "market_hhi",
        "compute_hhi",
        "data_hhi",
        "bargaining_power_hhi",
        "top_k_market_share",
        "top_k_compute_share",
        "top_k_data_share",
        "top_k_bargaining_power_share",
    ):
        _require_finite_float(
            getattr(metrics, field_name),
            f"concentration.{field_name}",
            min_value=0.0,
            max_value=1.0,
            reason="invalid_concentration_metric",
        )
    _require_int(
        metrics.top_k,
        "concentration.top_k",
        min_value=1,
        reason="invalid_concentration_metric",
    )
    return metrics


def validate_skill_atrophy_metrics(metrics: Any) -> SkillAtrophyMetrics:
    """Valida em modo fail-closed as métricas de atrofia de habilidades humanas."""
    if not isinstance(metrics, SkillAtrophyMetrics):
        raise PoliticalEconomyReportError(
            "Relatório de economia política exige SkillAtrophyMetrics válidas.",
            reason="missing_skill_atrophy_metrics",
            invariant="F0-I05",
        )
    for field_name in (
        "baseline_proficiency",
        "observed_proficiency",
        "atrophy_rate",
        "human_override_success_rate",
    ):
        _require_finite_float(
            getattr(metrics, field_name),
            f"skill_atrophy.{field_name}",
            min_value=0.0,
            max_value=1.0,
            reason="invalid_skill_atrophy_metric",
        )
    _require_int(
        metrics.assessed_cohort_size,
        "skill_atrophy.assessed_cohort_size",
        min_value=1,
        reason="invalid_skill_atrophy_metric",
    )
    _require_int(
        metrics.measurement_window_days,
        "skill_atrophy.measurement_window_days",
        min_value=1,
        reason="invalid_skill_atrophy_metric",
    )
    return metrics


def validate_residual_claims(claims: Any) -> tuple[ResidualClaimRecord, ...]:
    """Valida em modo fail-closed os registros e detentores de `residual claims`."""
    if isinstance(claims, (str, bytes)) or not isinstance(claims, Sequence) or not claims:
        raise PoliticalEconomyReportError(
            "Relatório de economia política exige ao menos um ResidualClaimRecord com detentor.",
            reason="missing_residual_claims",
            invariant="F0-I05",
        )
    seen_claim_ids: set[str] = set()
    validated: list[ResidualClaimRecord] = []
    total_share = 0.0
    total_bps = 0
    for item in claims:
        if not isinstance(item, ResidualClaimRecord):
            raise PoliticalEconomyReportError(
                "Todos os itens de residual_claims devem ser instâncias de ResidualClaimRecord.",
                reason="invalid_residual_claim_record",
                invariant="F0-I05",
            )
        claim_id = _require_non_empty_str(
            item.claim_id,
            "residual_claims.claim_id",
            reason="invalid_residual_claim_field",
        )
        if claim_id in seen_claim_ids:
            raise PoliticalEconomyReportError(
                f"ResidualClaimRecord duplicado com claim_id '{claim_id}'.",
                reason="duplicate_residual_claim_id",
                invariant="F0-I05",
            )
        seen_claim_ids.add(claim_id)
        _require_non_empty_str(
            item.holder_id,
            "residual_claims.holder_id",
            reason="invalid_residual_claim_holder",
        )
        _require_non_empty_str(
            item.holder_class,
            "residual_claims.holder_class",
            reason="invalid_residual_claim_field",
        )
        _require_non_empty_str(
            item.claim_scope,
            "residual_claims.claim_scope",
            reason="invalid_residual_claim_field",
        )
        share = _require_finite_float(
            item.share_fraction,
            "residual_claims.share_fraction",
            min_value=0.0,
            max_value=1.0,
            strict_min=True,
            reason="invalid_residual_claim_share",
        )
        if item.share_bps is not None:
            claim_bps = _require_int(
                item.share_bps,
                "residual_claims.share_bps",
                min_value=1,
                reason="invalid_residual_claim_share",
            )
            if claim_bps > POL_G1_BPS_MAX:
                raise PoliticalEconomyReportError(
                    f"residual_claims.share_bps fora do intervalo [1, {POL_G1_BPS_MAX}]: {claim_bps}.",
                    reason="invalid_residual_claim_share",
                    invariant="F0-I05",
                )
            if abs(share - (claim_bps / POL_G1_BPS_MAX)) > 1e-4:
                raise PoliticalEconomyReportError(
                    f"Inconsistência entre share_fraction ({share:.6f}) e share_bps ({claim_bps}).",
                    reason="invalid_residual_claim_share",
                    invariant="F0-I05",
                )
        else:
            claim_bps = round(share * POL_G1_BPS_MAX)
            if claim_bps < 1 or claim_bps > POL_G1_BPS_MAX:
                raise PoliticalEconomyReportError(
                    f"share_fraction ({share:.6f}) resulta em share_bps inválido ({claim_bps}).",
                    reason="invalid_residual_claim_share",
                    invariant="F0-I05",
                )
        if (
            isinstance(item.governance_rights, (str, bytes))
            or not isinstance(item.governance_rights, Sequence)
            or not item.governance_rights
        ):
            raise PoliticalEconomyReportError(
                f"ResidualClaimRecord '{claim_id}' deve declarar governance_rights não vazio.",
                reason="invalid_residual_claim_governance_rights",
                invariant="F0-I05",
            )
        for right in item.governance_rights:
            _require_non_empty_str(
                right,
                "residual_claims.governance_rights",
                reason="invalid_residual_claim_governance_rights",
            )
        _require_hex64(
            item.provenance_digest,
            "residual_claims.provenance_digest",
            reason="invalid_residual_claim_provenance",
            invariant="F0-I03",
        )
        total_share += share
        total_bps += claim_bps
        validated.append(item)

    if total_share > 1.0 + _SHARE_SUM_TOLERANCE or total_bps > POL_G1_BPS_MAX:
        raise PoliticalEconomyReportError(
            f"Soma de residual_claims excede {POL_G1_BPS_MAX} bps ({total_bps} bps / {total_share:.6f}).",
            reason="residual_claim_share_overflow",
            invariant="F0-I05",
        )
    if total_bps != POL_G1_BPS_MAX:
        raise PoliticalEconomyReportError(
            f"Soma de residual_claims deve ser exatamente {POL_G1_BPS_MAX} bps (observado {total_bps} bps).",
            reason="residual_claim_bps_sum_mismatch",
            invariant="F0-I05",
        )
    return tuple(validated)


def validate_political_economy_report(report: Any) -> PoliticalEconomyReport:
    """Valida em modo fail-closed um `PoliticalEconomyReport` completo."""
    if not isinstance(report, PoliticalEconomyReport):
        raise PoliticalEconomyReportError(
            "Entrada deve ser instância válida de PoliticalEconomyReport.",
            reason="invalid_political_economy_report",
            invariant="F0-I05",
        )
    if report.schema_version != POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION:
        raise PoliticalEconomyReportError(
            f"Versão de schema incompatível: {report.schema_version!r}.",
            reason="unsupported_schema_version",
            invariant="F0-I03",
        )
    if report.observatory_version != POLITICAL_ECONOMY_OBSERVATORY_VERSION:
        raise PoliticalEconomyReportError(
            f"Versão do observatório incompatível: {report.observatory_version!r}.",
            reason="unsupported_observatory_version",
            invariant="F0-I03",
        )
    if report.artifact_kind != ArtifactKind.MEASUREMENT.value:
        raise PoliticalEconomyReportError(
            f"artifact_kind deve ser '{ArtifactKind.MEASUREMENT.value}'.",
            reason="invalid_artifact_kind",
            invariant="F0-I08",
        )
    if report.can_grant_authority is not False or report.operational_authority_granted is not False:
        raise PoliticalEconomyReportError(
            "PoliticalEconomyReport nunca pode conceder autoridade operacional (F0-I07).",
            reason="authority_grant_forbidden",
            invariant="F0-I07",
        )
    if (
        report.global_agi_validated is not False
        or report.global_agi_status is not ProtocolVerdictStatus.NOT_DEMONSTRATED
    ):
        raise PoliticalEconomyReportError(
            "PoliticalEconomyReport nunca pode validar ou declarar AGI global (F0-I02).",
            reason="global_agi_claim_forbidden",
            invariant="F0-I02",
        )

    _require_non_empty_str(report.report_id, "report_id", reason="invalid_report_id")
    region_norm = _require_non_empty_str(report.region, "region", reason="invalid_region")
    if region_norm.upper() in POL_G1_FORBIDDEN_UNSEGMENTED_CODES:
        raise PoliticalEconomyReportError(
            f"Região não segmentada ou proibida em POL-G1: {report.region!r}.",
            reason="invalid_region",
            invariant="F0-I05",
        )
    sector_norm = _require_non_empty_str(report.sector, "sector", reason="invalid_sector")
    if sector_norm.upper() in POL_G1_FORBIDDEN_UNSEGMENTED_CODES:
        raise PoliticalEconomyReportError(
            f"Setor não segmentado ou proibido em POL-G1: {report.sector!r}.",
            reason="invalid_sector",
            invariant="F0-I05",
        )
    _require_non_empty_str(report.regime_label, "regime_label", reason="invalid_regime_label")

    period_start = _require_int(
        report.period_start_at,
        "period_start_at",
        min_value=0,
        reason="invalid_report_period",
        invariant="F0-I10",
    )
    period_end = _require_int(
        report.period_end_at,
        "period_end_at",
        min_value=0,
        reason="invalid_report_period",
        invariant="F0-I10",
    )
    recorded_at = _require_int(
        report.recorded_at,
        "recorded_at",
        min_value=0,
        reason="invalid_report_period",
        invariant="F0-I10",
    )
    if period_end <= period_start:
        raise PoliticalEconomyReportError(
            "period_end_at deve ser estritamente maior que period_start_at.",
            reason="invalid_report_period",
            invariant="F0-I10",
        )
    if recorded_at < period_end:
        raise PoliticalEconomyReportError(
            "recorded_at não pode ser anterior a period_end_at.",
            reason="invalid_report_period",
            invariant="F0-I10",
        )

    if not isinstance(report.regime_signals, Mapping) or not report.regime_signals:
        raise PoliticalEconomyReportError(
            "regime_signals deve mapear todas as 4 dimensões obrigatórias do regime econômico.",
            reason="missing_regime_dimensions",
            invariant="F0-I05",
        )
    seen_dims: set[EconomicRegimeDimension] = set()
    for raw_dim, raw_val in report.regime_signals.items():
        dim = _parse_regime_dimension(raw_dim)
        if dim in seen_dims:
            raise PoliticalEconomyReportError(
                f"Dimensão de regime duplicada em regime_signals: {dim.value}.",
                reason="duplicate_regime_dimension",
                invariant="F0-I05",
            )
        _require_finite_float(
            raw_val,
            f"regime_signals.{dim.value}",
            reason="invalid_regime_signal",
        )
        seen_dims.add(dim)
    missing_dims = REQUIRED_REGIME_DIMENSIONS - seen_dims
    if missing_dims:
        missing_sorted = ", ".join(sorted(dim.value for dim in missing_dims))
        raise PoliticalEconomyReportError(
            f"regime_signals omite dimensões obrigatórias: {missing_sorted}.",
            reason="missing_regime_dimensions",
            invariant="F0-I05",
        )

    validate_regime_instrument(report.regime_instrument)
    validate_concentration_metrics(report.concentration)
    validate_skill_atrophy_metrics(report.skill_atrophy)
    validate_residual_claims(report.residual_claims)

    if (
        isinstance(report.provenance_digests, (str, bytes))
        or not isinstance(report.provenance_digests, Sequence)
        or not report.provenance_digests
    ):
        raise PoliticalEconomyReportError(
            "Relatório de economia política exige provenance_digests não vazio.",
            reason="missing_provenance_digests",
            invariant="F0-I03",
        )
    for digest in report.provenance_digests:
        _require_hex64(
            digest,
            "provenance_digests",
            reason="invalid_provenance_digest",
            invariant="F0-I03",
        )

    return report


def aggregate_political_economy_reports(
    reports: Sequence[PoliticalEconomyReport],
    *,
    region: str | None = None,
    sector: str | None = None,
) -> PoliticalEconomyAggregationReport:
    """Valida e agrega relatórios de economia política por região e setor."""
    if isinstance(reports, (str, bytes)) or not isinstance(reports, Sequence) or not reports:
        raise PoliticalEconomyReportError(
            "Agregação exige sequência não vazia de PoliticalEconomyReport válidos.",
            reason="empty_report_series",
            invariant="F0-I05",
        )

    region_filter = (
        None
        if region is None
        else _require_non_empty_str(region, "region", reason="invalid_filter_region")
    )
    sector_filter = (
        None
        if sector is None
        else _require_non_empty_str(sector, "sector", reason="invalid_filter_sector")
    )

    validated_reports: list[PoliticalEconomyReport] = []
    seen_ids: set[str] = set()
    for item in reports:
        valid = validate_political_economy_report(item)
        rid = valid.report_id.strip()
        if rid in seen_ids:
            raise PoliticalEconomyReportError(
                f"Relatório duplicado na série de agregação: report_id='{rid}'.",
                reason="duplicate_report_id",
                invariant="F0-I05",
            )
        seen_ids.add(rid)
        validated_reports.append(valid)

    filtered = [
        item
        for item in validated_reports
        if (region_filter is None or item.region.strip() == region_filter)
        and (sector_filter is None or item.sector.strip() == sector_filter)
    ]
    if not filtered:
        raise PoliticalEconomyReportError(
            "Nenhum PoliticalEconomyReport corresponde aos filtros de região/setor informados.",
            reason="no_matching_reports",
            invariant="F0-I05",
        )

    grouped: dict[tuple[str, str], list[PoliticalEconomyReport]] = defaultdict(list)
    for item in filtered:
        grouped[(item.region.strip(), item.sector.strip())].append(item)

    aggregates: list[RegionSectorAggregate] = []
    sectors_by_region: dict[str, set[str]] = defaultdict(set)
    regions_by_sector: dict[str, set[str]] = defaultdict(set)

    for grp_region, grp_sector in sorted(grouped.keys()):
        group_items = sorted(grouped[(grp_region, grp_sector)], key=lambda item: item.report_id)
        count = len(group_items)
        sectors_by_region[grp_region].add(grp_sector)
        regions_by_sector[grp_sector].add(grp_region)

        dim_sums: dict[str, float] = {dim.value: 0.0 for dim in REQUIRED_REGIME_DIMENSIONS}
        holder_class_sums: dict[str, float] = defaultdict(float)
        unique_holders: set[str] = set()
        instrument_ids: set[str] = set()
        report_digests: list[str] = []
        concentrations: list[ConcentrationMetrics] = []
        atrophies: list[SkillAtrophyMetrics] = []

        for item in group_items:
            report_digests.append(item.compute_digest())
            instrument = validate_regime_instrument(item.regime_instrument)
            conc = validate_concentration_metrics(item.concentration)
            atrophy = validate_skill_atrophy_metrics(item.skill_atrophy)
            instrument_ids.add(instrument.instrument_id.strip())
            concentrations.append(conc)
            atrophies.append(atrophy)
            for raw_dim, val in item.regime_signals.items():
                dim = _parse_regime_dimension(raw_dim)
                dim_sums[dim.value] += float(val)
            for claim in item.residual_claims:
                holder_class_sums[claim.holder_class.strip()] += float(claim.share_fraction)
                unique_holders.add(claim.holder_id.strip())

        mean_regime_signals = {
            dim_key: round(total / count, 6) for dim_key, total in sorted(dim_sums.items())
        }
        mean_holder_shares = {
            cls_key: round(total / count, 6) for cls_key, total in sorted(holder_class_sums.items())
        }

        aggregates.append(
            RegionSectorAggregate(
                region=grp_region,
                sector=grp_sector,
                report_count=count,
                report_ids=tuple(item.report_id.strip() for item in group_items),
                period_start_at=min(item.period_start_at for item in group_items),
                period_end_at=max(item.period_end_at for item in group_items),
                mean_regime_signals=mean_regime_signals,
                mean_market_hhi=round(sum(c.market_hhi for c in concentrations) / count, 6),
                mean_compute_hhi=round(sum(c.compute_hhi for c in concentrations) / count, 6),
                mean_data_hhi=round(sum(c.data_hhi for c in concentrations) / count, 6),
                mean_bargaining_power_hhi=round(
                    sum(c.bargaining_power_hhi for c in concentrations) / count, 6
                ),
                max_top_k_market_share=round(max(c.top_k_market_share for c in concentrations), 6),
                max_top_k_compute_share=round(
                    max(c.top_k_compute_share for c in concentrations), 6
                ),
                max_top_k_data_share=round(max(c.top_k_data_share for c in concentrations), 6),
                max_top_k_bargaining_power_share=round(
                    max(c.top_k_bargaining_power_share for c in concentrations), 6
                ),
                mean_skill_atrophy_rate=round(sum(a.atrophy_rate for a in atrophies) / count, 6),
                min_human_override_success_rate=round(
                    min(a.human_override_success_rate for a in atrophies), 6
                ),
                total_assessed_cohort=sum(a.assessed_cohort_size for a in atrophies),
                residual_claim_shares_by_holder_class=mean_holder_shares,
                unique_holder_ids=tuple(sorted(unique_holders)),
                declared_instrument_ids=tuple(sorted(instrument_ids)),
                report_digests=tuple(report_digests),
            )
        )

    regions_tuple = tuple(sorted(sectors_by_region.keys()))
    sectors_tuple = tuple(sorted(regions_by_sector.keys()))
    by_region_map = {key: tuple(sorted(vals)) for key, vals in sorted(sectors_by_region.items())}
    by_sector_map = {key: tuple(sorted(vals)) for key, vals in sorted(regions_by_sector.items())}

    canonical_payload = {
        "by_region": {key: list(vals) for key, vals in by_region_map.items()},
        "by_region_sector": [item.to_canonical_dict() for item in aggregates],
        "by_sector": {key: list(vals) for key, vals in by_sector_map.items()},
        "can_grant_authority": False,
        "digest_domain": POLITICAL_ECONOMY_DIGEST_DOMAIN,
        "global_agi_status": ProtocolVerdictStatus.NOT_DEMONSTRATED.value,
        "global_agi_validated": False,
        "observatory_version": POLITICAL_ECONOMY_OBSERVATORY_VERSION,
        "operational_authority_granted": False,
        "regions": list(regions_tuple),
        "schema_version": POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION,
        "sectors": list(sectors_tuple),
        "total_reports": len(filtered),
    }
    aggregation_digest = sha256_canonical(canonical_payload)

    return PoliticalEconomyAggregationReport(
        schema_version=POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION,
        observatory_version=POLITICAL_ECONOMY_OBSERVATORY_VERSION,
        total_reports=len(filtered),
        regions=regions_tuple,
        sectors=sectors_tuple,
        by_region_sector=tuple(aggregates),
        by_region=by_region_map,
        by_sector=by_sector_map,
        aggregation_digest=aggregation_digest,
    )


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
        validated = validate_political_economy_report(report)
        rid = validated.report_id.strip()
        if rid in self._report_ids:
            raise PoliticalEconomyReportError(
                f"Relatório '{rid}' já foi ingerido no observatório de economia política.",
                reason="duplicate_report_id",
                invariant="F0-I05",
            )
        self._report_ids.add(rid)
        self._reports.append(validated)
        return validated, validated.compute_digest()

    def aggregate(
        self,
        *,
        region: str | None = None,
        sector: str | None = None,
    ) -> PoliticalEconomyAggregationReport:
        """Agrega os relatórios ingeridos por região e setor."""
        return aggregate_political_economy_reports(
            self._reports,
            region=region,
            sector=sector,
        )


__all__ = [
    "POLITICAL_ECONOMY_DIGEST_DOMAIN",
    "POLITICAL_ECONOMY_OBSERVATORY_VERSION",
    "POLITICAL_ECONOMY_REPORT_SCHEMA_VERSION",
    "POL_G1_BPS_MAX",
    "POL_G1_FORBIDDEN_UNSEGMENTED_CODES",
    "POL_G2_EVIDENCE_SCHEMA",
    "POL_G2_REQUIRED_DIMENSIONS",
    "POL_G2_SCHEMA_VERSION",
    "REQUIRED_CONCENTRATION_DIMENSIONS",
    "REQUIRED_REGIME_DIMENSIONS",
    "ConcentrationMetrics",
    "EconomicRegimeDimension",
    "EconomicRegimeKind",
    "EconomicRegimeObservation",
    "EmpiricalRegimeInstrument",
    "MeasurementInstrument",
    "PoliticalEconomyAggregationReport",
    "PoliticalEconomyObservatory",
    "PoliticalEconomyRegimeError",
    "PoliticalEconomyReport",
    "PoliticalEconomyReportError",
    "PowerConcentrationDimension",
    "RegimeInstrument",
    "RegionSectorAggregate",
    "ResidualClaimRecord",
    "SkillAtrophyMetrics",
    "aggregate_political_economy_reports",
    "compute_hhi_from_shares",
    "identify_economic_regime_pol_g2",
    "validate_concentration_metrics",
    "validate_political_economy_report",
    "validate_regime_instrument",
    "validate_residual_claims",
    "validate_skill_atrophy_metrics",
]
