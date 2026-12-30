"""Contratos de domínio `emw_thz_pcm_aist` para o Reality Compiler.

Define interfaces, constantes normativas, estruturas imutáveis (``dataclass(frozen=True)``),
regras de mapeamento para ``PhysicalMeasurement`` + ``DataOrigin`` e protocolos de validação
para envelopes numéricos CST/FEM (Remon et al. 2026 — MMPA e PCR em PCM AIST) e envelopes
experimentais VNA/THz-TDS.

Reutiliza diretamente ``EpistemicCategory``, ``DataOrigin``, ``FORBIDDEN_PROMOTION_SOURCES`` e
``RealityExtension.PHYSICAL`` de ``reality_compiler.ir_contracts`` sem duplicar enumerações de
proveniência ou disciplina epistêmica.
"""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from typing import Any, Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    DIMENSIONLESS,
    FORBIDDEN_PROMOTION_SOURCES,
    PROTECTED_EMPIRICAL_CATEGORIES,
    SYNTHETIC_ORIGINS,
    CalibrationMetadata,
    DataOrigin,
    DimensionVector,
    EpistemicCategory,
    EpistemicMaturity,
    EpistemicNode,
    MeasurementQuantity,
    RawObservationRecord,
    RealityExtension,
    canonicalize_jcs,
    sha256_jcs_digest,
)

# ---------------------------------------------------------------------------
# Constantes normativas do perfil `emw_thz_pcm_aist`
# ---------------------------------------------------------------------------

EMW_THZ_PCM_AIST_PROFILE_ID = "emw_thz_pcm_aist"
EMW_THZ_PCM_AIST_SCHEMA_VERSION = "0.1.0"
REMON_2026_DOI = "10.1016/j.optlastec.2026.117560"

TARGET_EXTENSION: RealityExtension = RealityExtension.PHYSICAL
PHYSICAL_MEASUREMENT_SYMBOL_TYPE = "PhysicalMeasurement"

DIM_FREQUENCY: DimensionVector = DimensionVector(time=Fraction(-1))
THZ_TO_HZ_SCALE = 1e12

ALLOWED_EXPERIMENTAL_EVIDENCE_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.EXPERIMENT,
        DataOrigin.SENSOR,
    }
)

FORBIDDEN_EXPERIMENTAL_EVIDENCE_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SIMULATION,
        DataOrigin.THEORETICAL,
        DataOrigin.SYNTHETIC,
        DataOrigin.DERIVED,
        DataOrigin.UNKNOWN,
    }
)

NUMERICAL_ENVELOPE_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SIMULATION,
        DataOrigin.THEORETICAL,
    }
)


# ---------------------------------------------------------------------------
# Enumerações físicas específicas do domínio EMW / THz / PCM AIST
# ---------------------------------------------------------------------------


class EmwOperatingMode(str, Enum):
    """Modo operacional eletromagnético do metamaterial PCM AIST (Remon et al. 2026)."""

    MMPA = "MMPA"
    PCR = "PCR"


class PcmAistPhaseState(str, Enum):
    """Estado de fase cristalográfica do PCM AIST (Ag3In4Sb76Te17)."""

    AMORPHOUS = "amorphous"
    CRYSTALLINE = "crystalline"


class EmwAcquisitionBackend(str, Enum):
    """Backend numérico (CST/FEM) ou bancada experimental (VNA / THz-TDS)."""

    CST_FEM = "cst_fem"
    VNA = "vna"
    THZ_TDS = "thz_tds"


class VvuqEnvelopeVerdict(str, Enum):
    """Resultado determinístico da comparação VVUQ entre envelope numérico e experimental."""

    CONSISTENT_WITHIN_ENVELOPE = "CONSISTENT_WITHIN_ENVELOPE"
    DISCREPANT_OUT_OF_ENVELOPE = "DISCREPANT_OUT_OF_ENVELOPE"


# ---------------------------------------------------------------------------
# Regras de mapeamento para `PhysicalMeasurement` + `DataOrigin`
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PhysicalMeasurementMappingRule:
    """Regra declarativa de mapeamento de um artefato EMW THz para ``PhysicalMeasurement``."""

    backend: EmwAcquisitionBackend
    origin: DataOrigin
    target_extension: RealityExtension
    target_symbol_type: str
    allowed_categories: frozenset[EpistemicCategory]
    can_promote_to_experimental_evidence: bool
    requires_observation_record: bool


BACKEND_ALLOWED_ORIGINS: Mapping[EmwAcquisitionBackend, frozenset[DataOrigin]] = {
    EmwAcquisitionBackend.CST_FEM: NUMERICAL_ENVELOPE_ORIGINS,
    EmwAcquisitionBackend.VNA: ALLOWED_EXPERIMENTAL_EVIDENCE_ORIGINS,
    EmwAcquisitionBackend.THZ_TDS: ALLOWED_EXPERIMENTAL_EVIDENCE_ORIGINS,
}

PHYSICAL_MEASUREMENT_MAPPING_RULES: Mapping[
    tuple[EmwAcquisitionBackend, DataOrigin], PhysicalMeasurementMappingRule
] = {
    (EmwAcquisitionBackend.CST_FEM, DataOrigin.SIMULATION): PhysicalMeasurementMappingRule(
        backend=EmwAcquisitionBackend.CST_FEM,
        origin=DataOrigin.SIMULATION,
        target_extension=TARGET_EXTENSION,
        target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
        allowed_categories=frozenset(
            {
                EpistemicCategory.MODEL,
                EpistemicCategory.PREDICTION,
                EpistemicCategory.HYPOTHESIS,
            }
        ),
        can_promote_to_experimental_evidence=False,
        requires_observation_record=False,
    ),
    (EmwAcquisitionBackend.CST_FEM, DataOrigin.THEORETICAL): PhysicalMeasurementMappingRule(
        backend=EmwAcquisitionBackend.CST_FEM,
        origin=DataOrigin.THEORETICAL,
        target_extension=TARGET_EXTENSION,
        target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
        allowed_categories=frozenset(
            {
                EpistemicCategory.MODEL,
                EpistemicCategory.PREDICTION,
                EpistemicCategory.HYPOTHESIS,
                EpistemicCategory.ASSUMPTION,
            }
        ),
        can_promote_to_experimental_evidence=False,
        requires_observation_record=False,
    ),
    (EmwAcquisitionBackend.VNA, DataOrigin.EXPERIMENT): PhysicalMeasurementMappingRule(
        backend=EmwAcquisitionBackend.VNA,
        origin=DataOrigin.EXPERIMENT,
        target_extension=TARGET_EXTENSION,
        target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
        allowed_categories=PROTECTED_EMPIRICAL_CATEGORIES,
        can_promote_to_experimental_evidence=True,
        requires_observation_record=True,
    ),
    (EmwAcquisitionBackend.VNA, DataOrigin.SENSOR): PhysicalMeasurementMappingRule(
        backend=EmwAcquisitionBackend.VNA,
        origin=DataOrigin.SENSOR,
        target_extension=TARGET_EXTENSION,
        target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
        allowed_categories=PROTECTED_EMPIRICAL_CATEGORIES,
        can_promote_to_experimental_evidence=True,
        requires_observation_record=True,
    ),
    (EmwAcquisitionBackend.THZ_TDS, DataOrigin.EXPERIMENT): PhysicalMeasurementMappingRule(
        backend=EmwAcquisitionBackend.THZ_TDS,
        origin=DataOrigin.EXPERIMENT,
        target_extension=TARGET_EXTENSION,
        target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
        allowed_categories=PROTECTED_EMPIRICAL_CATEGORIES,
        can_promote_to_experimental_evidence=True,
        requires_observation_record=True,
    ),
    (EmwAcquisitionBackend.THZ_TDS, DataOrigin.SENSOR): PhysicalMeasurementMappingRule(
        backend=EmwAcquisitionBackend.THZ_TDS,
        origin=DataOrigin.SENSOR,
        target_extension=TARGET_EXTENSION,
        target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
        allowed_categories=PROTECTED_EMPIRICAL_CATEGORIES,
        can_promote_to_experimental_evidence=True,
        requires_observation_record=True,
    ),
}


# ---------------------------------------------------------------------------
# Helpers puros de validação numérica para contratos imutáveis
# ---------------------------------------------------------------------------


def _require_finite_float(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Campo {field_name!r} exige valor numérico finito; recebido {value!r}.")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"Campo {field_name!r} rejeita valor não-finito: {value!r}.")
    return result


# ---------------------------------------------------------------------------
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SpectralEnvelope:
    """Envelope espectral THz com incerteza explícita em frequência e grandeza adimensional."""

    freq_min_thz: float
    freq_max_thz: float
    freq_uncertainty_thz: float
    metric_name: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str = "%"

    def __post_init__(self) -> None:
        f_min = _require_finite_float(self.freq_min_thz, "freq_min_thz")
        f_max = _require_finite_float(self.freq_max_thz, "freq_max_thz")
        f_unc = _require_finite_float(self.freq_uncertainty_thz, "freq_uncertainty_thz")
        m_val = _require_finite_float(self.metric_value, "metric_value")
        m_unc = _require_finite_float(self.metric_uncertainty, "metric_uncertainty")

        if f_min <= 0.0:
            raise ValueError(f"freq_min_thz deve ser > 0 THz; recebido {f_min!r}.")
        if f_max <= f_min:
            raise ValueError(
                f"freq_max_thz ({f_max!r}) deve ser estritamente maior que freq_min_thz ({f_min!r})."
            )
        if f_unc < 0.0:
            raise ValueError(f"freq_uncertainty_thz deve ser >= 0; recebido {f_unc!r}.")
        if not isinstance(self.metric_name, str) or not self.metric_name.strip():
            raise ValueError("metric_name não pode ser vazio.")
        if not isinstance(self.metric_unit, str) or not self.metric_unit.strip():
            raise ValueError("metric_unit não pode ser vazio.")
        if m_unc < 0.0:
            raise ValueError(f"metric_uncertainty deve ser >= 0; recebido {m_unc!r}.")
        if self.metric_unit == "%" and (m_val < 0.0 or m_val > 100.0):
            raise ValueError(f"metric_value em '%' deve estar em [0, 100]; recebido {m_val!r}.")
        if self.metric_unit == "1" and (m_val < 0.0 or m_val > 1.0):
            raise ValueError(
                f"metric_value adimensional ('1') deve estar em [0, 1]; recebido {m_val!r}."
            )

        object.__setattr__(self, "freq_min_thz", f_min)
        object.__setattr__(self, "freq_max_thz", f_max)
        object.__setattr__(self, "freq_uncertainty_thz", f_unc)
        object.__setattr__(self, "metric_value", m_val)
        object.__setattr__(self, "metric_uncertainty", m_unc)

    @property
    def bandwidth_thz(self) -> float:
        """Largura de banda absoluta ``freq_max_thz - freq_min_thz`` em THz."""
        return self.freq_max_thz - self.freq_min_thz

    @property
    def center_freq_thz(self) -> float:
        """Frequência central ``(freq_min_thz + freq_max_thz) / 2`` em THz."""
        return 0.5 * (self.freq_min_thz + self.freq_max_thz)

    @property
    def relative_bandwidth_percent(self) -> float:
        """Largura de banda relativa percentual ``(f_max - f_min) / f_center * 100``."""
        return (self.bandwidth_thz / self.center_freq_thz) * 100.0

    def to_physical_measurement_payload(self) -> dict[str, Any]:
        """Retorna payload estrito compatível com o shape SHACL fechado ``PhysicalMeasurement``."""
        return {
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


# Envelopes numéricos de referência publicados por Remon et al. (2026) — DOI 10.1016/j.optlastec.2026.117560
REMON_2026_MMPA_NUMERICAL_ENVELOPE = SpectralEnvelope(
    freq_min_thz=4.01,
    freq_max_thz=10.52,
    freq_uncertainty_thz=0.05,
    metric_name="relative_absorption_bandwidth",
    metric_value=89.61,
    metric_uncertainty=0.5,
    metric_unit="%",
)

REMON_2026_PCR_NUMERICAL_ENVELOPE = SpectralEnvelope(
    freq_min_thz=2.84,
    freq_max_thz=6.28,
    freq_uncertainty_thz=0.05,
    metric_name="polarization_conversion_ratio_min",
    metric_value=80.0,
    metric_uncertainty=1.0,
    metric_unit="%",
)


@dataclass(frozen=True)
class EmwThzPcmAistArtifact:
    """Contrato imutável de artefato EMW THz PCM AIST (numérico CST/FEM ou experimental VNA/THz-TDS)."""

    artifact_id: str
    mode: EmwOperatingMode
    pcm_phase: PcmAistPhaseState
    backend: EmwAcquisitionBackend
    origin: DataOrigin
    epistemic_category: EpistemicCategory
    maturity: EpistemicMaturity
    envelope: SpectralEnvelope
    source_id: str
    profile_id: str = EMW_THZ_PCM_AIST_PROFILE_ID
    observed_at_utc: str | None = None
    calibration: CalibrationMetadata | None = None
    reference_doi: str = REMON_2026_DOI
    metadata_jcs: str = "{}"

    def __post_init__(self) -> None:
        if not isinstance(self.artifact_id, str) or not self.artifact_id.strip():
            raise ValueError("artifact_id não pode ser vazio.")
        if not isinstance(self.source_id, str) or not self.source_id.strip():
            raise ValueError("source_id não pode ser vazio.")
        if not isinstance(self.profile_id, str) or not self.profile_id.strip():
            raise ValueError("profile_id não pode ser vazio.")
        if not isinstance(self.mode, EmwOperatingMode):
            raise ValueError(f"mode inválido: {self.mode!r}.")
        if not isinstance(self.pcm_phase, PcmAistPhaseState):
            raise ValueError(f"pcm_phase inválido: {self.pcm_phase!r}.")
        if not isinstance(self.backend, EmwAcquisitionBackend):
            raise ValueError(f"backend inválido: {self.backend!r}.")
        if not isinstance(self.origin, DataOrigin):
            raise ValueError(f"origin inválido: {self.origin!r}.")
        if not isinstance(self.epistemic_category, EpistemicCategory):
            raise ValueError(f"epistemic_category inválido: {self.epistemic_category!r}.")
        if not isinstance(self.maturity, EpistemicMaturity):
            raise ValueError(f"maturity inválido: {self.maturity!r}.")
        if not isinstance(self.envelope, SpectralEnvelope):
            raise ValueError("envelope deve ser uma instância de SpectralEnvelope.")
        if self.calibration is not None and not isinstance(self.calibration, CalibrationMetadata):
            raise ValueError("calibration deve ser CalibrationMetadata ou None.")
        if not isinstance(self.reference_doi, str) or not self.reference_doi.strip():
            raise ValueError("reference_doi não pode ser vazio.")
        try:
            parsed_meta = json.loads(self.metadata_jcs)
        except json.JSONDecodeError as exc:
            raise ValueError(f"metadata_jcs inválido: {exc}") from exc
        if not isinstance(parsed_meta, dict):
            raise ValueError("metadata_jcs deve serializar um objeto JSON.")
        canonical_meta = canonicalize_jcs(parsed_meta)
        object.__setattr__(self, "metadata_jcs", canonical_meta)

    @property
    def target_extension(self) -> RealityExtension:
        """Extensão ontológica canônica do perfil (``RealityExtension.PHYSICAL``)."""
        return TARGET_EXTENSION

    @property
    def target_symbol_type(self) -> str:
        """Símbolo ontológico alvo na extensão física (``PhysicalMeasurement``)."""
        return PHYSICAL_MEASUREMENT_SYMBOL_TYPE

    def parsed_metadata(self) -> dict[str, Any]:
        """Retorna cópia deserializada de ``metadata_jcs``."""
        loaded = json.loads(self.metadata_jcs)
        return dict(loaded)


@dataclass(frozen=True)
class EnvelopeComparisonResult:
    """Resultado determinístico da comparação VVUQ entre envelope numérico CST/FEM e experimental VNA/THz-TDS."""

    numerical_artifact_id: str
    experimental_artifact_id: str
    mode: EmwOperatingMode
    pcm_phase: PcmAistPhaseState
    overlap_freq_min_thz: float
    overlap_freq_max_thz: float
    overlap_bandwidth_thz: float
    lower_edge_shift_thz: float
    upper_edge_shift_thz: float
    metric_delta: float
    combined_metric_uncertainty: float
    verdict: VvuqEnvelopeVerdict
    reasons: tuple[str, ...]
    comparison_digest_sha256: str


# ---------------------------------------------------------------------------
# Protocolos do perfil `emw_thz_pcm_aist`
# ---------------------------------------------------------------------------


@runtime_checkable
class EmwThzPcmAistMapperProtocol(Protocol):
    """Protocolo de mapeamento de ``EmwThzPcmAistArtifact`` para ``PhysicalMeasurement`` + ``DataOrigin``."""

    def resolve_mapping_rule(
        self,
        artifact: EmwThzPcmAistArtifact,
    ) -> PhysicalMeasurementMappingRule: ...

    def to_physical_measurement_node(
        self,
        artifact: EmwThzPcmAistArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> EpistemicNode: ...

    def to_measurement_quantities(
        self,
        artifact: EmwThzPcmAistArtifact,
    ) -> tuple[MeasurementQuantity, MeasurementQuantity]: ...


@runtime_checkable
class EmwThzPcmAistValidatorProtocol(Protocol):
    """Protocolo de validação fail-closed e comparação VVUQ para o perfil ``emw_thz_pcm_aist``."""

    def validate_artifact(
        self,
        artifact: EmwThzPcmAistArtifact,
    ) -> PhysicalMeasurementMappingRule: ...

    def promote_to_experimental_evidence(
        self,
        artifact: EmwThzPcmAistArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
        target_maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    ) -> EpistemicNode: ...

    def compare_numerical_vs_experimental(
        self,
        numerical_artifact: EmwThzPcmAistArtifact,
        experimental_artifact: EmwThzPcmAistArtifact,
        *,
        max_band_shift_thz: float = 0.5,
        max_metric_delta: float = 10.0,
    ) -> EnvelopeComparisonResult: ...


__all__ = [
    "ALLOWED_EXPERIMENTAL_EVIDENCE_ORIGINS",
    "BACKEND_ALLOWED_ORIGINS",
    "DIMENSIONLESS",
    "DIM_FREQUENCY",
    "EMW_THZ_PCM_AIST_PROFILE_ID",
    "EMW_THZ_PCM_AIST_SCHEMA_VERSION",
    "FORBIDDEN_EXPERIMENTAL_EVIDENCE_ORIGINS",
    "FORBIDDEN_PROMOTION_SOURCES",
    "NUMERICAL_ENVELOPE_ORIGINS",
    "PHYSICAL_MEASUREMENT_MAPPING_RULES",
    "PHYSICAL_MEASUREMENT_SYMBOL_TYPE",
    "PROTECTED_EMPIRICAL_CATEGORIES",
    "REMON_2026_DOI",
    "REMON_2026_MMPA_NUMERICAL_ENVELOPE",
    "REMON_2026_PCR_NUMERICAL_ENVELOPE",
    "SYNTHETIC_ORIGINS",
    "TARGET_EXTENSION",
    "THZ_TO_HZ_SCALE",
    "EmwAcquisitionBackend",
    "EmwOperatingMode",
    "EmwThzPcmAistArtifact",
    "EmwThzPcmAistMapperProtocol",
    "EmwThzPcmAistValidatorProtocol",
    "EnvelopeComparisonResult",
    "PcmAistPhaseState",
    "PhysicalMeasurementMappingRule",
    "SpectralEnvelope",
    "VvuqEnvelopeVerdict",
    "sha256_jcs_digest",
]
