"""Contratos de domínio `emw_spintronics_magnonics` para o Reality Compiler (Frentes 3–4).

Define interfaces, constantes normativas, estruturas imutáveis (``dataclass(frozen=True)``),
regras de mapeamento para ``PhysicalMeasurement`` + ``DataOrigin`` e protocolos de validação
fail-closed para:
- Frente 3 (Bastardis & Kachkachi, ``arXiv:2612.45213v1``): dinâmica de spin e nutação
  inercial em nanomagnetos via modelos MSP (Many-Spin Problem) e EOSP (Effective One-Spin
  Problem);
- Frente 4 (Memarzadeh et al., ``arXiv:2612.45516v1``): ondas de spin em heteroestruturas
  SAF/SFM (ex.: CoFeB/Ru/CoFeB) modeladas por FEM 2D e MuMax+ 3D.

Reutiliza diretamente ``EpistemicCategory``, ``DataOrigin``, ``FORBIDDEN_PROMOTION_SOURCES``,
``PROTECTED_EMPIRICAL_CATEGORIES``, ``SYNTHETIC_ORIGINS`` e ``RealityExtension.PHYSICAL``
de ``reality_compiler.ir_contracts`` sem duplicar enumerações de proveniência ou disciplina
epistêmica.
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from typing import Any, Protocol, runtime_checkable

from reality_compiler.canonical_ids import loads_strict_json_object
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
# Constantes normativas do perfil `emw_spintronics_magnonics`
# ---------------------------------------------------------------------------

EMW_SPINTRONICS_MAGNONICS_PROFILE_ID = "emw_spintronics_magnonics"
EMW_SPINTRONICS_MAGNONICS_SCHEMA_VERSION = "0.1.0"
BASTARDIS_KACHKACHI_ARXIV_ID = "arXiv:2612.45213v1"
MEMARZADEH_ET_AL_ARXIV_ID = "arXiv:2612.45516v1"

TARGET_EXTENSION: RealityExtension = RealityExtension.PHYSICAL
PHYSICAL_MEASUREMENT_SYMBOL_TYPE = "PhysicalMeasurement"

DIM_FREQUENCY: DimensionVector = DimensionVector(time=Fraction(-1))
DIM_TIME: DimensionVector = DimensionVector(time=Fraction(1))
DIM_MAGNETIC_FIELD: DimensionVector = DimensionVector(
    mass=Fraction(1),
    time=Fraction(-2),
    current=Fraction(-1),
)

GHZ_TO_HZ_SCALE = 1e9
THZ_TO_HZ_SCALE = 1e12
MT_TO_TESLA_SCALE = 1e-3
FS_TO_S_SCALE = 1e-15

SUPPORTED_METRIC_UNITS: Mapping[str, tuple[DimensionVector, float]] = {
    "GHz": (DIM_FREQUENCY, GHZ_TO_HZ_SCALE),
    "THz": (DIM_FREQUENCY, THZ_TO_HZ_SCALE),
    "mT": (DIM_MAGNETIC_FIELD, MT_TO_TESLA_SCALE),
    "T": (DIM_MAGNETIC_FIELD, 1.0),
    "fs": (DIM_TIME, FS_TO_S_SCALE),
    "%": (DIMENSIONLESS, 1e-2),
    "1": (DIMENSIONLESS, 1.0),
}

ALLOWED_FMR_EVIDENCE_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.EXPERIMENT,
        DataOrigin.SENSOR,
    }
)

FORBIDDEN_FMR_EVIDENCE_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SIMULATION,
        DataOrigin.THEORETICAL,
        DataOrigin.SYNTHETIC,
        DataOrigin.DERIVED,
        DataOrigin.UNKNOWN,
    }
)

NUMERICAL_SPINTRONICS_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SIMULATION,
        DataOrigin.THEORETICAL,
    }
)


# ---------------------------------------------------------------------------
# Enumerações físicas específicas das Frentes 3–4 (Spintrônica / Magnônica)
# ---------------------------------------------------------------------------


class SpintronicsFront(str, Enum):
    """Frente de pesquisa auditada no perfil `emw_spintronics_magnonics`."""

    FRONT_3_NANOMAGNET_NUTATION = "front_3_nanomagnet_nutation"
    FRONT_4_SAF_SFM_SPIN_WAVES = "front_4_saf_sfm_spin_waves"


class MagneticRegime(str, Enum):
    """Regime magnético físico coberto pelas Frentes 3–4."""

    NANOMAGNET_INERTIAL_NUTATION = "nanomagnet_inertial_nutation"
    SAF_COFEB = "saf_cofeb"
    SFM_COFEB = "sfm_cofeb"


class SpintronicsBackend(str, Enum):
    """Backend numérico/teórico (MSP, EOSP, FEM 2D, MuMax+ 3D) ou bancada experimental (FMR, BLS)."""

    MSP_ATOMISTIC = "msp_atomistic"
    EOSP_EFFECTIVE = "eosp_effective"
    FEM_2D = "fem_2d"
    MUMAX_PLUS_3D = "mumax_plus_3d"
    FMR_EXPERIMENTAL = "fmr_experimental"
    BLS_EXPERIMENTAL = "bls_experimental"


class SpintronicsVvuqVerdict(str, Enum):
    """Resultado determinístico da comparação VVUQ entre envelope numérico e medição FMR/BLS."""

    CONSISTENT_WITHIN_ENVELOPE = "CONSISTENT_WITHIN_ENVELOPE"
    DISCREPANT_OUT_OF_ENVELOPE = "DISCREPANT_OUT_OF_ENVELOPE"


NUMERICAL_SPINTRONICS_BACKENDS: frozenset[SpintronicsBackend] = frozenset(
    {
        SpintronicsBackend.MSP_ATOMISTIC,
        SpintronicsBackend.EOSP_EFFECTIVE,
        SpintronicsBackend.FEM_2D,
        SpintronicsBackend.MUMAX_PLUS_3D,
    }
)

EXPERIMENTAL_FMR_BACKENDS: frozenset[SpintronicsBackend] = frozenset(
    {
        SpintronicsBackend.FMR_EXPERIMENTAL,
        SpintronicsBackend.BLS_EXPERIMENTAL,
    }
)


# ---------------------------------------------------------------------------
# Regras declarativas de mapeamento para `PhysicalMeasurement` + `DataOrigin`
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SpintronicsMappingRule:
    """Regra declarativa de mapeamento de um artefato spintrônico/magnônico para ``PhysicalMeasurement``."""

    backend: SpintronicsBackend
    origin: DataOrigin
    target_extension: RealityExtension
    target_symbol_type: str
    allowed_categories: frozenset[EpistemicCategory]
    can_promote_to_fmr_evidence: bool
    requires_observation_record: bool


FRONT_ALLOWED_BACKENDS: Mapping[SpintronicsFront, frozenset[SpintronicsBackend]] = {
    SpintronicsFront.FRONT_3_NANOMAGNET_NUTATION: frozenset(
        {
            SpintronicsBackend.MSP_ATOMISTIC,
            SpintronicsBackend.EOSP_EFFECTIVE,
            SpintronicsBackend.FMR_EXPERIMENTAL,
        }
    ),
    SpintronicsFront.FRONT_4_SAF_SFM_SPIN_WAVES: frozenset(
        {
            SpintronicsBackend.FEM_2D,
            SpintronicsBackend.MUMAX_PLUS_3D,
            SpintronicsBackend.FMR_EXPERIMENTAL,
            SpintronicsBackend.BLS_EXPERIMENTAL,
        }
    ),
}

FRONT_ALLOWED_REGIMES: Mapping[SpintronicsFront, frozenset[MagneticRegime]] = {
    SpintronicsFront.FRONT_3_NANOMAGNET_NUTATION: frozenset(
        {
            MagneticRegime.NANOMAGNET_INERTIAL_NUTATION,
        }
    ),
    SpintronicsFront.FRONT_4_SAF_SFM_SPIN_WAVES: frozenset(
        {
            MagneticRegime.SAF_COFEB,
            MagneticRegime.SFM_COFEB,
        }
    ),
}

BACKEND_ALLOWED_ORIGINS: Mapping[SpintronicsBackend, frozenset[DataOrigin]] = {
    SpintronicsBackend.MSP_ATOMISTIC: NUMERICAL_SPINTRONICS_ORIGINS,
    SpintronicsBackend.EOSP_EFFECTIVE: NUMERICAL_SPINTRONICS_ORIGINS,
    SpintronicsBackend.FEM_2D: NUMERICAL_SPINTRONICS_ORIGINS,
    SpintronicsBackend.MUMAX_PLUS_3D: NUMERICAL_SPINTRONICS_ORIGINS,
    SpintronicsBackend.FMR_EXPERIMENTAL: ALLOWED_FMR_EVIDENCE_ORIGINS,
    SpintronicsBackend.BLS_EXPERIMENTAL: ALLOWED_FMR_EVIDENCE_ORIGINS,
}

_NUMERICAL_SIMULATION_CATEGORIES: frozenset[EpistemicCategory] = frozenset(
    {
        EpistemicCategory.MODEL,
        EpistemicCategory.PREDICTION,
        EpistemicCategory.HYPOTHESIS,
    }
)

_NUMERICAL_THEORETICAL_CATEGORIES: frozenset[EpistemicCategory] = frozenset(
    {
        EpistemicCategory.MODEL,
        EpistemicCategory.PREDICTION,
        EpistemicCategory.HYPOTHESIS,
        EpistemicCategory.ASSUMPTION,
    }
)

SPINTRONICS_MAPPING_RULES: Mapping[
    tuple[SpintronicsBackend, DataOrigin], SpintronicsMappingRule
] = {
    **{
        (backend, DataOrigin.SIMULATION): SpintronicsMappingRule(
            backend=backend,
            origin=DataOrigin.SIMULATION,
            target_extension=TARGET_EXTENSION,
            target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
            allowed_categories=_NUMERICAL_SIMULATION_CATEGORIES,
            can_promote_to_fmr_evidence=False,
            requires_observation_record=False,
        )
        for backend in NUMERICAL_SPINTRONICS_BACKENDS
    },
    **{
        (backend, DataOrigin.THEORETICAL): SpintronicsMappingRule(
            backend=backend,
            origin=DataOrigin.THEORETICAL,
            target_extension=TARGET_EXTENSION,
            target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
            allowed_categories=_NUMERICAL_THEORETICAL_CATEGORIES,
            can_promote_to_fmr_evidence=False,
            requires_observation_record=False,
        )
        for backend in NUMERICAL_SPINTRONICS_BACKENDS
    },
    **{
        (backend, origin): SpintronicsMappingRule(
            backend=backend,
            origin=origin,
            target_extension=TARGET_EXTENSION,
            target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
            allowed_categories=PROTECTED_EMPIRICAL_CATEGORIES,
            can_promote_to_fmr_evidence=True,
            requires_observation_record=True,
        )
        for backend in EXPERIMENTAL_FMR_BACKENDS
        for origin in ALLOWED_FMR_EVIDENCE_ORIGINS
    },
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
class SpinDynamicsEnvelope:
    """Envelope espectral e dinâmico de spin/nutação ou ondas de spin SAF/SFM com incerteza explícita."""

    freq_min_ghz: float
    freq_max_ghz: float
    freq_uncertainty_ghz: float
    resonance_freq_ghz: float
    resonance_uncertainty_ghz: float
    applied_field_mt: float
    damping_alpha: float
    temperature_k: float
    metric_name: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str = "GHz"
    inertial_relaxation_fs: float | None = None

    def __post_init__(self) -> None:
        f_min = _require_finite_float(self.freq_min_ghz, "freq_min_ghz")
        f_max = _require_finite_float(self.freq_max_ghz, "freq_max_ghz")
        f_unc = _require_finite_float(self.freq_uncertainty_ghz, "freq_uncertainty_ghz")
        f_res = _require_finite_float(self.resonance_freq_ghz, "resonance_freq_ghz")
        f_res_unc = _require_finite_float(
            self.resonance_uncertainty_ghz, "resonance_uncertainty_ghz"
        )
        field_mt = _require_finite_float(self.applied_field_mt, "applied_field_mt")
        alpha = _require_finite_float(self.damping_alpha, "damping_alpha")
        temp_k = _require_finite_float(self.temperature_k, "temperature_k")
        m_val = _require_finite_float(self.metric_value, "metric_value")
        m_unc = _require_finite_float(self.metric_uncertainty, "metric_uncertainty")

        if f_min <= 0.0:
            raise ValueError(f"freq_min_ghz deve ser > 0 GHz; recebido {f_min!r}.")
        if f_max <= f_min:
            raise ValueError(
                f"freq_max_ghz ({f_max!r}) deve ser estritamente maior que freq_min_ghz ({f_min!r})."
            )
        if f_unc < 0.0:
            raise ValueError(f"freq_uncertainty_ghz deve ser >= 0; recebido {f_unc!r}.")
        if f_res < f_min or f_res > f_max:
            raise ValueError(
                f"resonance_freq_ghz ({f_res!r}) deve estar dentro de [{f_min!r}, {f_max!r}]."
            )
        if f_res_unc < 0.0:
            raise ValueError(f"resonance_uncertainty_ghz deve ser >= 0; recebido {f_res_unc!r}.")
        if field_mt < 0.0:
            raise ValueError(f"applied_field_mt deve ser >= 0 mT; recebido {field_mt!r}.")
        if alpha <= 0.0 or alpha > 1.0:
            raise ValueError(f"damping_alpha deve estar em (0, 1]; recebido {alpha!r}.")
        if temp_k < 0.0:
            raise ValueError(f"temperature_k deve ser >= 0 K; recebido {temp_k!r}.")
        if not isinstance(self.metric_name, str) or not self.metric_name.strip():
            raise ValueError("metric_name não pode ser vazio.")
        if not isinstance(self.metric_unit, str) or self.metric_unit not in SUPPORTED_METRIC_UNITS:
            raise ValueError(
                f"metric_unit não suportada: {self.metric_unit!r}; "
                f"esperado um de {sorted(SUPPORTED_METRIC_UNITS)}."
            )
        if m_unc < 0.0:
            raise ValueError(f"metric_uncertainty deve ser >= 0; recebido {m_unc!r}.")
        if self.metric_unit == "%" and (m_val < 0.0 or m_val > 100.0):
            raise ValueError(f"metric_value em '%' deve estar em [0, 100]; recebido {m_val!r}.")
        if self.metric_unit == "1" and (m_val < 0.0 or m_val > 1.0):
            raise ValueError(
                f"metric_value adimensional ('1') deve estar em [0, 1]; recebido {m_val!r}."
            )

        tau_fs: float | None = None
        if self.inertial_relaxation_fs is not None:
            tau_fs = _require_finite_float(self.inertial_relaxation_fs, "inertial_relaxation_fs")
            if tau_fs <= 0.0:
                raise ValueError(f"inertial_relaxation_fs deve ser > 0 fs; recebido {tau_fs!r}.")

        object.__setattr__(self, "freq_min_ghz", f_min)
        object.__setattr__(self, "freq_max_ghz", f_max)
        object.__setattr__(self, "freq_uncertainty_ghz", f_unc)
        object.__setattr__(self, "resonance_freq_ghz", f_res)
        object.__setattr__(self, "resonance_uncertainty_ghz", f_res_unc)
        object.__setattr__(self, "applied_field_mt", field_mt)
        object.__setattr__(self, "damping_alpha", alpha)
        object.__setattr__(self, "temperature_k", temp_k)
        object.__setattr__(self, "metric_value", m_val)
        object.__setattr__(self, "metric_uncertainty", m_unc)
        object.__setattr__(self, "inertial_relaxation_fs", tau_fs)

    @property
    def bandwidth_ghz(self) -> float:
        """Largura de banda absoluta ``freq_max_ghz - freq_min_ghz`` em GHz."""
        return self.freq_max_ghz - self.freq_min_ghz

    @property
    def center_freq_ghz(self) -> float:
        """Frequência central ``(freq_min_ghz + freq_max_ghz) / 2`` em GHz."""
        return 0.5 * (self.freq_min_ghz + self.freq_max_ghz)

    def to_physical_measurement_payload(self) -> dict[str, Any]:
        """Retorna payload estrito compatível com o shape SHACL fechado ``PhysicalMeasurement``."""
        return {
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


# Envelopes numéricos de referência — Frentes 3 e 4
BASTARDIS_2026_MSP_NUTATION_ENVELOPE = SpinDynamicsEnvelope(
    freq_min_ghz=450.0,
    freq_max_ghz=1450.0,
    freq_uncertainty_ghz=5.0,
    resonance_freq_ghz=980.0,
    resonance_uncertainty_ghz=8.0,
    applied_field_mt=100.0,
    damping_alpha=0.05,
    temperature_k=0.0,
    metric_name="nutation_resonance_frequency",
    metric_value=980.0,
    metric_uncertainty=8.0,
    metric_unit="GHz",
    inertial_relaxation_fs=150.0,
)

BASTARDIS_2026_EOSP_NUTATION_ENVELOPE = SpinDynamicsEnvelope(
    freq_min_ghz=450.0,
    freq_max_ghz=1450.0,
    freq_uncertainty_ghz=5.0,
    resonance_freq_ghz=965.0,
    resonance_uncertainty_ghz=12.0,
    applied_field_mt=100.0,
    damping_alpha=0.05,
    temperature_k=0.0,
    metric_name="nutation_resonance_frequency",
    metric_value=965.0,
    metric_uncertainty=12.0,
    metric_unit="GHz",
    inertial_relaxation_fs=150.0,
)

MEMARZADEH_2026_FEM2D_SAF_ENVELOPE = SpinDynamicsEnvelope(
    freq_min_ghz=2.0,
    freq_max_ghz=28.0,
    freq_uncertainty_ghz=0.15,
    resonance_freq_ghz=14.6,
    resonance_uncertainty_ghz=0.25,
    applied_field_mt=120.0,
    damping_alpha=0.008,
    temperature_k=300.0,
    metric_name="acoustic_fmr_frequency",
    metric_value=14.6,
    metric_uncertainty=0.25,
    metric_unit="GHz",
)

MEMARZADEH_2026_MUMAX3D_SAF_ENVELOPE = SpinDynamicsEnvelope(
    freq_min_ghz=2.0,
    freq_max_ghz=28.0,
    freq_uncertainty_ghz=0.10,
    resonance_freq_ghz=14.4,
    resonance_uncertainty_ghz=0.20,
    applied_field_mt=120.0,
    damping_alpha=0.008,
    temperature_k=300.0,
    metric_name="acoustic_fmr_frequency",
    metric_value=14.4,
    metric_uncertainty=0.20,
    metric_unit="GHz",
)


@dataclass(frozen=True)
class SpintronicsMagnonicsArtifact:
    """Contrato imutável de artefato spintrônico/magnônico (MSP/EOSP, FEM 2D/MuMax+ 3D ou FMR/BLS)."""

    artifact_id: str
    front: SpintronicsFront
    regime: MagneticRegime
    backend: SpintronicsBackend
    origin: DataOrigin
    epistemic_category: EpistemicCategory
    maturity: EpistemicMaturity
    envelope: SpinDynamicsEnvelope
    source_id: str
    reference_id: str
    profile_id: str = EMW_SPINTRONICS_MAGNONICS_PROFILE_ID
    observed_at_utc: str | None = None
    calibration: CalibrationMetadata | None = None
    metadata_jcs: str = "{}"

    def __post_init__(self) -> None:
        if not isinstance(self.artifact_id, str) or not self.artifact_id.strip():
            raise ValueError("artifact_id não pode ser vazio.")
        if not isinstance(self.source_id, str) or not self.source_id.strip():
            raise ValueError("source_id não pode ser vazio.")
        if not isinstance(self.reference_id, str) or not self.reference_id.strip():
            raise ValueError("reference_id não pode ser vazio.")
        if not isinstance(self.profile_id, str) or not self.profile_id.strip():
            raise ValueError("profile_id não pode ser vazio.")
        if not isinstance(self.front, SpintronicsFront):
            raise ValueError(f"front inválido: {self.front!r}.")
        if not isinstance(self.regime, MagneticRegime):
            raise ValueError(f"regime inválido: {self.regime!r}.")
        if not isinstance(self.backend, SpintronicsBackend):
            raise ValueError(f"backend inválido: {self.backend!r}.")
        if not isinstance(self.origin, DataOrigin):
            raise ValueError(f"origin inválido: {self.origin!r}.")
        if not isinstance(self.epistemic_category, EpistemicCategory):
            raise ValueError(f"epistemic_category inválido: {self.epistemic_category!r}.")
        if not isinstance(self.maturity, EpistemicMaturity):
            raise ValueError(f"maturity inválido: {self.maturity!r}.")
        if not isinstance(self.envelope, SpinDynamicsEnvelope):
            raise ValueError("envelope deve ser uma instância de SpinDynamicsEnvelope.")
        if self.calibration is not None and not isinstance(self.calibration, CalibrationMetadata):
            raise ValueError("calibration deve ser CalibrationMetadata ou None.")
        try:
            parsed_meta = loads_strict_json_object(self.metadata_jcs, context="metadata_jcs")
        except ValueError as exc:
            raise ValueError(f"metadata_jcs inválido: {exc}") from exc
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
        return loads_strict_json_object(self.metadata_jcs, context="metadata_jcs")


@dataclass(frozen=True)
class SpintronicsVvuqComparisonResult:
    """Resultado determinístico da comparação VVUQ entre envelope numérico e medição FMR/BLS."""

    numerical_artifact_id: str
    experimental_artifact_id: str
    front: SpintronicsFront
    regime: MagneticRegime
    numerical_backend: SpintronicsBackend
    experimental_backend: SpintronicsBackend
    overlap_freq_min_ghz: float
    overlap_freq_max_ghz: float
    overlap_bandwidth_ghz: float
    resonance_shift_ghz: float
    metric_delta: float
    combined_metric_uncertainty: float
    temperature_delta_k: float
    verdict: SpintronicsVvuqVerdict
    reasons: tuple[str, ...]
    comparison_digest_sha256: str


# ---------------------------------------------------------------------------
# Protocolos do perfil `emw_spintronics_magnonics`
# ---------------------------------------------------------------------------


@runtime_checkable
class SpintronicsMapperProtocol(Protocol):
    """Protocolo de mapeamento de ``SpintronicsMagnonicsArtifact`` para ``PhysicalMeasurement`` + ``DataOrigin``."""

    def resolve_mapping_rule(
        self,
        artifact: SpintronicsMagnonicsArtifact,
    ) -> SpintronicsMappingRule: ...

    def to_physical_measurement_node(
        self,
        artifact: SpintronicsMagnonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> EpistemicNode: ...

    def to_measurement_quantities(
        self,
        artifact: SpintronicsMagnonicsArtifact,
    ) -> tuple[MeasurementQuantity, MeasurementQuantity, MeasurementQuantity]: ...


@runtime_checkable
class SpintronicsValidatorProtocol(Protocol):
    """Protocolo de validação fail-closed e comparação VVUQ para ``emw_spintronics_magnonics``."""

    def validate_artifact(
        self,
        artifact: SpintronicsMagnonicsArtifact,
    ) -> SpintronicsMappingRule: ...

    def promote_to_fmr_evidence(
        self,
        artifact: SpintronicsMagnonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
        target_maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    ) -> EpistemicNode: ...

    def compare_numerical_vs_fmr(
        self,
        numerical_artifact: SpintronicsMagnonicsArtifact,
        experimental_artifact: SpintronicsMagnonicsArtifact,
        *,
        max_resonance_shift_ghz: float = 1.5,
        max_metric_delta: float = 10.0,
        max_temperature_delta_k: float | None = None,
    ) -> SpintronicsVvuqComparisonResult: ...


__all__ = [
    "ALLOWED_FMR_EVIDENCE_ORIGINS",
    "BACKEND_ALLOWED_ORIGINS",
    "BASTARDIS_2026_EOSP_NUTATION_ENVELOPE",
    "BASTARDIS_2026_MSP_NUTATION_ENVELOPE",
    "BASTARDIS_KACHKACHI_ARXIV_ID",
    "DIMENSIONLESS",
    "DIM_FREQUENCY",
    "DIM_MAGNETIC_FIELD",
    "DIM_TIME",
    "EMW_SPINTRONICS_MAGNONICS_PROFILE_ID",
    "EMW_SPINTRONICS_MAGNONICS_SCHEMA_VERSION",
    "EXPERIMENTAL_FMR_BACKENDS",
    "FORBIDDEN_FMR_EVIDENCE_ORIGINS",
    "FORBIDDEN_PROMOTION_SOURCES",
    "FRONT_ALLOWED_BACKENDS",
    "FRONT_ALLOWED_REGIMES",
    "FS_TO_S_SCALE",
    "GHZ_TO_HZ_SCALE",
    "MEMARZADEH_2026_FEM2D_SAF_ENVELOPE",
    "MEMARZADEH_2026_MUMAX3D_SAF_ENVELOPE",
    "MEMARZADEH_ET_AL_ARXIV_ID",
    "MT_TO_TESLA_SCALE",
    "NUMERICAL_SPINTRONICS_BACKENDS",
    "NUMERICAL_SPINTRONICS_ORIGINS",
    "PHYSICAL_MEASUREMENT_SYMBOL_TYPE",
    "PROTECTED_EMPIRICAL_CATEGORIES",
    "SPINTRONICS_MAPPING_RULES",
    "SUPPORTED_METRIC_UNITS",
    "SYNTHETIC_ORIGINS",
    "TARGET_EXTENSION",
    "THZ_TO_HZ_SCALE",
    "MagneticRegime",
    "SpinDynamicsEnvelope",
    "SpintronicsBackend",
    "SpintronicsFront",
    "SpintronicsMagnonicsArtifact",
    "SpintronicsMapperProtocol",
    "SpintronicsMappingRule",
    "SpintronicsValidatorProtocol",
    "SpintronicsVvuqComparisonResult",
    "SpintronicsVvuqVerdict",
    "sha256_jcs_digest",
]
