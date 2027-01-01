"""Contratos de domínio `emw_kaband_correlated_phases` para o Reality Compiler (Frentes 5–7).

Espelha o par modular SSOT consolidado em ``rafael-arkhe/arkhe-os``
(``ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1`` para a Frente 5 e
``ARKHE-EMW-CORRELATED-PHASES-v0.1`` para as Frentes 6–7) no perfil executável
``RealityIR.Physical``,
definindo estruturas imutáveis (``dataclass(frozen=True)``), protocolos ``runtime_checkable``,
regras de mapeamento para ``PhysicalMeasurement`` + ``DataOrigin`` e validação fail-closed
(com zero usos de ``assert``, seguro sob ``python -O``) para:

- Frente 5 (Antena MTM Banda Ka, ``doi:10.3390/s25113545``): banda ``[26.5, 40.0]`` GHz,
  passividade eletromagnética (``|S11|^2 + |S21|^2 <= 1``, ``VSWR >= 1``, ganho ``<=``
  diretividade, ``return_loss_db <= 0``), bloqueio de promoção de simulação full-wave
  (``CST``/``HFSS``/``FEM``/``FDTD``) para câmara anecoica/VNA com particulado real e
  exigência de ``real_particulate_reference_lot`` não-placeholder em evidência experimental;
- Frente 6 (Altermagnetos C4 sem planos de espelho, ``arXiv:2612.45355v1``):
  ``mirror_planes_absent=True``, ``c4t_symmetry_protected=True``,
  ``|M_net| <= 0.05 mu_B/f.u.``, ângulos de diretor nemático eletrônico e magnônico em
  ``[0, 180)`` graus e bloqueio de promoção de ``DFT``/``tight-binding``/teoria para
  ``ARPES``/``INS`` em monocristal;
- Frente 7 (CDW histerética em grafeno romboédrico hexacamada, ``arXiv:2612.47233v1``):
  ``N=6`` (empilhamento ``RHOMBOHEDRAL_ABCABC``), regime criogênico (``T <= 20 K``,
  ``T <= T_c`` com ``T_c = 7.6 K`` na referência), declaração obrigatória da omissão de
  ferromagnetismo (FM) competitivo e superestimação de ``B_perp = 7.4 T``,
  ``room_temperature_device_ready=False`` e bloqueio de promoção de ``GL``/``SK``/``DFT``
  para ``STM``/``nanoARPES``/``Raman``.

Reutiliza diretamente ``DataOrigin``, ``EpistemicCategory``, ``FORBIDDEN_PROMOTION_SOURCES``,
``PROTECTED_EMPIRICAL_CATEGORIES``, ``SYNTHETIC_ORIGINS`` e ``RealityExtension.PHYSICAL``
de ``reality_compiler.ir_contracts``.
"""

from __future__ import annotations

import math
import warnings
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from reality_compiler.canonical_ids import loads_strict_json_object
from reality_compiler.ir_contracts import (
    DIMENSIONLESS,
    FORBIDDEN_PROMOTION_SOURCES,
    PROTECTED_EMPIRICAL_CATEGORIES,
    SYNTHETIC_ORIGINS,
    CalibrationMetadata,
    DataOrigin,
    DimensionalMismatchError,
    DimensionVector,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicNode,
    EpistemicParser,
    MeasurementQuantity,
    OntologyRegistry,
    OntologyValidationError,
    RawObservationRecord,
    RealityExtension,
    ShaclShapeValidator,
    canonicalize_jcs,
    sha256_jcs_digest,
)

# ---------------------------------------------------------------------------
# Constantes normativas do perfil `emw_kaband_correlated_phases` (Frentes 5–7)
# ---------------------------------------------------------------------------

EMW_KABAND_CORRELATED_PROFILE_ID = "emw_kaband_correlated_phases"
EMW_KABAND_CORRELATED_SCHEMA_VERSION = "0.1.0"
EMW_KABAND_MTM_ANTENNA_CONTRACT_ID = "ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1"
EMW_CORRELATED_PHASES_CONTRACT_ID = "ARKHE-EMW-CORRELATED-PHASES-v0.1"
EMW_KABAND_CORRELATED_CONTRACT_IDS: tuple[str, str] = (
    EMW_KABAND_MTM_ANTENNA_CONTRACT_ID,
    EMW_CORRELATED_PHASES_CONTRACT_ID,
)

HASSAN_2025_SENSORS_DOI = "doi:10.3390/s25113545"
MAZUMDAR_2026_ARXIV_ID = "arXiv:2612.45355v1"
YAN_2026_ARXIV_ID = "arXiv:2612.47233v1"

TARGET_EXTENSION: RealityExtension = RealityExtension.PHYSICAL
PHYSICAL_MEASUREMENT_SYMBOL_TYPE = "PhysicalMeasurement"

# Limites físicos e tolerâncias numéricas (alinhados ao SSOT em arkhe-os)
KA_BAND_MIN_GHZ = 26.5
KA_BAND_MAX_GHZ = 40.0
PASSIVITY_SUM_TOLERANCE = 0.001
GAIN_DIRECTIVITY_DB_TOLERANCE = 0.1

MAX_COMPENSATED_NET_MAGNETIZATION_MU_B_PER_FU = 0.05
NEMATIC_DIRECTOR_MIN_DEG = 0.0
NEMATIC_DIRECTOR_MAX_DEG = 180.0

HEXALAYER_GRAPHENE_LAYERS = 6
CANONICAL_RHOMBOHEDRAL_STACKING = "RHOMBOHEDRAL_ABCABC"
CDW_REFERENCE_TC_K = 7.6
CDW_REFERENCE_B_PERP_T = 7.4
CDW_REFERENCE_LAMBDA_Q = 0.016
CDW_REFERENCE_QX_RECIPROCAL = 80.0
MAX_CRYOGENIC_CDW_TEMPERATURE_K = 20.0
TEMPERATURE_K_TOLERANCE = 1e-6

# Vetores dimensionais SI
DIM_FREQUENCY: DimensionVector = DimensionVector(time=Fraction(-1))
DIM_TEMPERATURE: DimensionVector = DimensionVector(temperature=Fraction(1))
DIM_MAGNETIC_FIELD: DimensionVector = DimensionVector(
    mass=Fraction(1),
    time=Fraction(-2),
    current=Fraction(-1),
)
DIM_ENERGY: DimensionVector = DimensionVector(
    mass=Fraction(1),
    length=Fraction(2),
    time=Fraction(-2),
)

GHZ_TO_HZ_SCALE = 1e9
MEV_TO_JOULE_SCALE = 1.602176634e-22

SUPPORTED_METRIC_UNITS: Mapping[str, tuple[DimensionVector, float]] = {
    "GHz": (DIM_FREQUENCY, GHZ_TO_HZ_SCALE),
    "dBi": (DIMENSIONLESS, 1.0),
    "dB": (DIMENSIONLESS, 1.0),
    "deg": (DIMENSIONLESS, 1.0),
    "meV": (DIM_ENERGY, MEV_TO_JOULE_SCALE),
    "K": (DIM_TEMPERATURE, 1.0),
    "T": (DIM_MAGNETIC_FIELD, 1.0),
    "1": (DIMENSIONLESS, 1.0),
}

ALLOWED_EXPERIMENTAL_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.EXPERIMENT,
        DataOrigin.SENSOR,
    }
)

FORBIDDEN_EXPERIMENTAL_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SIMULATION,
        DataOrigin.THEORETICAL,
        DataOrigin.SYNTHETIC,
        DataOrigin.DERIVED,
        DataOrigin.UNKNOWN,
    }
)

NUMERICAL_OR_THEORETICAL_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SIMULATION,
        DataOrigin.THEORETICAL,
    }
)


# ---------------------------------------------------------------------------
# Enumerações físicas específicas das Frentes 5–7
# ---------------------------------------------------------------------------


class KaBandCorrelatedFront(str, Enum):
    """Frente científica auditada no perfil `emw_kaband_correlated_phases`."""

    FRONT_5_KA_BAND_MTM_ANTENNA = "front_5_ka_band_mtm_antenna"
    FRONT_6_C4_MIRRORLESS_ALTERMAGNET = "front_6_c4_mirrorless_altermagnet"
    FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW = "front_7_rhombohedral_hexalayer_cdw"


FRONT_TO_CANONICAL_CONTRACT_ID: Mapping[KaBandCorrelatedFront, str] = MappingProxyType(
    {
        KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA: EMW_KABAND_MTM_ANTENNA_CONTRACT_ID,
        KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET: EMW_CORRELATED_PHASES_CONTRACT_ID,
        KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW: EMW_CORRELATED_PHASES_CONTRACT_ID,
    }
)


def canonical_contract_id_for_front(front: KaBandCorrelatedFront) -> str:
    """Retorna o ``contract_id`` canônico do par modular SSOT em ``arkhe-os`` para a frente."""
    if not isinstance(front, KaBandCorrelatedFront) or front not in FRONT_TO_CANONICAL_CONTRACT_ID:
        raise OntologyValidationError(
            f"Frente sem contract_id canônico registrado no SSOT modular: {front!r}."
        )
    return FRONT_TO_CANONICAL_CONTRACT_ID[front]


resolve_canonical_contract_id = canonical_contract_id_for_front


class KaBandCorrelatedBackend(str, Enum):
    """Backend numérico/teórico ou bancada experimental fechada para as Frentes 5–7."""

    # Frente 5 — Antena MTM Banda Ka
    CST_FULL_WAVE = "cst_full_wave"
    HFSS_FULL_WAVE = "hfss_full_wave"
    FEM_FULL_WAVE = "fem_full_wave"
    FDTD_FULL_WAVE = "fdtd_full_wave"
    ANECHOIC_CHAMBER_VNA_PARTICULATE = "anechoic_chamber_vna_particulate"

    # Frente 6 — Altermagnetos C4 sem planos de espelho
    DFT_BAND_MAGNON = "dft_band_magnon"
    TIGHT_BINDING_MODEL = "tight_binding_model"
    THEORETICAL_SYMMETRY_MODEL = "theoretical_symmetry_model"
    ARPES_SINGLE_CRYSTAL = "arpes_single_crystal"
    INS_SINGLE_CRYSTAL = "ins_single_crystal"

    # Frente 7 — CDW histerética em grafeno romboédrico hexacamada
    GL_MODEL = "gl_model"
    SK_TIGHT_BINDING = "sk_tight_binding"
    DFT_CDW_MODEL = "dft_cdw_model"
    STM_CRYO_EXPERIMENTAL = "stm_cryo_experimental"
    NANO_ARPES_CRYO_EXPERIMENTAL = "nano_arpes_cryo_experimental"
    RAMAN_CRYO_EXPERIMENTAL = "raman_cryo_experimental"


class KaBandCorrelatedVvuqVerdict(str, Enum):
    """Resultado determinístico da comparação VVUQ entre envelope numérico/teórico e experimento."""

    CONSISTENT_WITHIN_ENVELOPE = "CONSISTENT_WITHIN_ENVELOPE"
    DISCREPANT_OUT_OF_ENVELOPE = "DISCREPANT_OUT_OF_ENVELOPE"


FRONT_5_NUMERICAL_BACKENDS: frozenset[KaBandCorrelatedBackend] = frozenset(
    {
        KaBandCorrelatedBackend.CST_FULL_WAVE,
        KaBandCorrelatedBackend.HFSS_FULL_WAVE,
        KaBandCorrelatedBackend.FEM_FULL_WAVE,
        KaBandCorrelatedBackend.FDTD_FULL_WAVE,
    }
)

FRONT_6_NUMERICAL_BACKENDS: frozenset[KaBandCorrelatedBackend] = frozenset(
    {
        KaBandCorrelatedBackend.DFT_BAND_MAGNON,
        KaBandCorrelatedBackend.TIGHT_BINDING_MODEL,
        KaBandCorrelatedBackend.THEORETICAL_SYMMETRY_MODEL,
    }
)

FRONT_7_NUMERICAL_BACKENDS: frozenset[KaBandCorrelatedBackend] = frozenset(
    {
        KaBandCorrelatedBackend.GL_MODEL,
        KaBandCorrelatedBackend.SK_TIGHT_BINDING,
        KaBandCorrelatedBackend.DFT_CDW_MODEL,
    }
)

NUMERICAL_OR_THEORETICAL_BACKENDS: frozenset[KaBandCorrelatedBackend] = (
    FRONT_5_NUMERICAL_BACKENDS | FRONT_6_NUMERICAL_BACKENDS | FRONT_7_NUMERICAL_BACKENDS
)

EXPERIMENTAL_BACKENDS: frozenset[KaBandCorrelatedBackend] = frozenset(
    {
        KaBandCorrelatedBackend.ANECHOIC_CHAMBER_VNA_PARTICULATE,
        KaBandCorrelatedBackend.ARPES_SINGLE_CRYSTAL,
        KaBandCorrelatedBackend.INS_SINGLE_CRYSTAL,
        KaBandCorrelatedBackend.STM_CRYO_EXPERIMENTAL,
        KaBandCorrelatedBackend.NANO_ARPES_CRYO_EXPERIMENTAL,
        KaBandCorrelatedBackend.RAMAN_CRYO_EXPERIMENTAL,
    }
)

FRONT_ALLOWED_BACKENDS: Mapping[KaBandCorrelatedFront, frozenset[KaBandCorrelatedBackend]] = {
    KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA: (
        FRONT_5_NUMERICAL_BACKENDS
        | frozenset({KaBandCorrelatedBackend.ANECHOIC_CHAMBER_VNA_PARTICULATE})
    ),
    KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET: (
        FRONT_6_NUMERICAL_BACKENDS
        | frozenset(
            {
                KaBandCorrelatedBackend.ARPES_SINGLE_CRYSTAL,
                KaBandCorrelatedBackend.INS_SINGLE_CRYSTAL,
            }
        )
    ),
    KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW: (
        FRONT_7_NUMERICAL_BACKENDS
        | frozenset(
            {
                KaBandCorrelatedBackend.STM_CRYO_EXPERIMENTAL,
                KaBandCorrelatedBackend.NANO_ARPES_CRYO_EXPERIMENTAL,
                KaBandCorrelatedBackend.RAMAN_CRYO_EXPERIMENTAL,
            }
        )
    ),
}

BACKEND_ALLOWED_ORIGINS: Mapping[KaBandCorrelatedBackend, frozenset[DataOrigin]] = {
    **{backend: frozenset({DataOrigin.SIMULATION}) for backend in FRONT_5_NUMERICAL_BACKENDS},
    **{backend: NUMERICAL_OR_THEORETICAL_ORIGINS for backend in FRONT_6_NUMERICAL_BACKENDS},
    **{backend: NUMERICAL_OR_THEORETICAL_ORIGINS for backend in FRONT_7_NUMERICAL_BACKENDS},
    **{backend: ALLOWED_EXPERIMENTAL_ORIGINS for backend in EXPERIMENTAL_BACKENDS},
}


# ---------------------------------------------------------------------------
# Regras declarativas de mapeamento para `PhysicalMeasurement` + `DataOrigin`
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KaBandCorrelatedMappingRule:
    """Regra declarativa de mapeamento de um artefato das Frentes 5–7 para ``PhysicalMeasurement``."""

    backend: KaBandCorrelatedBackend
    origin: DataOrigin
    target_extension: RealityExtension
    target_symbol_type: str
    allowed_categories: frozenset[EpistemicCategory]
    can_promote_to_empirical_evidence: bool
    requires_observation_record: bool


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

KABAND_CORRELATED_MAPPING_RULES: Mapping[
    tuple[KaBandCorrelatedBackend, DataOrigin], KaBandCorrelatedMappingRule
] = {
    **{
        (backend, DataOrigin.SIMULATION): KaBandCorrelatedMappingRule(
            backend=backend,
            origin=DataOrigin.SIMULATION,
            target_extension=TARGET_EXTENSION,
            target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
            allowed_categories=_NUMERICAL_SIMULATION_CATEGORIES,
            can_promote_to_empirical_evidence=False,
            requires_observation_record=False,
        )
        for backend in NUMERICAL_OR_THEORETICAL_BACKENDS
        if DataOrigin.SIMULATION in BACKEND_ALLOWED_ORIGINS[backend]
    },
    **{
        (backend, DataOrigin.THEORETICAL): KaBandCorrelatedMappingRule(
            backend=backend,
            origin=DataOrigin.THEORETICAL,
            target_extension=TARGET_EXTENSION,
            target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
            allowed_categories=_NUMERICAL_THEORETICAL_CATEGORIES,
            can_promote_to_empirical_evidence=False,
            requires_observation_record=False,
        )
        for backend in NUMERICAL_OR_THEORETICAL_BACKENDS
        if DataOrigin.THEORETICAL in BACKEND_ALLOWED_ORIGINS[backend]
    },
    **{
        (backend, origin): KaBandCorrelatedMappingRule(
            backend=backend,
            origin=origin,
            target_extension=TARGET_EXTENSION,
            target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
            allowed_categories=PROTECTED_EMPIRICAL_CATEGORIES,
            can_promote_to_empirical_evidence=True,
            requires_observation_record=True,
        )
        for backend in EXPERIMENTAL_BACKENDS
        for origin in ALLOWED_EXPERIMENTAL_ORIGINS
    },
}


# ---------------------------------------------------------------------------
# Helpers puros de validação numérica e de tipo (zero `assert`)
# ---------------------------------------------------------------------------


def _require_finite_float(value: float, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Campo {field_name!r} exige valor numérico finito; recebido {value!r}.")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"Campo {field_name!r} rejeita valor não-finito: {value!r}.")
    return result


def _require_strict_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"Campo {field_name!r} exige booleano estrito; recebido {value!r}.")
    return value


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Campo {field_name!r} não pode ser vazio.")
    return value.strip()


def _validate_metric_fields(
    metric_name: str,
    metric_value: float,
    metric_uncertainty: float,
    metric_unit: str,
) -> tuple[str, float, float, str]:
    clean_name = _require_non_empty_str(metric_name, "metric_name")
    m_val = _require_finite_float(metric_value, "metric_value")
    m_unc = _require_finite_float(metric_uncertainty, "metric_uncertainty")
    if m_unc < 0.0:
        raise ValueError(f"metric_uncertainty deve ser >= 0; recebido {m_unc!r}.")
    if not isinstance(metric_unit, str) or metric_unit not in SUPPORTED_METRIC_UNITS:
        raise ValueError(
            f"metric_unit não suportada: {metric_unit!r}; "
            f"esperado um de {sorted(SUPPORTED_METRIC_UNITS)}."
        )
    if metric_unit == "1" and (m_val < 0.0 or m_val > 1.0):
        raise ValueError(
            f"metric_value adimensional ('1') deve estar em [0, 1]; recebido {m_val!r}."
        )
    return clean_name, m_val, m_unc, metric_unit


# ---------------------------------------------------------------------------
# Envelopes imutáveis por frente (Frentes 5, 6 e 7)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KaBandMtmAntennaEnvelope:
    """Envelope físico da Frente 5: Antena MTM em banda Ka (26,5–40,0 GHz, doi:10.3390/s25113545)."""

    f_low_ghz: float
    f_high_ghz: float
    resonant_frequency_ghz: float
    freq_uncertainty_ghz: float
    s11_mag_sq: float
    s21_mag_sq: float
    return_loss_db: float
    vswr_at_resonance: float
    realized_gain_dbi: float
    directivity_dbi: float
    radiation_efficiency: float
    total_efficiency: float
    metric_name: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str = "GHz"
    target_toxic_metals: tuple[str, ...] = ("Pb", "Hg", "Cd")
    particulate_sensing_medium: str = "toxic_metal_particulate_layer"
    real_particulate_reference_lot: str | None = None

    def __post_init__(self) -> None:
        f_low = _require_finite_float(self.f_low_ghz, "f_low_ghz")
        f_high = _require_finite_float(self.f_high_ghz, "f_high_ghz")
        f_res = _require_finite_float(self.resonant_frequency_ghz, "resonant_frequency_ghz")
        f_unc = _require_finite_float(self.freq_uncertainty_ghz, "freq_uncertainty_ghz")
        s11_sq = _require_finite_float(self.s11_mag_sq, "s11_mag_sq")
        s21_sq = _require_finite_float(self.s21_mag_sq, "s21_mag_sq")
        rl_db = _require_finite_float(self.return_loss_db, "return_loss_db")
        vswr = _require_finite_float(self.vswr_at_resonance, "vswr_at_resonance")
        gain = _require_finite_float(self.realized_gain_dbi, "realized_gain_dbi")
        directivity = _require_finite_float(self.directivity_dbi, "directivity_dbi")
        rad_eff = _require_finite_float(self.radiation_efficiency, "radiation_efficiency")
        tot_eff = _require_finite_float(self.total_efficiency, "total_efficiency")

        if f_low < KA_BAND_MIN_GHZ or f_low > KA_BAND_MAX_GHZ:
            raise ValueError(
                f"f_low_ghz ({f_low!r}) fora da banda Ka [{KA_BAND_MIN_GHZ}, {KA_BAND_MAX_GHZ}] GHz."
            )
        if f_high < KA_BAND_MIN_GHZ or f_high > KA_BAND_MAX_GHZ:
            raise ValueError(
                f"f_high_ghz ({f_high!r}) fora da banda Ka [{KA_BAND_MIN_GHZ}, {KA_BAND_MAX_GHZ}] GHz."
            )
        if f_high <= f_low:
            raise ValueError(
                f"f_high_ghz ({f_high!r}) deve ser estritamente maior que f_low_ghz ({f_low!r})."
            )
        if f_res < f_low or f_res > f_high:
            raise ValueError(
                f"resonant_frequency_ghz ({f_res!r}) deve estar dentro de [{f_low!r}, {f_high!r}] GHz."
            )
        if f_unc < 0.0:
            raise ValueError(f"freq_uncertainty_ghz deve ser >= 0; recebido {f_unc!r}.")

        if s11_sq < 0.0 or s11_sq > 1.0:
            raise ValueError(f"s11_mag_sq deve estar em [0, 1]; recebido {s11_sq!r}.")
        if s21_sq < 0.0 or s21_sq > 1.0:
            raise ValueError(f"s21_mag_sq deve estar em [0, 1]; recebido {s21_sq!r}.")
        if s11_sq + s21_sq > 1.0 + PASSIVITY_SUM_TOLERANCE:
            raise ValueError(
                f"Violação de passividade eletromagnética: |S11|^2 + |S21|^2 = "
                f"{s11_sq + s21_sq:.6f} > 1 + {PASSIVITY_SUM_TOLERANCE}."
            )
        if rl_db > 0.0:
            raise ValueError(
                f"return_loss_db deve ser <= 0 dB em antena passiva; recebido {rl_db!r}."
            )
        if vswr < 1.0:
            raise ValueError(f"vswr_at_resonance deve ser >= 1.0; recebido {vswr!r}.")
        if gain > directivity + GAIN_DIRECTIVITY_DB_TOLERANCE:
            raise ValueError(
                f"Violação de passividade: realized_gain_dbi ({gain!r}) excede "
                f"directivity_dbi ({directivity!r}) + {GAIN_DIRECTIVITY_DB_TOLERANCE} dB."
            )
        if rad_eff <= 0.0 or rad_eff > 1.0:
            raise ValueError(f"radiation_efficiency deve estar em (0, 1]; recebido {rad_eff!r}.")
        if tot_eff <= 0.0 or tot_eff > rad_eff:
            raise ValueError(
                f"total_efficiency ({tot_eff!r}) deve estar em (0, radiation_efficiency={rad_eff!r}]."
            )

        if (
            not isinstance(self.target_toxic_metals, tuple)
            or not self.target_toxic_metals
            or any(
                not isinstance(metal, str) or not metal.strip()
                for metal in self.target_toxic_metals
            )
        ):
            raise ValueError("target_toxic_metals deve ser uma tupla não-vazia de strings válidas.")

        medium = _require_non_empty_str(
            self.particulate_sensing_medium, "particulate_sensing_medium"
        )
        lot: str | None = None
        if self.real_particulate_reference_lot is not None:
            lot = _require_non_empty_str(
                self.real_particulate_reference_lot, "real_particulate_reference_lot"
            )

        m_name, m_val, m_unc, m_unit = _validate_metric_fields(
            self.metric_name,
            self.metric_value,
            self.metric_uncertainty,
            self.metric_unit,
        )

        object.__setattr__(self, "f_low_ghz", f_low)
        object.__setattr__(self, "f_high_ghz", f_high)
        object.__setattr__(self, "resonant_frequency_ghz", f_res)
        object.__setattr__(self, "freq_uncertainty_ghz", f_unc)
        object.__setattr__(self, "s11_mag_sq", s11_sq)
        object.__setattr__(self, "s21_mag_sq", s21_sq)
        object.__setattr__(self, "return_loss_db", rl_db)
        object.__setattr__(self, "vswr_at_resonance", vswr)
        object.__setattr__(self, "realized_gain_dbi", gain)
        object.__setattr__(self, "directivity_dbi", directivity)
        object.__setattr__(self, "radiation_efficiency", rad_eff)
        object.__setattr__(self, "total_efficiency", tot_eff)
        object.__setattr__(self, "particulate_sensing_medium", medium)
        object.__setattr__(self, "real_particulate_reference_lot", lot)
        object.__setattr__(self, "metric_name", m_name)
        object.__setattr__(self, "metric_value", m_val)
        object.__setattr__(self, "metric_uncertainty", m_unc)
        object.__setattr__(self, "metric_unit", m_unit)

    @property
    def bandwidth_ghz(self) -> float:
        """Largura de banda absoluta ``f_high_ghz - f_low_ghz`` em GHz."""
        return self.f_high_ghz - self.f_low_ghz

    def to_physical_measurement_payload(self) -> dict[str, Any]:
        """Retorna payload estrito compatível com o shape SHACL fechado ``PhysicalMeasurement``."""
        return {
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


@dataclass(frozen=True)
class C4AltermagnetEnvelope:
    """Envelope físico da Frente 6: Altermagnetos C4 sem espelhos (arXiv:2612.45355v1)."""

    material_formula: str
    magnetic_space_group: str
    mirror_planes_absent: bool
    c4t_symmetry_protected: bool
    net_magnetization_mu_b_per_fu: float
    electronic_nematic_director_deg: float
    magnonic_nematic_director_deg: float
    spin_splitting_mev: float
    magnon_chirality_splitting_mev: float
    temperature_k: float
    metric_name: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str = "deg"

    def __post_init__(self) -> None:
        formula = _require_non_empty_str(self.material_formula, "material_formula")
        msg = _require_non_empty_str(self.magnetic_space_group, "magnetic_space_group")
        mirror_absent = _require_strict_bool(self.mirror_planes_absent, "mirror_planes_absent")
        c4t_prot = _require_strict_bool(self.c4t_symmetry_protected, "c4t_symmetry_protected")

        if not mirror_absent:
            raise ValueError(
                "Frente 6 exige mirror_planes_absent=True (altermagneto C4 sem planos de espelho)."
            )
        if not c4t_prot:
            raise ValueError(
                "Frente 6 exige c4t_symmetry_protected=True (simetria C4T protetora obrigatória)."
            )

        m_net = _require_finite_float(
            self.net_magnetization_mu_b_per_fu, "net_magnetization_mu_b_per_fu"
        )
        if abs(m_net) > MAX_COMPENSATED_NET_MAGNETIZATION_MU_B_PER_FU:
            raise ValueError(
                f"Violação de compensação altermagnética: |M_net| = {abs(m_net):.4f} mu_B/f.u. "
                f"excede limite {MAX_COMPENSATED_NET_MAGNETIZATION_MU_B_PER_FU} mu_B/f.u."
            )

        phi_e = _require_finite_float(
            self.electronic_nematic_director_deg, "electronic_nematic_director_deg"
        )
        if phi_e < NEMATIC_DIRECTOR_MIN_DEG or phi_e >= NEMATIC_DIRECTOR_MAX_DEG:
            raise ValueError(
                f"electronic_nematic_director_deg ({phi_e!r}) deve estar no intervalo [0, 180) graus."
            )

        phi_m = _require_finite_float(
            self.magnonic_nematic_director_deg, "magnonic_nematic_director_deg"
        )
        if phi_m < NEMATIC_DIRECTOR_MIN_DEG or phi_m >= NEMATIC_DIRECTOR_MAX_DEG:
            raise ValueError(
                f"magnonic_nematic_director_deg ({phi_m!r}) deve estar no intervalo [0, 180) graus."
            )

        spin_split = _require_finite_float(self.spin_splitting_mev, "spin_splitting_mev")
        if spin_split < 0.0:
            raise ValueError(f"spin_splitting_mev deve ser >= 0 meV; recebido {spin_split!r}.")

        magnon_split = _require_finite_float(
            self.magnon_chirality_splitting_mev, "magnon_chirality_splitting_mev"
        )
        if magnon_split < 0.0:
            raise ValueError(
                f"magnon_chirality_splitting_mev deve ser >= 0 meV; recebido {magnon_split!r}."
            )

        temp_k = _require_finite_float(self.temperature_k, "temperature_k")
        if temp_k < 0.0:
            raise ValueError(f"temperature_k deve ser >= 0 K; recebido {temp_k!r}.")

        m_name, m_val, m_unc, m_unit = _validate_metric_fields(
            self.metric_name,
            self.metric_value,
            self.metric_uncertainty,
            self.metric_unit,
        )

        object.__setattr__(self, "material_formula", formula)
        object.__setattr__(self, "magnetic_space_group", msg)
        object.__setattr__(self, "mirror_planes_absent", mirror_absent)
        object.__setattr__(self, "c4t_symmetry_protected", c4t_prot)
        object.__setattr__(self, "net_magnetization_mu_b_per_fu", m_net)
        object.__setattr__(self, "electronic_nematic_director_deg", phi_e)
        object.__setattr__(self, "magnonic_nematic_director_deg", phi_m)
        object.__setattr__(self, "spin_splitting_mev", spin_split)
        object.__setattr__(self, "magnon_chirality_splitting_mev", magnon_split)
        object.__setattr__(self, "temperature_k", temp_k)
        object.__setattr__(self, "metric_name", m_name)
        object.__setattr__(self, "metric_value", m_val)
        object.__setattr__(self, "metric_uncertainty", m_unc)
        object.__setattr__(self, "metric_unit", m_unit)

    def to_physical_measurement_payload(self) -> dict[str, Any]:
        """Retorna payload estrito compatível com o shape SHACL fechado ``PhysicalMeasurement``."""
        return {
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


@dataclass(frozen=True)
class RhombohedralHexalayerCdwEnvelope:
    """Envelope físico da Frente 7: CDW histerética em grafeno romboédrico hexacamada (arXiv:2612.47233v1)."""

    layer_count: int
    temperature_k: float
    critical_temperature_tc_k: float
    cdw_phase_claimed_active: bool
    hysteretic_switching_claimed: bool
    critical_b_perp_t: float
    electron_phonon_coupling_lambda_q: float
    supercell_wavevector_qx_reciprocal: float
    competing_fm_omitted: bool
    critical_b_perp_overestimation_disclosed: bool
    room_temperature_device_ready: bool
    metric_name: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str = "K"
    stacking_order: str = CANONICAL_RHOMBOHEDRAL_STACKING

    def __post_init__(self) -> None:
        stacking = _require_non_empty_str(self.stacking_order, "stacking_order")
        if stacking != CANONICAL_RHOMBOHEDRAL_STACKING:
            raise ValueError(
                f"Frente 7 exige stacking_order={CANONICAL_RHOMBOHEDRAL_STACKING!r}; "
                f"recebido {stacking!r}."
            )
        if isinstance(self.layer_count, bool) or not isinstance(self.layer_count, int):
            raise ValueError(
                f"layer_count deve ser inteiro estrito (6); recebido {self.layer_count!r}."
            )
        if self.layer_count != HEXALAYER_GRAPHENE_LAYERS:
            raise ValueError(
                f"Frente 7 exige grafeno romboédrico hexacamada (layer_count=6); "
                f"recebido {self.layer_count!r}."
            )

        temp_k = _require_finite_float(self.temperature_k, "temperature_k")
        tc_k = _require_finite_float(self.critical_temperature_tc_k, "critical_temperature_tc_k")
        cdw_active = _require_strict_bool(self.cdw_phase_claimed_active, "cdw_phase_claimed_active")
        hysteretic = _require_strict_bool(
            self.hysteretic_switching_claimed, "hysteretic_switching_claimed"
        )
        b_perp = _require_finite_float(self.critical_b_perp_t, "critical_b_perp_t")
        lambda_q = _require_finite_float(
            self.electron_phonon_coupling_lambda_q, "electron_phonon_coupling_lambda_q"
        )
        qx_inv = _require_finite_float(
            self.supercell_wavevector_qx_reciprocal, "supercell_wavevector_qx_reciprocal"
        )
        fm_omitted = _require_strict_bool(self.competing_fm_omitted, "competing_fm_omitted")
        b_perp_disclosed = _require_strict_bool(
            self.critical_b_perp_overestimation_disclosed,
            "critical_b_perp_overestimation_disclosed",
        )
        rt_ready = _require_strict_bool(
            self.room_temperature_device_ready, "room_temperature_device_ready"
        )

        if tc_k <= 0.0 or tc_k > MAX_CRYOGENIC_CDW_TEMPERATURE_K:
            raise ValueError(
                f"critical_temperature_tc_k ({tc_k!r} K) deve estar no regime criogênico "
                f"(0, {MAX_CRYOGENIC_CDW_TEMPERATURE_K}] K."
            )
        if temp_k <= 0.0 or temp_k > MAX_CRYOGENIC_CDW_TEMPERATURE_K:
            raise ValueError(
                f"temperature_k ({temp_k!r} K) deve estar no regime criogênico "
                f"(0, {MAX_CRYOGENIC_CDW_TEMPERATURE_K}] K."
            )
        if cdw_active and temp_k > tc_k + TEMPERATURE_K_TOLERANCE:
            raise ValueError(
                f"Violação de fronteira criogênica CDW: temperature_k ({temp_k!r} K) > "
                f"critical_temperature_tc_k ({tc_k!r} K) com cdw_phase_claimed_active=True."
            )
        if b_perp <= 0.0:
            raise ValueError(f"critical_b_perp_t deve ser > 0 T; recebido {b_perp!r}.")
        if lambda_q <= 0.0 or lambda_q > 1.0:
            raise ValueError(
                f"electron_phonon_coupling_lambda_q deve estar em (0, 1]; recebido {lambda_q!r}."
            )
        if qx_inv <= 1.0:
            raise ValueError(
                f"supercell_wavevector_qx_reciprocal deve ser > 1; recebido {qx_inv!r}."
            )
        if fm_omitted and not b_perp_disclosed:
            raise ValueError(
                "Quando competing_fm_omitted=True, a superestimação do campo crítico B_perp "
                "(critical_b_perp_overestimation_disclosed=True) deve ser explicitamente declarada."
            )
        if rt_ready:
            raise ValueError(
                "Violação de regime criogênico: room_temperature_device_ready=True é proibido "
                "para a CDW criogênica em grafeno romboédrico hexacamada (Tc ~ 7.6 K <= 20 K)."
            )

        m_name, m_val, m_unc, m_unit = _validate_metric_fields(
            self.metric_name,
            self.metric_value,
            self.metric_uncertainty,
            self.metric_unit,
        )

        object.__setattr__(self, "stacking_order", stacking)
        object.__setattr__(self, "temperature_k", temp_k)
        object.__setattr__(self, "critical_temperature_tc_k", tc_k)
        object.__setattr__(self, "cdw_phase_claimed_active", cdw_active)
        object.__setattr__(self, "hysteretic_switching_claimed", hysteretic)
        object.__setattr__(self, "critical_b_perp_t", b_perp)
        object.__setattr__(self, "electron_phonon_coupling_lambda_q", lambda_q)
        object.__setattr__(self, "supercell_wavevector_qx_reciprocal", qx_inv)
        object.__setattr__(self, "competing_fm_omitted", fm_omitted)
        object.__setattr__(self, "critical_b_perp_overestimation_disclosed", b_perp_disclosed)
        object.__setattr__(self, "room_temperature_device_ready", rt_ready)
        object.__setattr__(self, "metric_name", m_name)
        object.__setattr__(self, "metric_value", m_val)
        object.__setattr__(self, "metric_uncertainty", m_unc)
        object.__setattr__(self, "metric_unit", m_unit)

    def to_physical_measurement_payload(self) -> dict[str, Any]:
        """Retorna payload estrito compatível com o shape SHACL fechado ``PhysicalMeasurement``."""
        return {
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


KaBandCorrelatedEnvelope = (
    KaBandMtmAntennaEnvelope | C4AltermagnetEnvelope | RhombohedralHexalayerCdwEnvelope
)

# Envelopes numéricos/teóricos de referência — Frentes 5, 6 e 7
HASSAN_2025_KA_BAND_MTM_CST_ENVELOPE = KaBandMtmAntennaEnvelope(
    f_low_ghz=27.5,
    f_high_ghz=38.5,
    resonant_frequency_ghz=32.4,
    freq_uncertainty_ghz=0.15,
    s11_mag_sq=0.02,
    s21_mag_sq=0.0,
    return_loss_db=-17.0,
    vswr_at_resonance=1.33,
    realized_gain_dbi=5.2,
    directivity_dbi=6.0,
    radiation_efficiency=0.88,
    total_efficiency=0.83,
    metric_name="resonant_frequency_ghz",
    metric_value=32.4,
    metric_uncertainty=0.15,
    metric_unit="GHz",
    target_toxic_metals=("Pb", "Hg", "Cd"),
    particulate_sensing_medium="dielectric_slab_proxy_cst",
    real_particulate_reference_lot=None,
)

MAZUMDAR_2026_ALPHA_MNO2_THEORY_ENVELOPE = C4AltermagnetEnvelope(
    material_formula="alpha-MnO2",
    magnetic_space_group="P4_2'/mnm'",
    mirror_planes_absent=True,
    c4t_symmetry_protected=True,
    net_magnetization_mu_b_per_fu=0.0,
    electronic_nematic_director_deg=24.5,
    magnonic_nematic_director_deg=61.0,
    spin_splitting_mev=115.0,
    magnon_chirality_splitting_mev=8.4,
    temperature_k=0.0,
    metric_name="electronic_nematic_director_deg",
    metric_value=24.5,
    metric_uncertainty=1.5,
    metric_unit="deg",
)

YAN_2026_HEXALAYER_CDW_GL_SK_DFT_ENVELOPE = RhombohedralHexalayerCdwEnvelope(
    layer_count=HEXALAYER_GRAPHENE_LAYERS,
    temperature_k=4.2,
    critical_temperature_tc_k=CDW_REFERENCE_TC_K,
    cdw_phase_claimed_active=True,
    hysteretic_switching_claimed=True,
    critical_b_perp_t=CDW_REFERENCE_B_PERP_T,
    electron_phonon_coupling_lambda_q=CDW_REFERENCE_LAMBDA_Q,
    supercell_wavevector_qx_reciprocal=CDW_REFERENCE_QX_RECIPROCAL,
    competing_fm_omitted=True,
    critical_b_perp_overestimation_disclosed=True,
    room_temperature_device_ready=False,
    metric_name="critical_temperature_tc_k",
    metric_value=CDW_REFERENCE_TC_K,
    metric_uncertainty=0.4,
    metric_unit="K",
)

FRONT_EXPECTED_ENVELOPE_TYPE: Mapping[KaBandCorrelatedFront, type[Any]] = {
    KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA: KaBandMtmAntennaEnvelope,
    KaBandCorrelatedFront.FRONT_6_C4_MIRRORLESS_ALTERMAGNET: C4AltermagnetEnvelope,
    KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW: RhombohedralHexalayerCdwEnvelope,
}


# ---------------------------------------------------------------------------
# Artefato unificado e resultado de comparação VVUQ
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class KaBandCorrelatedArtifact:
    """Contrato imutável de artefato das Frentes 5–7 (numérico/teórico ou experimental)."""

    artifact_id: str
    front: KaBandCorrelatedFront
    backend: KaBandCorrelatedBackend
    origin: DataOrigin
    epistemic_category: EpistemicCategory
    maturity: EpistemicMaturity
    envelope: KaBandCorrelatedEnvelope
    source_id: str
    reference_id: str
    profile_id: str = EMW_KABAND_CORRELATED_PROFILE_ID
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
        if not isinstance(self.front, KaBandCorrelatedFront):
            raise ValueError(f"front inválido: {self.front!r}.")
        if not isinstance(self.backend, KaBandCorrelatedBackend):
            raise ValueError(f"backend inválido: {self.backend!r}.")
        if not isinstance(self.origin, DataOrigin):
            raise ValueError(f"origin inválido: {self.origin!r}.")
        if not isinstance(self.epistemic_category, EpistemicCategory):
            raise ValueError(f"epistemic_category inválido: {self.epistemic_category!r}.")
        if not isinstance(self.maturity, EpistemicMaturity):
            raise ValueError(f"maturity inválido: {self.maturity!r}.")
        if not isinstance(
            self.envelope,
            (
                KaBandMtmAntennaEnvelope,
                C4AltermagnetEnvelope,
                RhombohedralHexalayerCdwEnvelope,
            ),
        ):
            raise ValueError(
                f"envelope inválido para {EMW_KABAND_CORRELATED_PROFILE_ID!r}: "
                f"{type(self.envelope).__name__}."
            )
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
class KaBandCorrelatedVvuqComparisonResult:
    """Resultado determinístico da comparação VVUQ entre simulação/teoria e medição experimental."""

    numerical_artifact_id: str
    experimental_artifact_id: str
    front: KaBandCorrelatedFront
    numerical_backend: KaBandCorrelatedBackend
    experimental_backend: KaBandCorrelatedBackend
    metric_name: str
    metric_unit: str
    metric_delta: float
    combined_metric_uncertainty: float
    effective_tolerance: float
    verdict: KaBandCorrelatedVvuqVerdict
    reasons: tuple[str, ...]
    comparison_digest_sha256: str


# ---------------------------------------------------------------------------
# Protocolos do perfil `emw_kaband_correlated_phases`
# ---------------------------------------------------------------------------


@runtime_checkable
class KaBandCorrelatedMapperProtocol(Protocol):
    """Protocolo de mapeamento de ``KaBandCorrelatedArtifact`` para ``PhysicalMeasurement``."""

    def resolve_mapping_rule(
        self,
        artifact: KaBandCorrelatedArtifact,
    ) -> KaBandCorrelatedMappingRule: ...

    def to_physical_measurement_node(
        self,
        artifact: KaBandCorrelatedArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> EpistemicNode: ...

    def to_measurement_quantity(
        self,
        artifact: KaBandCorrelatedArtifact,
    ) -> MeasurementQuantity: ...


@runtime_checkable
class KaBandCorrelatedValidatorProtocol(Protocol):
    """Protocolo de validação fail-closed e comparação VVUQ para as Frentes 5–7."""

    def validate_artifact(
        self,
        artifact: KaBandCorrelatedArtifact,
    ) -> KaBandCorrelatedMappingRule: ...

    def promote_to_empirical_evidence(
        self,
        artifact: KaBandCorrelatedArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
        target_maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    ) -> EpistemicNode: ...

    def compare_numerical_vs_experimental(
        self,
        numerical_artifact: KaBandCorrelatedArtifact,
        experimental_artifact: KaBandCorrelatedArtifact,
        *,
        max_metric_delta: float = 1.0,
    ) -> KaBandCorrelatedVvuqComparisonResult: ...


# ---------------------------------------------------------------------------
# Implementação fail-closed do validador e mapeador (Frentes 5–7)
# ---------------------------------------------------------------------------

_NON_EMPIRICAL_METADATA_TOKENS: frozenset[str] = frozenset(
    {
        "simulation",
        "simulated",
        "synthetic",
        "theoretical",
        "mock",
        "generated",
        "analytical",
        "model_only",
        "cst",
        "cst_full_wave",
        "hfss",
        "hfss_full_wave",
        "comsol",
        "lumerical",
        "meep",
        "fem",
        "fem_full_wave",
        "fdtd",
        "fdtd_full_wave",
        "full_wave",
        "full-wave",
        "dft",
        "dft_band_magnon",
        "dft_cdw_model",
        "vasp",
        "quantum_espresso",
        "tight_binding",
        "tight-binding",
        "tight_binding_model",
        "slater_koster",
        "slater-koster",
        "sk_tight_binding",
        "ginzburg_landau",
        "ginzburg-landau",
        "gl_model",
        "spin_wave",
        "spin-wave",
    }
)

_PLACEHOLDER_LOT_TOKENS: frozenset[str] = frozenset(
    {
        "tbd",
        "todo",
        "n/a",
        "na",
        "none",
        "null",
        "placeholder",
        "unknown",
        "mock",
        "dummy",
        "simulated",
        "simulation",
        "synthetic",
        "proxy",
        "dielectric_proxy",
    }
)


def _metadata_contains_non_empirical_marker(metadata: Mapping[str, Any]) -> bool:
    if metadata.get("is_synthetic") is True or metadata.get("synthetic") is True:
        return True
    raw_origin = metadata.get("origin")
    if isinstance(raw_origin, DataOrigin):
        return raw_origin in FORBIDDEN_EXPERIMENTAL_ORIGINS
    if isinstance(raw_origin, str) and raw_origin.strip().lower() in _NON_EMPIRICAL_METADATA_TOKENS:
        return True
    for key in ("solver", "model", "backend", "measurement_or_solver_engine"):
        raw_val = metadata.get(key)
        if isinstance(raw_val, str):
            normalized = raw_val.strip().lower()
            if normalized in _NON_EMPIRICAL_METADATA_TOKENS or any(
                token in normalized
                for token in (
                    "cst",
                    "hfss",
                    "fdtd",
                    "full_wave",
                    "full-wave",
                    "vasp",
                    "tight_binding",
                    "tight-binding",
                    "slater_koster",
                    "slater-koster",
                    "ginzburg_landau",
                    "ginzburg-landau",
                    "simulated",
                    "synthetic",
                )
            ):
                return True
    return False


def _is_placeholder_particulate_lot(lot: str) -> bool:
    normalized = lot.strip().lower()
    if len(normalized) < 4:
        return True
    if normalized in _PLACEHOLDER_LOT_TOKENS:
        return True
    return any(
        token in normalized for token in ("placeholder", "simulated", "synthetic", "mock", "proxy")
    )


def _extract_envelope_metadata(envelope: KaBandCorrelatedEnvelope) -> dict[str, Any]:
    if isinstance(envelope, KaBandMtmAntennaEnvelope):
        data: dict[str, Any] = {
            "f_low_ghz": envelope.f_low_ghz,
            "f_high_ghz": envelope.f_high_ghz,
            "bandwidth_ghz": envelope.bandwidth_ghz,
            "resonant_frequency_ghz": envelope.resonant_frequency_ghz,
            "freq_uncertainty_ghz": envelope.freq_uncertainty_ghz,
            "s11_mag_sq": envelope.s11_mag_sq,
            "s21_mag_sq": envelope.s21_mag_sq,
            "return_loss_db": envelope.return_loss_db,
            "vswr_at_resonance": envelope.vswr_at_resonance,
            "realized_gain_dbi": envelope.realized_gain_dbi,
            "directivity_dbi": envelope.directivity_dbi,
            "radiation_efficiency": envelope.radiation_efficiency,
            "total_efficiency": envelope.total_efficiency,
            "target_toxic_metals": list(envelope.target_toxic_metals),
            "particulate_sensing_medium": envelope.particulate_sensing_medium,
            "metric_name": envelope.metric_name,
        }
        if envelope.real_particulate_reference_lot is not None:
            data["real_particulate_reference_lot"] = envelope.real_particulate_reference_lot
        return data

    if isinstance(envelope, C4AltermagnetEnvelope):
        return {
            "material_formula": envelope.material_formula,
            "magnetic_space_group": envelope.magnetic_space_group,
            "mirror_planes_absent": envelope.mirror_planes_absent,
            "c4t_symmetry_protected": envelope.c4t_symmetry_protected,
            "net_magnetization_mu_b_per_fu": envelope.net_magnetization_mu_b_per_fu,
            "electronic_nematic_director_deg": envelope.electronic_nematic_director_deg,
            "magnonic_nematic_director_deg": envelope.magnonic_nematic_director_deg,
            "spin_splitting_mev": envelope.spin_splitting_mev,
            "magnon_chirality_splitting_mev": envelope.magnon_chirality_splitting_mev,
            "temperature_k": envelope.temperature_k,
            "metric_name": envelope.metric_name,
        }

    return {
        "stacking_order": envelope.stacking_order,
        "layer_count": envelope.layer_count,
        "temperature_k": envelope.temperature_k,
        "critical_temperature_tc_k": envelope.critical_temperature_tc_k,
        "cdw_phase_claimed_active": envelope.cdw_phase_claimed_active,
        "hysteretic_switching_claimed": envelope.hysteretic_switching_claimed,
        "critical_b_perp_t": envelope.critical_b_perp_t,
        "electron_phonon_coupling_lambda_q": envelope.electron_phonon_coupling_lambda_q,
        "supercell_wavevector_qx_reciprocal": envelope.supercell_wavevector_qx_reciprocal,
        "competing_fm_omitted": envelope.competing_fm_omitted,
        "critical_b_perp_overestimation_disclosed": (
            envelope.critical_b_perp_overestimation_disclosed
        ),
        "room_temperature_device_ready": envelope.room_temperature_device_ready,
        "metric_name": envelope.metric_name,
    }


class KaBandCorrelatedValidator:
    """Validador fail-closed e mapeador do perfil ``emw_kaband_correlated_phases`` (Frentes 5–7).

    Impede epistemic laundering bloqueando:
    - ``DataOrigin.SIMULATION``, ``DataOrigin.THEORETICAL``, ``DataOrigin.SYNTHETIC``,
      ``DataOrigin.DERIVED`` e ``DataOrigin.UNKNOWN`` em promoção a evidência experimental;
    - Todas as categorias em ``FORBIDDEN_PROMOTION_SOURCES``;
    - Promoção de ``CST``/``HFSS``/``FEM``/``FDTD`` (Frente 5), ``DFT``/``tight-binding``/teoria
      (Frente 6) e ``GL``/``SK``/``DFT`` (Frente 7) para ``EpistemicCategory.EVIDENCE``;
    - Comparação VVUQ numérico-vs-numérico ou teórico-vs-teórico.
    """

    def __init__(
        self,
        *,
        parser: EpistemicParser | None = None,
        registry: OntologyRegistry | None = None,
    ) -> None:
        self._parser = parser if parser is not None else EpistemicParser()
        self._registry = registry if registry is not None else OntologyRegistry(load_defaults=True)
        self._shacl = ShaclShapeValidator(self._registry)

    def resolve_mapping_rule(
        self,
        artifact: KaBandCorrelatedArtifact,
    ) -> KaBandCorrelatedMappingRule:
        """Resolve fail-closed a regra de mapeamento para ``PhysicalMeasurement`` + ``DataOrigin``."""
        if not isinstance(artifact, KaBandCorrelatedArtifact):
            raise OntologyValidationError(
                f"Artefato inválido para perfil {EMW_KABAND_CORRELATED_PROFILE_ID!r}: "
                f"{type(artifact).__name__}."
            )
        if artifact.profile_id != EMW_KABAND_CORRELATED_PROFILE_ID:
            raise OntologyValidationError(
                f"profile_id incompatível: esperado {EMW_KABAND_CORRELATED_PROFILE_ID!r}, "
                f"recebido {artifact.profile_id!r}."
            )

        expected_envelope_type = FRONT_EXPECTED_ENVELOPE_TYPE[artifact.front]
        if not isinstance(artifact.envelope, expected_envelope_type):
            raise OntologyValidationError(
                f"Envelope {type(artifact.envelope).__name__} incompatível com a frente "
                f"{artifact.front.value!r} (esperado {expected_envelope_type.__name__}) "
                f"no artefato {artifact.artifact_id!r}."
            )

        allowed_backends = FRONT_ALLOWED_BACKENDS.get(artifact.front, frozenset())
        if artifact.backend not in allowed_backends:
            raise OntologyValidationError(
                f"Backend {artifact.backend.value!r} incompatível com a frente "
                f"{artifact.front.value!r} no artefato {artifact.artifact_id!r}."
            )

        allowed_origins = BACKEND_ALLOWED_ORIGINS.get(artifact.backend, frozenset())
        if artifact.origin not in allowed_origins:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: backend {artifact.backend.value!r} não pode "
                f"declarar DataOrigin={artifact.origin.value!r} no artefato "
                f"{artifact.artifact_id!r}."
            )

        rule = KABAND_CORRELATED_MAPPING_RULES.get((artifact.backend, artifact.origin))
        if rule is None:
            raise EpistemicLaunderingError(
                f"Regra de mapeamento inexistente para ({artifact.backend.value!r}, "
                f"{artifact.origin.value!r}) no artefato {artifact.artifact_id!r}."
            )
        return rule

    def validate_artifact(
        self,
        artifact: KaBandCorrelatedArtifact,
    ) -> KaBandCorrelatedMappingRule:
        """Valida fail-closed proveniência, categoria epistêmica, invariantes físicos e metadados."""
        rule = self.resolve_mapping_rule(artifact)

        if (
            artifact.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES
            and artifact.origin in FORBIDDEN_EXPERIMENTAL_ORIGINS
        ):
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: origem {artifact.origin.value!r} não pode ser "
                f"rotulada como {artifact.epistemic_category.value} no artefato "
                f"{artifact.artifact_id!r}."
            )

        if artifact.epistemic_category not in rule.allowed_categories:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: categoria {artifact.epistemic_category.value} "
                f"não permitida para ({artifact.backend.value!r}, {artifact.origin.value!r}) "
                f"no artefato {artifact.artifact_id!r}."
            )

        # Frente 5 experimental exige lote certificado de particulado real (não-placeholder)
        if (
            artifact.front is KaBandCorrelatedFront.FRONT_5_KA_BAND_MTM_ANTENNA
            and artifact.backend is KaBandCorrelatedBackend.ANECHOIC_CHAMBER_VNA_PARTICULATE
            and isinstance(artifact.envelope, KaBandMtmAntennaEnvelope)
        ):
            lot = artifact.envelope.real_particulate_reference_lot
            if lot is None or _is_placeholder_particulate_lot(lot):
                raise OntologyValidationError(
                    f"Evidência experimental da Frente 5 ({artifact.artifact_id!r}) exige "
                    "real_particulate_reference_lot certificado e não-placeholder."
                )

        # Frente 7 numérica (GL/SK/DFT) exige declaração obrigatória da omissão de FM e B_perp
        if (
            artifact.front is KaBandCorrelatedFront.FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW
            and artifact.backend in FRONT_7_NUMERICAL_BACKENDS
            and isinstance(artifact.envelope, RhombohedralHexalayerCdwEnvelope)
            and not (
                artifact.envelope.competing_fm_omitted
                and artifact.envelope.critical_b_perp_overestimation_disclosed
            )
        ):
            raise OntologyValidationError(
                f"Modelo GL/SK/DFT da Frente 7 ({artifact.artifact_id!r}) exige declaração "
                "explícita de competing_fm_omitted=True e "
                "critical_b_perp_overestimation_disclosed=True (superestimação de B_perp = 7.4 T)."
            )

        parsed_meta = artifact.parsed_metadata()
        if (
            artifact.origin in ALLOWED_EXPERIMENTAL_ORIGINS
            or artifact.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES
        ) and _metadata_contains_non_empirical_marker(parsed_meta):
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: metadados do artefato {artifact.artifact_id!r} "
                "contêm marcador de dado simulado/sintético/teórico ou solver numérico."
            )

        return rule

    def to_measurement_quantity(
        self,
        artifact: KaBandCorrelatedArtifact,
    ) -> MeasurementQuantity:
        """Projeta a métrica primária do artefato em ``MeasurementQuantity`` SI."""
        self.validate_artifact(artifact)
        env = artifact.envelope
        metric_dim, metric_scale = SUPPORTED_METRIC_UNITS[env.metric_unit]
        return MeasurementQuantity(
            value=env.metric_value,
            uncertainty=env.metric_uncertainty,
            dimension=metric_dim,
            unit_label=env.metric_unit,
            calibration=artifact.calibration,
            scale_to_si=metric_scale,
        )

    def to_physical_measurement_node(
        self,
        artifact: KaBandCorrelatedArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> EpistemicNode:
        """Mapeia ``KaBandCorrelatedArtifact`` para ``EpistemicNode`` em ``RealityExtension.PHYSICAL``."""
        rule = self.validate_artifact(artifact)
        if (
            rule.requires_observation_record
            and artifact.epistemic_category is EpistemicCategory.EVIDENCE
            and observation_record is None
        ):
            raise EpistemicLaunderingError(
                f"Artefato experimental {artifact.artifact_id!r} em "
                "EpistemicCategory.EVIDENCE exige RawObservationRecord íntegro."
            )

        node_metadata: dict[str, Any] = artifact.parsed_metadata()
        node_metadata.update(
            {
                "profile_id": artifact.profile_id,
                "contract_id": canonical_contract_id_for_front(artifact.front),
                "schema_version": EMW_KABAND_CORRELATED_SCHEMA_VERSION,
                "artifact_id": artifact.artifact_id,
                "front": artifact.front.value,
                "backend": artifact.backend.value,
                "reference_id": artifact.reference_id,
                **_extract_envelope_metadata(artifact.envelope),
            }
        )
        if artifact.observed_at_utc is not None:
            node_metadata["observed_at_utc"] = artifact.observed_at_utc
        if artifact.calibration is not None:
            node_metadata["calibration_instrument_id"] = artifact.calibration.instrument_id
            node_metadata["calibrated_at_utc"] = artifact.calibration.calibrated_at_utc

        node = self._parser.parse_node(
            node_id=artifact.artifact_id,
            category=artifact.epistemic_category,
            maturity=artifact.maturity,
            extension=rule.target_extension,
            symbol_type=rule.target_symbol_type,
            payload=artifact.envelope.to_physical_measurement_payload(),
            origin=artifact.origin,
            is_synthetic=artifact.origin in SYNTHETIC_ORIGINS,
            source_id=artifact.source_id,
            observation_record=observation_record,
            metadata=node_metadata,
        )
        self._shacl.validate_node(
            node,
            frozenset({RealityExtension.PHYSICAL}),
            fail_closed=True,
        )
        return node

    def promote_to_empirical_evidence(
        self,
        artifact: KaBandCorrelatedArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
        target_maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    ) -> EpistemicNode:
        """Promove artefato experimental válido das Frentes 5–7 a ``EpistemicCategory.EVIDENCE``.

        Rejeita explicitamente todas as origens em ``FORBIDDEN_EXPERIMENTAL_ORIGINS``,
        todos os backends numéricos/teóricos (``CST``/``HFSS``/``FEM``/``FDTD``,
        ``DFT``/``tight-binding``/teoria, ``GL``/``SK``/``DFT``) e todas as categorias em
        ``FORBIDDEN_PROMOTION_SOURCES``.
        """
        if not isinstance(artifact, KaBandCorrelatedArtifact):
            raise OntologyValidationError(
                f"Artefato inválido para promoção a EVIDENCE: {type(artifact).__name__}."
            )
        if (
            artifact.origin in FORBIDDEN_EXPERIMENTAL_ORIGINS
            or artifact.origin not in ALLOWED_EXPERIMENTAL_ORIGINS
        ):
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: DataOrigin={artifact.origin.value!r} "
                f"(backend={artifact.backend.value!r}, artefato={artifact.artifact_id!r}) "
                "não pode ser promovido a EpistemicCategory.EVIDENCE experimental."
            )
        if artifact.backend in NUMERICAL_OR_THEORETICAL_BACKENDS:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: backend numérico/teórico {artifact.backend.value!r} "
                f"(artefato {artifact.artifact_id!r}) não pode ser promovido a "
                "EpistemicCategory.EVIDENCE experimental."
            )
        if artifact.epistemic_category in FORBIDDEN_PROMOTION_SOURCES:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: categoria {artifact.epistemic_category.value} "
                f"(artefato {artifact.artifact_id!r}) pertence a FORBIDDEN_PROMOTION_SOURCES "
                "e não pode ser promovida a EpistemicCategory.EVIDENCE experimental."
            )

        rule = self.validate_artifact(artifact)
        if not rule.can_promote_to_empirical_evidence:
            raise EpistemicLaunderingError(
                f"Regra de mapeamento bloqueia promoção do artefato {artifact.artifact_id!r} "
                "para EpistemicCategory.EVIDENCE experimental."
            )
        if observation_record is None:
            raise EpistemicLaunderingError(
                f"Promoção do artefato experimental {artifact.artifact_id!r} a "
                "EpistemicCategory.EVIDENCE exige RawObservationRecord íntegro."
            )

        base_node = self.to_physical_measurement_node(
            artifact,
            observation_record=observation_record,
        )
        promoted = self._parser.promote_node(
            base_node,
            EpistemicCategory.EVIDENCE,
            target_maturity=target_maturity,
        )
        self._shacl.validate_node(
            promoted,
            frozenset({RealityExtension.PHYSICAL}),
            fail_closed=True,
        )
        return promoted

    def compare_numerical_vs_experimental(
        self,
        numerical_artifact: KaBandCorrelatedArtifact,
        experimental_artifact: KaBandCorrelatedArtifact,
        *,
        max_metric_delta: float = 1.0,
    ) -> KaBandCorrelatedVvuqComparisonResult:
        """Compara envelope numérico/teórico contra medição experimental (VVUQ).

        Rejeita explicitamente comparação numérico-vs-numérico ou teórico-vs-teórico
        (``EpistemicLaunderingError``), incompatibilidade de frentes (``OntologyValidationError``)
        e incompatibilidade de métrica/unidade (``DimensionalMismatchError``).
        """
        tol_metric = _require_finite_float(max_metric_delta, "max_metric_delta")
        if tol_metric < 0.0:
            raise ValueError(f"max_metric_delta deve ser >= 0; recebido {tol_metric!r}.")

        self.validate_artifact(numerical_artifact)
        self.validate_artifact(experimental_artifact)

        if (
            numerical_artifact.backend not in NUMERICAL_OR_THEORETICAL_BACKENDS
            or numerical_artifact.origin not in NUMERICAL_OR_THEORETICAL_ORIGINS
        ):
            raise EpistemicLaunderingError(
                "Primeiro artefato da comparação VVUQ exige backend numérico/teórico com "
                f"DataOrigin em {{simulation, theoretical}}; recebido "
                f"({numerical_artifact.backend.value!r}, {numerical_artifact.origin.value!r})."
            )

        if (
            experimental_artifact.backend not in EXPERIMENTAL_BACKENDS
            or experimental_artifact.origin not in ALLOWED_EXPERIMENTAL_ORIGINS
        ):
            raise EpistemicLaunderingError(
                "Comparação VVUQ rejeita numérico-vs-numérico: segundo artefato exige backend "
                f"experimental com DataOrigin em {{experiment, sensor}}; recebido "
                f"({experimental_artifact.backend.value!r}, "
                f"{experimental_artifact.origin.value!r})."
            )

        if numerical_artifact.front is not experimental_artifact.front:
            raise OntologyValidationError(
                f"Frentes incompatíveis na comparação VVUQ: "
                f"{numerical_artifact.front.value} != {experimental_artifact.front.value}."
            )

        num_env = numerical_artifact.envelope
        exp_env = experimental_artifact.envelope
        if num_env.metric_name != exp_env.metric_name or num_env.metric_unit != exp_env.metric_unit:
            raise DimensionalMismatchError(
                f"Métricas incompatíveis na comparação VVUQ: "
                f"{num_env.metric_name} [{num_env.metric_unit}] vs "
                f"{exp_env.metric_name} [{exp_env.metric_unit}]."
            )

        metric_delta = abs(exp_env.metric_value - num_env.metric_value)
        combined_unc = math.hypot(num_env.metric_uncertainty, exp_env.metric_uncertainty)
        effective_tol = tol_metric + combined_unc

        reasons: list[str] = []
        if metric_delta > effective_tol:
            reasons.append(
                f"Delta de {num_env.metric_name} ({metric_delta:.4f} {num_env.metric_unit}) "
                f"excede tolerância efetiva ({effective_tol:.4f} {num_env.metric_unit})."
            )

        verdict = (
            KaBandCorrelatedVvuqVerdict.CONSISTENT_WITHIN_ENVELOPE
            if not reasons
            else KaBandCorrelatedVvuqVerdict.DISCREPANT_OUT_OF_ENVELOPE
        )

        digest_payload = {
            "profile_id": EMW_KABAND_CORRELATED_PROFILE_ID,
            "contract_id": canonical_contract_id_for_front(numerical_artifact.front),
            "numerical_artifact_id": numerical_artifact.artifact_id,
            "experimental_artifact_id": experimental_artifact.artifact_id,
            "front": numerical_artifact.front.value,
            "numerical_backend": numerical_artifact.backend.value,
            "experimental_backend": experimental_artifact.backend.value,
            "metric_name": num_env.metric_name,
            "metric_unit": num_env.metric_unit,
            "metric_delta": metric_delta,
            "combined_metric_uncertainty": combined_unc,
            "effective_tolerance": effective_tol,
            "verdict": verdict.value,
            "reasons": reasons,
        }
        comparison_digest = sha256_jcs_digest(digest_payload)

        return KaBandCorrelatedVvuqComparisonResult(
            numerical_artifact_id=numerical_artifact.artifact_id,
            experimental_artifact_id=experimental_artifact.artifact_id,
            front=numerical_artifact.front,
            numerical_backend=numerical_artifact.backend,
            experimental_backend=experimental_artifact.backend,
            metric_name=num_env.metric_name,
            metric_unit=num_env.metric_unit,
            metric_delta=metric_delta,
            combined_metric_uncertainty=combined_unc,
            effective_tolerance=effective_tol,
            verdict=verdict,
            reasons=tuple(reasons),
            comparison_digest_sha256=comparison_digest,
        )


__all__ = [
    "ALLOWED_EXPERIMENTAL_ORIGINS",
    "BACKEND_ALLOWED_ORIGINS",
    "CANONICAL_RHOMBOHEDRAL_STACKING",
    "CDW_REFERENCE_B_PERP_T",
    "CDW_REFERENCE_LAMBDA_Q",
    "CDW_REFERENCE_QX_RECIPROCAL",
    "CDW_REFERENCE_TC_K",
    "DIMENSIONLESS",
    "DIM_ENERGY",
    "DIM_FREQUENCY",
    "DIM_MAGNETIC_FIELD",
    "DIM_TEMPERATURE",
    "EMW_CORRELATED_PHASES_CONTRACT_ID",
    "EMW_KABAND_CORRELATED_CONTRACT_IDS",
    "EMW_KABAND_CORRELATED_PROFILE_ID",
    "EMW_KABAND_CORRELATED_SCHEMA_VERSION",
    "EMW_KABAND_MTM_ANTENNA_CONTRACT_ID",
    "EXPERIMENTAL_BACKENDS",
    "FORBIDDEN_EXPERIMENTAL_ORIGINS",
    "FORBIDDEN_PROMOTION_SOURCES",
    "FRONT_5_NUMERICAL_BACKENDS",
    "FRONT_6_NUMERICAL_BACKENDS",
    "FRONT_7_NUMERICAL_BACKENDS",
    "FRONT_ALLOWED_BACKENDS",
    "FRONT_EXPECTED_ENVELOPE_TYPE",
    "FRONT_TO_CANONICAL_CONTRACT_ID",
    "GAIN_DIRECTIVITY_DB_TOLERANCE",
    "GHZ_TO_HZ_SCALE",
    "HASSAN_2025_KA_BAND_MTM_CST_ENVELOPE",
    "HASSAN_2025_SENSORS_DOI",
    "HEXALAYER_GRAPHENE_LAYERS",
    "KABAND_CORRELATED_MAPPING_RULES",
    "KA_BAND_MAX_GHZ",
    "KA_BAND_MIN_GHZ",
    "MAX_COMPENSATED_NET_MAGNETIZATION_MU_B_PER_FU",
    "MAX_CRYOGENIC_CDW_TEMPERATURE_K",
    "MAZUMDAR_2026_ALPHA_MNO2_THEORY_ENVELOPE",
    "MAZUMDAR_2026_ARXIV_ID",
    "MEV_TO_JOULE_SCALE",
    "NEMATIC_DIRECTOR_MAX_DEG",
    "NEMATIC_DIRECTOR_MIN_DEG",
    "NUMERICAL_OR_THEORETICAL_BACKENDS",
    "NUMERICAL_OR_THEORETICAL_ORIGINS",
    "PASSIVITY_SUM_TOLERANCE",
    "PHYSICAL_MEASUREMENT_SYMBOL_TYPE",
    "PROTECTED_EMPIRICAL_CATEGORIES",
    "SUPPORTED_METRIC_UNITS",
    "SYNTHETIC_ORIGINS",
    "TARGET_EXTENSION",
    "TEMPERATURE_K_TOLERANCE",
    "YAN_2026_ARXIV_ID",
    "YAN_2026_HEXALAYER_CDW_GL_SK_DFT_ENVELOPE",
    "C4AltermagnetEnvelope",
    "KaBandCorrelatedArtifact",
    "KaBandCorrelatedBackend",
    "KaBandCorrelatedEnvelope",
    "KaBandCorrelatedFront",
    "KaBandCorrelatedMapperProtocol",
    "KaBandCorrelatedMappingRule",
    "KaBandCorrelatedValidator",
    "KaBandCorrelatedValidatorProtocol",
    "KaBandCorrelatedVvuqComparisonResult",
    "KaBandCorrelatedVvuqVerdict",
    "KaBandMtmAntennaEnvelope",
    "RhombohedralHexalayerCdwEnvelope",
    "canonical_contract_id_for_front",
    "resolve_canonical_contract_id",
    "sha256_jcs_digest",
]


def __getattr__(name: str) -> Any:
    """Compatibilidade temporária com depreciação explícita para ``EMW_KABAND_CORRELATED_CONTRACT_ID``."""
    if name == "EMW_KABAND_CORRELATED_CONTRACT_ID":
        warnings.warn(
            "EMW_KABAND_CORRELATED_CONTRACT_ID está depreciado (o contrato monolítico "
            "foi removido do SSOT em arkhe-os); utilize FRONT_TO_CANONICAL_CONTRACT_ID[front], "
            "canonical_contract_id_for_front(front) ou EMW_KABAND_CORRELATED_CONTRACT_IDS.",
            DeprecationWarning,
            stacklevel=2,
        )
        return EMW_KABAND_CORRELATED_CONTRACT_IDS
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
