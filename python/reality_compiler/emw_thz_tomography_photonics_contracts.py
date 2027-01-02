"""Contratos de domínio `emw_thz_tomography_photonics` para o Reality Compiler (Frentes 9–11).

Espelha o par modular SSOT consolidado em ``rafael-arkhe/arkhe-os``
(``ARKHE-EMW-THZ-TOMOGRAPHY-v0.1`` para a Frente 9 e
``ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1`` para as Frentes 10–11) no perfil executável
``RealityIR.Physical``, definindo estruturas imutáveis (``dataclass(frozen=True)``),
protocolos ``runtime_checkable``, mapeamento explícito por frente via
``canonical_contract_id_for_front(front)`` e validação fail-closed (com zero usos de
``assert``, seguro sob ``python -O``) para:

- Frente 9 (Tomografia THz por metassuperfícies, ``ARKHE-EMW-THZ-TOMOGRAPHY-v0.1``):
  terminologia física THz exata (ressonâncias geométricas ou spoof SPPs em estruturas
  metálicas THz, proibindo ``OPTICAL_LSPR``/``OPTICAL_SPP``; modos Mie, Fabry-Pérot,
  Huygens ou q-BIC em metassuperfícies dielétricas), separação entre seccionamento
  confocal cromático e tomografia computadorizada Radon (``RADON_THZ_CT``), separação
  entre lentes difrativas planares/meta-guias e metassuperfícies subcomprimento de onda,
  contenção de reconstrução por aprendizado profundo (``CNN-PGD``, ``X-CTReNet``) e
  bloqueio de prontidão clínica/industrial para fantomas simples, arranjos PoC ``2x2``
  ou análogos ópticos em ``780 nm``;
- Frente 10 (Guias de onda poliméricos THz, acopladores planares sintonizáveis e
  ressonadores em anel poliméricos de alto Q, ``ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1``):
  bloqueio fail-closed de promoção de relatórios ``abstract-only`` (sem fator Q, perda
  de inserção em dB/cm, faixa de sintonia, espectros brutos ou tolerâncias de fabricação)
  a prontidão de componente THz, preservando separação estrita do escopo óptico telecom
  CPO/TFLN (``3GLRNV1z9q4``);
- Frente 11 (QCL THz monomodo sintonizado por ``VO2``, ``ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1``):
  separação entre simulações numéricas ``abstract-only`` (DBRs assimétricos ``~41 GHz``
  discreto, grade de saída de 2ª ordem, região ``VO2`` ``~9 GHz`` contínuo) e epitaxia
  fabricada, medição de SMSR (``>= 20 dB``), histerese de chaveamento elétrico,
  contenção de runaway térmico e qualificação de hardware ``H4+``.

Reutiliza diretamente ``DataOrigin``, ``EpistemicCategory``, ``FORBIDDEN_PROMOTION_SOURCES``,
``PROTECTED_EMPIRICAL_CATEGORIES``, ``SYNTHETIC_ORIGINS`` e ``RealityExtension.PHYSICAL``
de ``reality_compiler.ir_contracts``.
"""

from __future__ import annotations

import math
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
    EpistemicMaturity,
    EpistemicNode,
    MeasurementQuantity,
    OntologyValidationError,
    RawObservationRecord,
    RealityExtension,
    canonicalize_jcs,
    sha256_jcs_digest,
)

# ---------------------------------------------------------------------------
# Constantes normativas do perfil `emw_thz_tomography_photonics` (Frentes 9–11)
# ---------------------------------------------------------------------------

EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID = "emw_thz_tomography_photonics"
EMW_THZ_TOMOGRAPHY_PHOTONICS_SCHEMA_VERSION = "0.1.0"
EMW_THZ_TOMOGRAPHY_CONTRACT_ID = "ARKHE-EMW-THZ-TOMOGRAPHY-v0.1"
EMW_THZ_WAVEGUIDE_QCL_CONTRACT_ID = "ARKHE-EMW-THZ-WAVEGUIDE-QCL-v0.1"
EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_IDS: tuple[str, str] = (
    EMW_THZ_TOMOGRAPHY_CONTRACT_ID,
    EMW_THZ_WAVEGUIDE_QCL_CONTRACT_ID,
)

TARGET_EXTENSION: RealityExtension = RealityExtension.PHYSICAL
PHYSICAL_MEASUREMENT_SYMBOL_TYPE = "PhysicalMeasurement"

# Limites físicos THz (alinhados ao SSOT modular em arkhe-os)
THZ_BAND_MIN_THZ = 0.1
THZ_BAND_MAX_THZ = 30.0
MIN_QUALIFIED_QCL_SMSR_DB = 20.0
ROOM_TEMPERATURE_THRESHOLD_K = 300.0
VO2_QCL_REFERENCE_DBR_DISCRETE_TUNING_GHZ = 41.0
VO2_QCL_REFERENCE_CONTINUOUS_TUNING_GHZ = 9.0

METALLIC_THZ_ALLOWED_MODES: frozenset[str] = frozenset({"GEOMETRIC_RESONANCE", "SPOOF_SPP"})
FORBIDDEN_THZ_OPTICAL_PLASMON_MODES: frozenset[str] = frozenset({"OPTICAL_LSPR", "OPTICAL_SPP"})
DIELECTRIC_THZ_ALLOWED_MODES: frozenset[str] = frozenset(
    {"DIELECTRIC_MIE", "FABRY_PEROT", "HUYGENS", "Q_BIC"}
)
NON_METASURFACE_OPTICAL_TAXONOMIES: frozenset[str] = frozenset(
    {"PLANAR_DIFFRACTIVE_LENS", "META_WAVEGUIDE"}
)
NON_QUALIFIED_TOMOGRAPHY_SCOPES: frozenset[str] = frozenset(
    {
        "SIMPLE_PHANTOM",
        "POC_2X2_ARRAY",
        "OPTICAL_ANALOGUE_780NM",
        "NARROWBAND_BENCH_ELEMENT",
    }
)
PLACEHOLDER_STRINGS: frozenset[str] = frozenset(
    {"", "none", "null", "n/a", "na", "tbd", "todo", "unknown", "placeholder", "-"}
)

# Vetores dimensionais SI
DIM_FREQUENCY: DimensionVector = DimensionVector(time=Fraction(-1))
DIM_TEMPERATURE: DimensionVector = DimensionVector(temperature=Fraction(1))
DIM_ATTENUATION_PER_LENGTH: DimensionVector = DimensionVector(length=Fraction(-1))

THZ_TO_HZ_SCALE = 1e12
GHZ_TO_HZ_SCALE = 1e9

SUPPORTED_METRIC_UNITS: Mapping[str, tuple[DimensionVector, float]] = MappingProxyType(
    {
        "THz": (DIM_FREQUENCY, THZ_TO_HZ_SCALE),
        "GHz": (DIM_FREQUENCY, GHZ_TO_HZ_SCALE),
        "dB": (DIMENSIONLESS, 1.0),
        "dB/cm": (DIM_ATTENUATION_PER_LENGTH, 100.0),
        "K": (DIM_TEMPERATURE, 1.0),
        "1": (DIMENSIONLESS, 1.0),
    }
)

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

FORBIDDEN_SYNTHETIC_METADATA_TOKENS: tuple[str, ...] = (
    "cst",
    "hfss",
    "comsol",
    "lumerical",
    "meep",
    "fdtd",
    "fem",
    "simulation",
    "simulated",
    "synthetic",
    "abstract_only",
    "abstract-only",
    "narrative_review",
    "narrative-review",
)


# ---------------------------------------------------------------------------
# Enumerações físicas e mapeamento SSOT por frente (Frentes 9–11)
# ---------------------------------------------------------------------------


class ThzTomographyPhotonicsFront(str, Enum):
    """Frente científica auditada no perfil `emw_thz_tomography_photonics`."""

    FRONT_9_THZ_METASURFACE_TOMOGRAPHY = "front_9_thz_metasurface_tomography"
    FRONT_10_THZ_POLYMER_WAVEGUIDE_RING = "front_10_thz_polymer_waveguide_ring"
    FRONT_11_VO2_TUNED_THZ_QCL = "front_11_vo2_tuned_thz_qcl"


FRONT_TO_CANONICAL_CONTRACT_ID: Mapping[ThzTomographyPhotonicsFront, str] = MappingProxyType(
    {
        ThzTomographyPhotonicsFront.FRONT_9_THZ_METASURFACE_TOMOGRAPHY: (
            EMW_THZ_TOMOGRAPHY_CONTRACT_ID
        ),
        ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING: (
            EMW_THZ_WAVEGUIDE_QCL_CONTRACT_ID
        ),
        ThzTomographyPhotonicsFront.FRONT_11_VO2_TUNED_THZ_QCL: (
            EMW_THZ_WAVEGUIDE_QCL_CONTRACT_ID
        ),
    }
)


def canonical_contract_id_for_front(front: ThzTomographyPhotonicsFront) -> str:
    """Retorna o ``contract_id`` canônico do par modular SSOT em ``arkhe-os`` para a frente."""
    if (
        not isinstance(front, ThzTomographyPhotonicsFront)
        or front not in FRONT_TO_CANONICAL_CONTRACT_ID
    ):
        raise OntologyValidationError(
            f"Frente sem contract_id canônico registrado no SSOT modular: {front!r}."
        )
    return FRONT_TO_CANONICAL_CONTRACT_ID[front]


resolve_canonical_contract_id = canonical_contract_id_for_front


class ThzTomographyPhotonicsBackend(str, Enum):
    """Backend numérico/teórico/abstract-only ou bancada experimental das Frentes 9–11."""

    # Frente 9 — Tomografia THz por metassuperfícies
    CST_FULL_WAVE = "cst_full_wave"
    COMSOL_FEM_FULL_WAVE = "comsol_fem_full_wave"
    FDTD_FULL_WAVE = "fdtd_full_wave"
    DL_RECONSTRUCTION_SIMULATED = "dl_reconstruction_simulated"
    ANALYTICAL_OPTICAL_MODEL = "analytical_optical_model"
    NARRATIVE_REVIEW_SYNTHESIS = "narrative_review_synthesis"
    THZ_TDS_TOMOGRAPHY_EXPERIMENTAL = "thz_tds_tomography_experimental"
    THZ_CW_RADON_CT_EXPERIMENTAL = "thz_cw_radon_ct_experimental"
    THZ_CHROMATIC_CONFOCAL_EXPERIMENTAL = "thz_chromatic_confocal_experimental"

    # Frente 10 — Guias poliméricos THz / acopladores / ressonadores em anel
    ABSTRACT_ONLY_SUMMARY = "abstract_only_summary"
    FEM_FDTD_FULL_WAVE = "fem_fdtd_full_wave"
    COUPLED_MODE_THEORY = "coupled_mode_theory"
    THZ_TDS_WAVEGUIDE_EXPERIMENTAL = "thz_tds_waveguide_experimental"

    # Frente 11 — QCL THz monomodo sintonizado por VO2
    ABSTRACT_ONLY_NUMERICAL_SIMULATION = "abstract_only_numerical_simulation"
    CRYOGENIC_QCL_FTIR_EXPERIMENTAL = "cryogenic_qcl_ftir_experimental"


class ThzTomographyPhotonicsVvuqVerdict(str, Enum):
    """Resultado determinístico da comparação VVUQ entre envelope numérico e experimento."""

    CONSISTENT_WITHIN_ENVELOPE = "CONSISTENT_WITHIN_ENVELOPE"
    DISCREPANT_OUT_OF_ENVELOPE = "DISCREPANT_OUT_OF_ENVELOPE"


FRONT_9_NUMERICAL_BACKENDS: frozenset[ThzTomographyPhotonicsBackend] = frozenset(
    {
        ThzTomographyPhotonicsBackend.CST_FULL_WAVE,
        ThzTomographyPhotonicsBackend.COMSOL_FEM_FULL_WAVE,
        ThzTomographyPhotonicsBackend.FDTD_FULL_WAVE,
        ThzTomographyPhotonicsBackend.DL_RECONSTRUCTION_SIMULATED,
        ThzTomographyPhotonicsBackend.ANALYTICAL_OPTICAL_MODEL,
        ThzTomographyPhotonicsBackend.NARRATIVE_REVIEW_SYNTHESIS,
    }
)
FRONT_10_NUMERICAL_BACKENDS: frozenset[ThzTomographyPhotonicsBackend] = frozenset(
    {
        ThzTomographyPhotonicsBackend.ABSTRACT_ONLY_SUMMARY,
        ThzTomographyPhotonicsBackend.FEM_FDTD_FULL_WAVE,
        ThzTomographyPhotonicsBackend.COUPLED_MODE_THEORY,
    }
)
FRONT_11_NUMERICAL_BACKENDS: frozenset[ThzTomographyPhotonicsBackend] = frozenset(
    {
        ThzTomographyPhotonicsBackend.ABSTRACT_ONLY_NUMERICAL_SIMULATION,
        ThzTomographyPhotonicsBackend.FEM_FDTD_FULL_WAVE,
    }
)
NUMERICAL_OR_THEORETICAL_BACKENDS: frozenset[ThzTomographyPhotonicsBackend] = (
    FRONT_9_NUMERICAL_BACKENDS | FRONT_10_NUMERICAL_BACKENDS | FRONT_11_NUMERICAL_BACKENDS
)
EXPERIMENTAL_BACKENDS: frozenset[ThzTomographyPhotonicsBackend] = frozenset(
    {
        ThzTomographyPhotonicsBackend.THZ_TDS_TOMOGRAPHY_EXPERIMENTAL,
        ThzTomographyPhotonicsBackend.THZ_CW_RADON_CT_EXPERIMENTAL,
        ThzTomographyPhotonicsBackend.THZ_CHROMATIC_CONFOCAL_EXPERIMENTAL,
        ThzTomographyPhotonicsBackend.THZ_TDS_WAVEGUIDE_EXPERIMENTAL,
        ThzTomographyPhotonicsBackend.CRYOGENIC_QCL_FTIR_EXPERIMENTAL,
    }
)

FRONT_ALLOWED_BACKENDS: Mapping[
    ThzTomographyPhotonicsFront, frozenset[ThzTomographyPhotonicsBackend]
] = MappingProxyType(
    {
        ThzTomographyPhotonicsFront.FRONT_9_THZ_METASURFACE_TOMOGRAPHY: (
            FRONT_9_NUMERICAL_BACKENDS
            | frozenset(
                {
                    ThzTomographyPhotonicsBackend.THZ_TDS_TOMOGRAPHY_EXPERIMENTAL,
                    ThzTomographyPhotonicsBackend.THZ_CW_RADON_CT_EXPERIMENTAL,
                    ThzTomographyPhotonicsBackend.THZ_CHROMATIC_CONFOCAL_EXPERIMENTAL,
                }
            )
        ),
        ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING: (
            FRONT_10_NUMERICAL_BACKENDS
            | frozenset({ThzTomographyPhotonicsBackend.THZ_TDS_WAVEGUIDE_EXPERIMENTAL})
        ),
        ThzTomographyPhotonicsFront.FRONT_11_VO2_TUNED_THZ_QCL: (
            FRONT_11_NUMERICAL_BACKENDS
            | frozenset({ThzTomographyPhotonicsBackend.CRYOGENIC_QCL_FTIR_EXPERIMENTAL})
        ),
    }
)

BACKEND_ALLOWED_ORIGINS: Mapping[ThzTomographyPhotonicsBackend, frozenset[DataOrigin]] = (
    MappingProxyType(
        {
            ThzTomographyPhotonicsBackend.CST_FULL_WAVE: frozenset({DataOrigin.SIMULATION}),
            ThzTomographyPhotonicsBackend.COMSOL_FEM_FULL_WAVE: frozenset({DataOrigin.SIMULATION}),
            ThzTomographyPhotonicsBackend.FDTD_FULL_WAVE: frozenset({DataOrigin.SIMULATION}),
            ThzTomographyPhotonicsBackend.DL_RECONSTRUCTION_SIMULATED: frozenset(
                {DataOrigin.SIMULATION}
            ),
            ThzTomographyPhotonicsBackend.ANALYTICAL_OPTICAL_MODEL: frozenset(
                {DataOrigin.THEORETICAL}
            ),
            ThzTomographyPhotonicsBackend.NARRATIVE_REVIEW_SYNTHESIS: frozenset(
                {DataOrigin.THEORETICAL}
            ),
            ThzTomographyPhotonicsBackend.ABSTRACT_ONLY_SUMMARY: frozenset(
                {DataOrigin.THEORETICAL}
            ),
            ThzTomographyPhotonicsBackend.ABSTRACT_ONLY_NUMERICAL_SIMULATION: frozenset(
                {DataOrigin.SIMULATION}
            ),
            ThzTomographyPhotonicsBackend.FEM_FDTD_FULL_WAVE: frozenset({DataOrigin.SIMULATION}),
            ThzTomographyPhotonicsBackend.COUPLED_MODE_THEORY: frozenset({DataOrigin.THEORETICAL}),
            ThzTomographyPhotonicsBackend.THZ_TDS_TOMOGRAPHY_EXPERIMENTAL: (
                ALLOWED_EXPERIMENTAL_ORIGINS
            ),
            ThzTomographyPhotonicsBackend.THZ_CW_RADON_CT_EXPERIMENTAL: (
                ALLOWED_EXPERIMENTAL_ORIGINS
            ),
            ThzTomographyPhotonicsBackend.THZ_CHROMATIC_CONFOCAL_EXPERIMENTAL: (
                ALLOWED_EXPERIMENTAL_ORIGINS
            ),
            ThzTomographyPhotonicsBackend.THZ_TDS_WAVEGUIDE_EXPERIMENTAL: (
                ALLOWED_EXPERIMENTAL_ORIGINS
            ),
            ThzTomographyPhotonicsBackend.CRYOGENIC_QCL_FTIR_EXPERIMENTAL: (
                ALLOWED_EXPERIMENTAL_ORIGINS
            ),
        }
    )
)


# ---------------------------------------------------------------------------
# Utilitários de validação fail-closed (zero `assert`)
# ---------------------------------------------------------------------------


def _require_non_empty_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise OntologyValidationError(
            f"Campo obrigatório {field_name!r} deve ser string não-vazia; recebido {value!r}."
        )
    return value.strip()


def _require_non_placeholder_str(value: Any, field_name: str, *, min_length: int = 4) -> str:
    text = _require_non_empty_str(value, field_name)
    if len(text) < min_length or text.lower() in PLACEHOLDER_STRINGS:
        raise OntologyValidationError(
            f"Campo obrigatório {field_name!r} não pode ser placeholder ou curto demais: {value!r}."
        )
    return text


def _require_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OntologyValidationError(
            f"Campo numérico {field_name!r} inválido; recebido {value!r}."
        )
    numeric = float(value)
    if not math.isfinite(numeric):
        raise OntologyValidationError(
            f"Campo numérico {field_name!r} deve ser finito; recebido {value!r}."
        )
    return numeric


def _require_supported_unit(unit: str, field_name: str = "metric_unit") -> tuple[DimensionVector, float]:
    if unit not in SUPPORTED_METRIC_UNITS:
        raise DimensionalMismatchError(
            f"Unidade {unit!r} em {field_name!r} não suportada; aceitas: "
            f"{sorted(SUPPORTED_METRIC_UNITS.keys())}."
        )
    return SUPPORTED_METRIC_UNITS[unit]


# ---------------------------------------------------------------------------
# Envelopes imutáveis por frente (Frentes 9, 10 e 11)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ThzMetasurfaceTomographyEnvelope:
    """Envelope físico fechado da Frente 9 (Tomografia THz por metassuperfícies)."""

    structure_class: str
    material_system: str
    optical_element_taxonomy: str
    claimed_as_subwavelength_metasurface: bool
    resonance_mechanism: str
    f_min_thz: float
    f_max_thz: float
    physical_acquisition_mode: str
    claimed_modality: str
    demonstration_scope: str
    clinical_or_industrial_ct_ready: bool
    dl_reconstruction_used: bool
    dl_architecture_family: str
    dl_uncertainty_quantification_present: bool
    dl_ood_detection_enabled: bool
    dl_physics_consistency_enforced: bool
    dl_human_in_the_loop_required: bool
    dl_hallucination_risk_disclosed: bool
    metric_name: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str

    def to_physical_measurement_payload(self) -> dict[str, Any]:
        return {
            "front": ThzTomographyPhotonicsFront.FRONT_9_THZ_METASURFACE_TOMOGRAPHY.value,
            "structure_class": self.structure_class,
            "material_system": self.material_system,
            "optical_element_taxonomy": self.optical_element_taxonomy,
            "resonance_mechanism": self.resonance_mechanism,
            "physical_acquisition_mode": self.physical_acquisition_mode,
            "claimed_modality": self.claimed_modality,
            "demonstration_scope": self.demonstration_scope,
            "clinical_or_industrial_ct_ready": self.clinical_or_industrial_ct_ready,
            "dl_reconstruction_used": self.dl_reconstruction_used,
            "dl_architecture_family": self.dl_architecture_family,
            "f_min_thz": self.f_min_thz,
            "f_max_thz": self.f_max_thz,
            "metric_name": self.metric_name,
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


@dataclass(frozen=True)
class ThzPolymerWaveguideEnvelope:
    """Envelope físico fechado da Frente 10 (Guias poliméricos THz e anéis de alto Q)."""

    polymer_material: str
    structure_type: str
    bibliographic_completeness: str
    f_min_thz: float
    f_max_thz: float
    q_factor_measured: float | None
    insertion_loss_db_per_cm: float | None
    tuning_range_ghz: float | None
    raw_spectra_archived: bool
    fabrication_tolerance_um: float | None
    thz_component_ready: bool
    optical_telecom_cpo_tfln_scope_claimed: bool
    metric_name: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str

    def to_physical_measurement_payload(self) -> dict[str, Any]:
        return {
            "front": ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING.value,
            "polymer_material": self.polymer_material,
            "structure_type": self.structure_type,
            "bibliographic_completeness": self.bibliographic_completeness,
            "f_min_thz": self.f_min_thz,
            "f_max_thz": self.f_max_thz,
            "q_factor_measured": self.q_factor_measured,
            "insertion_loss_db_per_cm": self.insertion_loss_db_per_cm,
            "tuning_range_ghz": self.tuning_range_ghz,
            "raw_spectra_archived": self.raw_spectra_archived,
            "fabrication_tolerance_um": self.fabrication_tolerance_um,
            "thz_component_ready": self.thz_component_ready,
            "optical_telecom_cpo_tfln_scope_claimed": self.optical_telecom_cpo_tfln_scope_claimed,
            "metric_name": self.metric_name,
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


@dataclass(frozen=True)
class Vo2TunedThzQclEnvelope:
    """Envelope físico fechado da Frente 11 (QCL THz monomodo sintonizado por VO2)."""

    bibliographic_completeness: str
    f_min_thz: float
    f_max_thz: float
    asymmetric_dbr_discrete_tuning_ghz: float
    second_order_grating_output_coupler: bool
    vo2_continuous_tuning_ghz: float
    epitaxy_fabricated: bool
    epitaxy_wafer_id: str | None
    operating_temperature_k: float | None
    room_temperature_claimed: bool
    smsr_measured_db: float | None
    electrical_switching_hysteresis_characterized: bool
    thermal_runaway_bounded: bool
    h4_plus_hardware_qualified: bool
    metric_name: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str

    def to_physical_measurement_payload(self) -> dict[str, Any]:
        return {
            "front": ThzTomographyPhotonicsFront.FRONT_11_VO2_TUNED_THZ_QCL.value,
            "bibliographic_completeness": self.bibliographic_completeness,
            "f_min_thz": self.f_min_thz,
            "f_max_thz": self.f_max_thz,
            "asymmetric_dbr_discrete_tuning_ghz": self.asymmetric_dbr_discrete_tuning_ghz,
            "second_order_grating_output_coupler": self.second_order_grating_output_coupler,
            "vo2_continuous_tuning_ghz": self.vo2_continuous_tuning_ghz,
            "epitaxy_fabricated": self.epitaxy_fabricated,
            "epitaxy_wafer_id": self.epitaxy_wafer_id,
            "operating_temperature_k": self.operating_temperature_k,
            "room_temperature_claimed": self.room_temperature_claimed,
            "smsr_measured_db": self.smsr_measured_db,
            "electrical_switching_hysteresis_characterized": (
                self.electrical_switching_hysteresis_characterized
            ),
            "thermal_runaway_bounded": self.thermal_runaway_bounded,
            "h4_plus_hardware_qualified": self.h4_plus_hardware_qualified,
            "metric_name": self.metric_name,
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


ThzTomographyPhotonicsEnvelope = (
    ThzMetasurfaceTomographyEnvelope
    | ThzPolymerWaveguideEnvelope
    | Vo2TunedThzQclEnvelope
)

FRONT_EXPECTED_ENVELOPE_TYPE: Mapping[ThzTomographyPhotonicsFront, type[Any]] = MappingProxyType(
    {
        ThzTomographyPhotonicsFront.FRONT_9_THZ_METASURFACE_TOMOGRAPHY: (
            ThzMetasurfaceTomographyEnvelope
        ),
        ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING: (
            ThzPolymerWaveguideEnvelope
        ),
        ThzTomographyPhotonicsFront.FRONT_11_VO2_TUNED_THZ_QCL: Vo2TunedThzQclEnvelope,
    }
)


# ---------------------------------------------------------------------------
# Regras de mapeamento, artefato canônico e resultado de comparação VVUQ
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ThzTomographyPhotonicsMappingRule:
    """Regra normativa imutável de mapeamento de um artefato Frentes 9–11 para RealityIR."""

    backend: ThzTomographyPhotonicsBackend
    allowed_origins: frozenset[DataOrigin]
    target_extension: RealityExtension
    target_symbol_type: str
    can_promote_to_empirical_evidence: bool
    requires_observation_record: bool


THZ_TOMOGRAPHY_PHOTONICS_MAPPING_RULES: Mapping[
    ThzTomographyPhotonicsBackend, ThzTomographyPhotonicsMappingRule
] = MappingProxyType(
    {
        backend: ThzTomographyPhotonicsMappingRule(
            backend=backend,
            allowed_origins=BACKEND_ALLOWED_ORIGINS[backend],
            target_extension=TARGET_EXTENSION,
            target_symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
            can_promote_to_empirical_evidence=backend in EXPERIMENTAL_BACKENDS,
            requires_observation_record=backend in EXPERIMENTAL_BACKENDS,
        )
        for backend in ThzTomographyPhotonicsBackend
    }
)


@dataclass(frozen=True)
class ThzTomographyPhotonicsArtifact:
    """Artefato imutável de evidência/simulação das Frentes 9–11 para o Reality Compiler."""

    artifact_id: str
    front: ThzTomographyPhotonicsFront
    backend: ThzTomographyPhotonicsBackend
    origin: DataOrigin
    epistemic_category: EpistemicCategory
    maturity: EpistemicMaturity
    envelope: ThzTomographyPhotonicsEnvelope
    source_id: str
    reference_id: str
    sample_fabrication_id: str | None = None
    observed_at_utc: str | None = None
    calibration: CalibrationMetadata | None = None
    metadata_jcs: str = "{}"
    profile_id: str = EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID

    def parsed_metadata(self) -> dict[str, Any]:
        return loads_strict_json_object(self.metadata_jcs, field_name="metadata_jcs")


@dataclass(frozen=True)
class ThzTomographyPhotonicsVvuqComparisonResult:
    """Resultado imutável e auditável da comparação VVUQ numérico vs experimental."""

    numerical_artifact_id: str
    experimental_artifact_id: str
    front: ThzTomographyPhotonicsFront
    numerical_backend: ThzTomographyPhotonicsBackend
    experimental_backend: ThzTomographyPhotonicsBackend
    metric_name: str
    metric_unit: str
    metric_delta: float
    combined_metric_uncertainty: float
    effective_tolerance: float
    verdict: ThzTomographyPhotonicsVvuqVerdict
    reasons: tuple[str, ...]
    comparison_digest_sha256: str


# ---------------------------------------------------------------------------
# Protocolos runtime_checkable (interface antes da implementação)
# ---------------------------------------------------------------------------


@runtime_checkable
class ThzTomographyPhotonicsMapperProtocol(Protocol):
    """Protocolo de mapeamento de artefatos Frentes 9–11 para RealityIR.Physical."""

    def to_measurement_quantity(
        self, artifact: ThzTomographyPhotonicsArtifact
    ) -> MeasurementQuantity: ...

    def to_physical_measurement_node(
        self,
        artifact: ThzTomographyPhotonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> EpistemicNode: ...


@runtime_checkable
class ThzTomographyPhotonicsValidatorProtocol(Protocol):
    """Protocolo de validação, promoção epistêmica e comparação VVUQ (Frentes 9–11)."""

    def validate_artifact(
        self, artifact: ThzTomographyPhotonicsArtifact
    ) -> ThzTomographyPhotonicsMappingRule: ...

    def promote_to_empirical_evidence(
        self,
        artifact: ThzTomographyPhotonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
        target_maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    ) -> EpistemicNode: ...

    def compare_numerical_vs_experimental(
        self,
        numerical_artifact: ThzTomographyPhotonicsArtifact,
        experimental_artifact: ThzTomographyPhotonicsArtifact,
        *,
        max_metric_delta: float = 1.0,
    ) -> ThzTomographyPhotonicsVvuqComparisonResult: ...


# ---------------------------------------------------------------------------
# Envelopes de referência não-autoritativos (Frentes 9, 10 e 11)
# ---------------------------------------------------------------------------

FRONT_9_NARRATIVE_REVIEW_ENVELOPE = ThzMetasurfaceTomographyEnvelope(
    structure_class="DIELECTRIC_THZ",
    material_system="High-Resistivity-Si",
    optical_element_taxonomy="SUBWAVELENGTH_META_ATOM_METASURFACE",
    claimed_as_subwavelength_metasurface=True,
    resonance_mechanism="DIELECTRIC_MIE",
    f_min_thz=0.3,
    f_max_thz=1.8,
    physical_acquisition_mode="CHROMATIC_CONFOCAL_DEPTH_SECTIONING",
    claimed_modality="CHROMATIC_CONFOCAL_DEPTH_SECTIONING",
    demonstration_scope="SIMPLE_PHANTOM",
    clinical_or_industrial_ct_ready=False,
    dl_reconstruction_used=True,
    dl_architecture_family="CNN_PGD",
    dl_uncertainty_quantification_present=True,
    dl_ood_detection_enabled=True,
    dl_physics_consistency_enforced=True,
    dl_human_in_the_loop_required=True,
    dl_hallucination_risk_disclosed=True,
    metric_name="center_frequency_thz",
    metric_value=1.05,
    metric_uncertainty=0.05,
    metric_unit="THz",
)

FRONT_10_POLYMER_ABSTRACT_ONLY_ENVELOPE = ThzPolymerWaveguideEnvelope(
    polymer_material="TOPAS-COC",
    structure_type="HIGH_Q_POLYMER_RING_RESONATOR",
    bibliographic_completeness="ABSTRACT_ONLY",
    f_min_thz=0.2,
    f_max_thz=1.0,
    q_factor_measured=None,
    insertion_loss_db_per_cm=None,
    tuning_range_ghz=None,
    raw_spectra_archived=False,
    fabrication_tolerance_um=None,
    thz_component_ready=False,
    optical_telecom_cpo_tfln_scope_claimed=False,
    metric_name="center_frequency_thz",
    metric_value=0.60,
    metric_uncertainty=0.05,
    metric_unit="THz",
)

FRONT_11_VO2_QCL_ABSTRACT_SIM_ENVELOPE = Vo2TunedThzQclEnvelope(
    bibliographic_completeness="ABSTRACT_ONLY",
    f_min_thz=2.95,
    f_max_thz=3.05,
    asymmetric_dbr_discrete_tuning_ghz=VO2_QCL_REFERENCE_DBR_DISCRETE_TUNING_GHZ,
    second_order_grating_output_coupler=True,
    vo2_continuous_tuning_ghz=VO2_QCL_REFERENCE_CONTINUOUS_TUNING_GHZ,
    epitaxy_fabricated=False,
    epitaxy_wafer_id=None,
    operating_temperature_k=None,
    room_temperature_claimed=False,
    smsr_measured_db=None,
    electrical_switching_hysteresis_characterized=False,
    thermal_runaway_bounded=False,
    h4_plus_hardware_qualified=False,
    metric_name="vo2_continuous_tuning_ghz",
    metric_value=VO2_QCL_REFERENCE_CONTINUOUS_TUNING_GHZ,
    metric_uncertainty=0.5,
    metric_unit="GHz",
)

__all__ = [
    "ALLOWED_EXPERIMENTAL_ORIGINS",
    "BACKEND_ALLOWED_ORIGINS",
    "DIELECTRIC_THZ_ALLOWED_MODES",
    "DIMENSIONLESS",
    "DIM_ATTENUATION_PER_LENGTH",
    "DIM_FREQUENCY",
    "DIM_TEMPERATURE",
    "EMW_THZ_TOMOGRAPHY_CONTRACT_ID",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_IDS",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_SCHEMA_VERSION",
    "EMW_THZ_WAVEGUIDE_QCL_CONTRACT_ID",
    "EXPERIMENTAL_BACKENDS",
    "FORBIDDEN_EXPERIMENTAL_ORIGINS",
    "FORBIDDEN_PROMOTION_SOURCES",
    "FORBIDDEN_SYNTHETIC_METADATA_TOKENS",
    "FORBIDDEN_THZ_OPTICAL_PLASMON_MODES",
    "FRONT_9_NARRATIVE_REVIEW_ENVELOPE",
    "FRONT_9_NUMERICAL_BACKENDS",
    "FRONT_10_NUMERICAL_BACKENDS",
    "FRONT_10_POLYMER_ABSTRACT_ONLY_ENVELOPE",
    "FRONT_11_NUMERICAL_BACKENDS",
    "FRONT_11_VO2_QCL_ABSTRACT_SIM_ENVELOPE",
    "FRONT_ALLOWED_BACKENDS",
    "FRONT_EXPECTED_ENVELOPE_TYPE",
    "FRONT_TO_CANONICAL_CONTRACT_ID",
    "GHZ_TO_HZ_SCALE",
    "METALLIC_THZ_ALLOWED_MODES",
    "MIN_QUALIFIED_QCL_SMSR_DB",
    "NON_METASURFACE_OPTICAL_TAXONOMIES",
    "NON_QUALIFIED_TOMOGRAPHY_SCOPES",
    "NUMERICAL_OR_THEORETICAL_BACKENDS",
    "NUMERICAL_OR_THEORETICAL_ORIGINS",
    "PHYSICAL_MEASUREMENT_SYMBOL_TYPE",
    "PLACEHOLDER_STRINGS",
    "PROTECTED_EMPIRICAL_CATEGORIES",
    "ROOM_TEMPERATURE_THRESHOLD_K",
    "SUPPORTED_METRIC_UNITS",
    "SYNTHETIC_ORIGINS",
    "TARGET_EXTENSION",
    "THZ_BAND_MAX_THZ",
    "THZ_BAND_MIN_THZ",
    "THZ_TOMOGRAPHY_PHOTONICS_MAPPING_RULES",
    "THZ_TO_HZ_SCALE",
    "VO2_QCL_REFERENCE_CONTINUOUS_TUNING_GHZ",
    "VO2_QCL_REFERENCE_DBR_DISCRETE_TUNING_GHZ",
    "ThzMetasurfaceTomographyEnvelope",
    "ThzPolymerWaveguideEnvelope",
    "ThzTomographyPhotonicsArtifact",
    "ThzTomographyPhotonicsBackend",
    "ThzTomographyPhotonicsEnvelope",
    "ThzTomographyPhotonicsFront",
    "ThzTomographyPhotonicsMapperProtocol",
    "ThzTomographyPhotonicsMappingRule",
    "ThzTomographyPhotonicsValidatorProtocol",
    "ThzTomographyPhotonicsVvuqComparisonResult",
    "ThzTomographyPhotonicsVvuqVerdict",
    "Vo2TunedThzQclEnvelope",
    "canonical_contract_id_for_front",
    "canonicalize_jcs",
    "resolve_canonical_contract_id",
    "sha256_jcs_digest",
]
