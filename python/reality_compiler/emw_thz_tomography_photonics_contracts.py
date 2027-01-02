"""Contratos de domínio `emw_thz_tomography_photonics` para o Reality Compiler (Frentes 9–11).

Espelha o contrato monolítico SSOT consolidado em ``rafael-arkhe/arkhe-os``
(``ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1`` cobrindo as Frentes 9–11 e os invariantes
``THZ-TP-I01..I06``) no perfil executável ``RealityIR.Physical``, definindo estruturas imutáveis
(``dataclass(frozen=True)``), protocolos ``runtime_checkable``, mapeamento explícito por frente via
``canonical_contract_id_for_front(front)`` e validação fail-closed (com zero usos de
``assert``, seguro sob ``python -O``) para:

- Frente 9 (Tomografia THz por metassuperfícies, ``ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1``):
  terminologia física THz exata (ressonâncias geométricas ou spoof SPPs em estruturas
  metálicas THz, proibindo ``OPTICAL_LSPR``/``OPTICAL_SPP``; modos Mie, Fabry-Pérot,
  Huygens ou q-BIC em metassuperfícies dielétricas), separação entre seccionamento
  confocal cromático e tomografia computadorizada Radon (``RADON_THZ_CT``), separação
  entre lentes difrativas planares/meta-guias e metassuperfícies subcomprimento de onda,
  contenção de reconstrução por aprendizado profundo (``CNN-PGD``, ``X-CTReNet``) e
  bloqueio de prontidão clínica/industrial para fantomas simples, arranjos PoC ``2x2``
  ou análogos ópticos em ``780 nm``;
- Frente 10 (Guias de onda poliméricos THz, acopladores planares sintonizáveis e
  ressonadores em anel poliméricos de alto Q, ``ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1``):
  bloqueio fail-closed de promoção de relatórios ``abstract-only`` (sem fator Q, perda
  de inserção em dB/cm, faixa de sintonia, espectros brutos ou tolerâncias de fabricação)
  a prontidão de componente THz, preservando separação estrita do escopo óptico telecom
  CPO/TFLN (``3GLRNV1z9q4``);
- Frente 11 (QCL THz monomodo sintonizado por ``VO2``, ``ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1``):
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
# Constantes normativas do perfil `emw_thz_tomography_photonics` (Frentes 9–11)
# ---------------------------------------------------------------------------

EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID = "emw_thz_tomography_photonics"
EMW_THZ_TOMOGRAPHY_PHOTONICS_SCHEMA_VERSION = "0.1.0"
EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID = "ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1"
EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_IDS: tuple[str, ...] = (
    EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID,
)

TARGET_EXTENSION: RealityExtension = RealityExtension.PHYSICAL
PHYSICAL_MEASUREMENT_SYMBOL_TYPE = "PhysicalMeasurement"

# Limites físicos THz (alinhados ao SSOT monolítico em arkhe-os)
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
            EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID
        ),
        ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING: (
            EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID
        ),
        ThzTomographyPhotonicsFront.FRONT_11_VO2_TUNED_THZ_QCL: (
            EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID
        ),
    }
)


def canonical_contract_id_for_front(front: ThzTomographyPhotonicsFront) -> str:
    """Retorna o ``contract_id`` canônico do SSOT monolítico em ``arkhe-os`` para a frente."""
    if (
        not isinstance(front, ThzTomographyPhotonicsFront)
        or front not in FRONT_TO_CANONICAL_CONTRACT_ID
    ):
        raise OntologyValidationError(
            f"Frente sem contract_id canônico registrado no SSOT: {front!r}."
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


def _require_supported_unit(
    unit: str, field_name: str = "metric_unit"
) -> tuple[DimensionVector, float]:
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
        """Retorna payload estrito compatível com o shape SHACL fechado ``PhysicalMeasurement``."""
        return {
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
        """Retorna payload estrito compatível com o shape SHACL fechado ``PhysicalMeasurement``."""
        return {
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
        """Retorna payload estrito compatível com o shape SHACL fechado ``PhysicalMeasurement``."""
        return {
            "value": self.metric_value,
            "uncertainty": self.metric_uncertainty,
            "unit": self.metric_unit,
        }


ThzTomographyPhotonicsEnvelope = (
    ThzMetasurfaceTomographyEnvelope | ThzPolymerWaveguideEnvelope | Vo2TunedThzQclEnvelope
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
        return loads_strict_json_object(self.metadata_jcs, context="metadata_jcs")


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


# ---------------------------------------------------------------------------
# Helpers internos de validação por frente (zero `assert`, seguro sob `-O`)
# ---------------------------------------------------------------------------


def _validate_thz_band(f_min_thz: Any, f_max_thz: Any) -> tuple[float, float]:
    f_min = _require_finite_float(f_min_thz, "f_min_thz")
    f_max = _require_finite_float(f_max_thz, "f_max_thz")
    if not (THZ_BAND_MIN_THZ <= f_min < f_max <= THZ_BAND_MAX_THZ):
        raise OntologyValidationError(
            f"Banda THz fora do envelope [{THZ_BAND_MIN_THZ}, {THZ_BAND_MAX_THZ}] THz "
            f"ou f_min >= f_max: [{f_min}, {f_max}]."
        )
    return f_min, f_max


def _validate_metric_fields(
    metric_name: Any,
    metric_value: Any,
    metric_uncertainty: Any,
    metric_unit: Any,
) -> tuple[str, float, float, str]:
    name = _require_non_empty_str(metric_name, "metric_name")
    val = _require_finite_float(metric_value, "metric_value")
    unc = _require_finite_float(metric_uncertainty, "metric_uncertainty")
    if unc < 0.0:
        raise OntologyValidationError(f"metric_uncertainty deve ser >= 0; recebido {unc!r}.")
    unit = _require_non_empty_str(metric_unit, "metric_unit")
    _require_supported_unit(unit, "metric_unit")
    return name, val, unc, unit


def _validate_front_9_envelope(
    env: ThzMetasurfaceTomographyEnvelope,
    *,
    is_experimental: bool,
) -> None:
    _validate_thz_band(env.f_min_thz, env.f_max_thz)
    _validate_metric_fields(
        env.metric_name,
        env.metric_value,
        env.metric_uncertainty,
        env.metric_unit,
    )
    _require_non_empty_str(env.material_system, "material_system")

    if env.structure_class == "METALLIC_THZ":
        if env.resonance_mechanism not in METALLIC_THZ_ALLOWED_MODES:
            raise OntologyValidationError(
                "THZ-TP-I01: estrutura metálica THz exige GEOMETRIC_RESONANCE ou SPOOF_SPP; "
                f"mecanismo inválido {env.resonance_mechanism!r} "
                "(OPTICAL_LSPR/OPTICAL_SPP proibidos em metais THz)."
            )
    elif env.structure_class == "DIELECTRIC_THZ":
        if env.resonance_mechanism not in DIELECTRIC_THZ_ALLOWED_MODES:
            raise OntologyValidationError(
                "THZ-TP-I01: metassuperfície dielétrica THz exige DIELECTRIC_MIE, "
                f"FABRY_PEROT, HUYGENS ou Q_BIC; recebido {env.resonance_mechanism!r}."
            )
    else:
        raise OntologyValidationError(f"structure_class inválido: {env.structure_class!r}.")

    if (
        env.optical_element_taxonomy in NON_METASURFACE_OPTICAL_TAXONOMIES
        and env.claimed_as_subwavelength_metasurface
    ):
        raise OntologyValidationError(
            f"THZ-TP-I02: {env.optical_element_taxonomy} não pode declarar "
            "claimed_as_subwavelength_metasurface=True."
        )

    if (
        env.physical_acquisition_mode == "CHROMATIC_CONFOCAL_DEPTH_SECTIONING"
        and env.claimed_modality == "RADON_THZ_CT"
    ):
        raise OntologyValidationError(
            "THZ-TP-I02: seccionamento confocal cromático "
            "(CHROMATIC_CONFOCAL_DEPTH_SECTIONING) não pode ser classificado como RADON_THZ_CT."
        )
    if env.physical_acquisition_mode != env.claimed_modality:
        raise OntologyValidationError(
            f"THZ-TP-I02: physical_acquisition_mode={env.physical_acquisition_mode!r} "
            f"diverge de claimed_modality={env.claimed_modality!r}."
        )

    if env.demonstration_scope in NON_QUALIFIED_TOMOGRAPHY_SCOPES:
        if env.clinical_or_industrial_ct_ready:
            raise OntologyValidationError(
                f"THZ-TP-I03: demonstration_scope={env.demonstration_scope!r} proíbe "
                "clinical_or_industrial_ct_ready=True."
            )

    if not is_experimental and env.clinical_or_industrial_ct_ready:
        raise EpistemicLaunderingError(
            "THZ-TP-I03: origem numérica/teórica não pode declarar "
            "clinical_or_industrial_ct_ready=True."
        )

    if env.dl_reconstruction_used:
        if env.dl_architecture_family == "NONE":
            raise OntologyValidationError(
                "THZ-TP-I03: dl_reconstruction_used=True exige dl_architecture_family != 'NONE'."
            )
        if not (
            env.dl_uncertainty_quantification_present
            and env.dl_ood_detection_enabled
            and env.dl_physics_consistency_enforced
            and env.dl_human_in_the_loop_required
            and env.dl_hallucination_risk_disclosed
        ):
            raise OntologyValidationError(
                "THZ-TP-I03: reconstrução por aprendizado profundo (DL-CT) sem UQ, OOD, "
                "consistência física, HITL e divulgação de alucinação rejeitada fail-closed."
            )
    elif env.dl_architecture_family != "NONE":
        raise OntologyValidationError(
            "THZ-TP-I03: dl_reconstruction_used=False exige dl_architecture_family='NONE'."
        )


def _validate_front_10_envelope(
    env: ThzPolymerWaveguideEnvelope,
    *,
    is_experimental: bool,
) -> None:
    _validate_thz_band(env.f_min_thz, env.f_max_thz)
    _validate_metric_fields(
        env.metric_name,
        env.metric_value,
        env.metric_uncertainty,
        env.metric_unit,
    )
    _require_non_empty_str(env.polymer_material, "polymer_material")

    if env.optical_telecom_cpo_tfln_scope_claimed:
        raise OntologyValidationError(
            "THZ-TP-I05: guias poliméricos THz não podem reivindicar escopo óptico telecom "
            "CPO/TFLN (3GLRNV1z9q4)."
        )

    if env.q_factor_measured is not None:
        q_val = _require_finite_float(env.q_factor_measured, "q_factor_measured")
        if q_val <= 0.0:
            raise OntologyValidationError(f"THZ-TP-I04: q_factor_measured deve ser > 0 ({q_val}).")
    if env.insertion_loss_db_per_cm is not None:
        loss_val = _require_finite_float(env.insertion_loss_db_per_cm, "insertion_loss_db_per_cm")
        if loss_val < 0.0:
            raise OntologyValidationError(
                f"THZ-TP-I04: insertion_loss_db_per_cm deve ser >= 0 ({loss_val})."
            )
    if env.tuning_range_ghz is not None:
        tun_val = _require_finite_float(env.tuning_range_ghz, "tuning_range_ghz")
        if tun_val < 0.0:
            raise OntologyValidationError(
                f"THZ-TP-I04: tuning_range_ghz deve ser >= 0 ({tun_val})."
            )
    if env.fabrication_tolerance_um is not None:
        tol_val = _require_finite_float(env.fabrication_tolerance_um, "fabrication_tolerance_um")
        if tol_val <= 0.0:
            raise OntologyValidationError(
                f"THZ-TP-I04: fabrication_tolerance_um deve ser > 0 ({tol_val})."
            )

    if is_experimental and env.bibliographic_completeness == "ABSTRACT_ONLY":
        raise EpistemicLaunderingError(
            "THZ-TP-I04: origem experimental proíbe bibliographic_completeness='ABSTRACT_ONLY'."
        )

    if env.thz_component_ready:
        if not is_experimental or env.bibliographic_completeness == "ABSTRACT_ONLY":
            raise EpistemicLaunderingError(
                "THZ-TP-I04: guia/ressonador polimérico THz em abstract-only ou simulação "
                "não pode declarar thz_component_ready=True."
            )
        if (
            env.q_factor_measured is None
            or env.insertion_loss_db_per_cm is None
            or env.tuning_range_ghz is None
            or env.fabrication_tolerance_um is None
            or not env.raw_spectra_archived
        ):
            raise OntologyValidationError(
                "THZ-TP-I04: thz_component_ready=True exige Q, perda (dB/cm), faixa de sintonia, "
                "tolerância de fabricação e raw_spectra_archived=True."
            )


def _validate_front_11_envelope(
    env: Vo2TunedThzQclEnvelope,
    *,
    is_experimental: bool,
) -> None:
    _validate_thz_band(env.f_min_thz, env.f_max_thz)
    _validate_metric_fields(
        env.metric_name,
        env.metric_value,
        env.metric_uncertainty,
        env.metric_unit,
    )
    dbr_ghz = _require_finite_float(
        env.asymmetric_dbr_discrete_tuning_ghz, "asymmetric_dbr_discrete_tuning_ghz"
    )
    vo2_ghz = _require_finite_float(env.vo2_continuous_tuning_ghz, "vo2_continuous_tuning_ghz")
    if dbr_ghz < 0.0 or vo2_ghz < 0.0:
        raise OntologyValidationError(
            f"THZ-TP-I04: faixas de sintonia do QCL devem ser >= 0 (dbr={dbr_ghz}, vo2={vo2_ghz})."
        )

    if is_experimental and env.bibliographic_completeness == "ABSTRACT_ONLY":
        raise EpistemicLaunderingError(
            "THZ-TP-I04: origem experimental proíbe bibliographic_completeness='ABSTRACT_ONLY'."
        )

    if not is_experimental or env.bibliographic_completeness == "ABSTRACT_ONLY":
        if env.epitaxy_fabricated or env.h4_plus_hardware_qualified or env.room_temperature_claimed:
            raise EpistemicLaunderingError(
                "THZ-TP-I04: simulação numérica ou abstract-only de QCL VO2 não pode declarar "
                "epitaxy_fabricated=True, room_temperature_claimed=True nem "
                "h4_plus_hardware_qualified=True."
            )

    if env.epitaxy_fabricated:
        _require_non_placeholder_str(env.epitaxy_wafer_id, "epitaxy_wafer_id")

    if env.room_temperature_claimed:
        if (
            not env.epitaxy_fabricated
            or env.operating_temperature_k is None
            or _require_finite_float(env.operating_temperature_k, "operating_temperature_k")
            < ROOM_TEMPERATURE_THRESHOLD_K
        ):
            raise OntologyValidationError(
                "THZ-TP-I04: room_temperature_claimed=True exige epitaxy_fabricated=True e "
                "operating_temperature_k >= 300 K."
            )

    if env.h4_plus_hardware_qualified:
        if (
            not env.epitaxy_fabricated
            or env.operating_temperature_k is None
            or _require_finite_float(env.operating_temperature_k, "operating_temperature_k") <= 0.0
            or env.smsr_measured_db is None
            or _require_finite_float(env.smsr_measured_db, "smsr_measured_db")
            < MIN_QUALIFIED_QCL_SMSR_DB
            or not env.electrical_switching_hysteresis_characterized
            or not env.thermal_runaway_bounded
        ):
            raise OntologyValidationError(
                "THZ-TP-I05: h4_plus_hardware_qualified=True exige epitaxia fabricada, "
                "operating_temperature_k > 0, smsr_measured_db >= 20 dB, "
                "electrical_switching_hysteresis_characterized=True e thermal_runaway_bounded=True."
            )


def _extract_envelope_metadata(envelope: ThzTomographyPhotonicsEnvelope) -> dict[str, Any]:
    if isinstance(envelope, ThzMetasurfaceTomographyEnvelope):
        return {
            "structure_class": envelope.structure_class,
            "resonance_mechanism": envelope.resonance_mechanism,
            "physical_acquisition_mode": envelope.physical_acquisition_mode,
            "claimed_modality": envelope.claimed_modality,
            "demonstration_scope": envelope.demonstration_scope,
            "clinical_or_industrial_ct_ready": envelope.clinical_or_industrial_ct_ready,
            "dl_reconstruction_used": envelope.dl_reconstruction_used,
        }
    if isinstance(envelope, ThzPolymerWaveguideEnvelope):
        return {
            "polymer_material": envelope.polymer_material,
            "structure_type": envelope.structure_type,
            "bibliographic_completeness": envelope.bibliographic_completeness,
            "thz_component_ready": envelope.thz_component_ready,
            "optical_telecom_cpo_tfln_scope_claimed": (
                envelope.optical_telecom_cpo_tfln_scope_claimed
            ),
        }
    return {
        "bibliographic_completeness": envelope.bibliographic_completeness,
        "asymmetric_dbr_discrete_tuning_ghz": envelope.asymmetric_dbr_discrete_tuning_ghz,
        "vo2_continuous_tuning_ghz": envelope.vo2_continuous_tuning_ghz,
        "epitaxy_fabricated": envelope.epitaxy_fabricated,
        "h4_plus_hardware_qualified": envelope.h4_plus_hardware_qualified,
    }


# ---------------------------------------------------------------------------
# Validador e Mapeador Canônico `emw_thz_tomography_photonics` (Frentes 9–11)
# ---------------------------------------------------------------------------


class ThzTomographyPhotonicsValidator:
    """Validador fail-closed e mapeador do perfil ``emw_thz_tomography_photonics`` (Frentes 9–11).

    Implementa ``ThzTomographyPhotonicsMapperProtocol`` e
    ``ThzTomographyPhotonicsValidatorProtocol`` com zero usos de ``assert`` (seguro sob ``-O``).
    """

    def __init__(
        self,
        *,
        parser: EpistemicParser | None = None,
        shacl: ShaclShapeValidator | None = None,
        registry: OntologyRegistry | None = None,
    ) -> None:
        self._parser = parser or EpistemicParser()
        self._shacl = shacl or ShaclShapeValidator(registry or OntologyRegistry())

    def validate_artifact(
        self, artifact: ThzTomographyPhotonicsArtifact
    ) -> ThzTomographyPhotonicsMappingRule:
        """Valida integralmente um artefato das Frentes 9–11 de forma fail-closed."""
        if not isinstance(artifact, ThzTomographyPhotonicsArtifact):
            raise OntologyValidationError(
                f"Artefato inválido: esperado ThzTomographyPhotonicsArtifact, "
                f"recebido {type(artifact).__name__}."
            )
        _require_non_empty_str(artifact.artifact_id, "artifact_id")
        _require_non_empty_str(artifact.source_id, "source_id")
        _require_non_empty_str(artifact.reference_id, "reference_id")
        if artifact.profile_id != EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID:
            raise OntologyValidationError(
                f"profile_id inválido: esperado {EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID!r}, "
                f"recebido {artifact.profile_id!r}."
            )
        canonical_contract_id_for_front(artifact.front)

        if artifact.backend not in FRONT_ALLOWED_BACKENDS[artifact.front]:
            raise OntologyValidationError(
                f"Backend {artifact.backend.value!r} incompatível com frente "
                f"{artifact.front.value!r}."
            )
        expected_env_cls = FRONT_EXPECTED_ENVELOPE_TYPE[artifact.front]
        if not isinstance(artifact.envelope, expected_env_cls):
            raise OntologyValidationError(
                f"Envelope incompatível com frente {artifact.front.value!r}: esperado "
                f"{expected_env_cls.__name__}, recebido {type(artifact.envelope).__name__}."
            )

        rule = THZ_TOMOGRAPHY_PHOTONICS_MAPPING_RULES[artifact.backend]
        if artifact.origin not in rule.allowed_origins:
            raise EpistemicLaunderingError(
                f"Spoofing de origem rejeitado: backend {artifact.backend.value!r} não aceita "
                f"DataOrigin={artifact.origin.value!r}."
            )

        is_experimental = artifact.backend in EXPERIMENTAL_BACKENDS
        if not is_experimental:
            if artifact.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES:
                raise EpistemicLaunderingError(
                    f"Bloqueio anti-laundering: backend não-experimental "
                    f"{artifact.backend.value!r} não pode emitir categoria protegida "
                    f"{artifact.epistemic_category.value}."
                )
        else:
            if artifact.origin not in ALLOWED_EXPERIMENTAL_ORIGINS:
                raise EpistemicLaunderingError(
                    f"Backend experimental {artifact.backend.value!r} exige DataOrigin "
                    f"experimental; recebido {artifact.origin.value!r}."
                )
            _require_non_placeholder_str(artifact.sample_fabrication_id, "sample_fabrication_id")
            if artifact.calibration is None:
                raise OntologyValidationError(
                    f"Artefato experimental {artifact.artifact_id!r} exige CalibrationMetadata."
                )
            _require_non_placeholder_str(
                artifact.calibration.instrument_id, "calibration.instrument_id"
            )
            _require_non_placeholder_str(
                artifact.calibration.certificate_ref, "calibration.certificate_ref"
            )
            source_lower = artifact.source_id.lower()
            inst_lower = artifact.calibration.instrument_id.lower()
            meta_lower = artifact.metadata_jcs.lower()
            for tok in FORBIDDEN_SYNTHETIC_METADATA_TOKENS:
                if tok in source_lower or tok in inst_lower or tok in meta_lower:
                    raise EpistemicLaunderingError(
                        f"Bloqueio anti-laundering: token sintético/solver/abstract ({tok!r}) "
                        f"detectado em artefato experimental {artifact.artifact_id!r}."
                    )

        artifact.parsed_metadata()

        if isinstance(artifact.envelope, ThzMetasurfaceTomographyEnvelope):
            _validate_front_9_envelope(artifact.envelope, is_experimental=is_experimental)
        elif isinstance(artifact.envelope, ThzPolymerWaveguideEnvelope):
            _validate_front_10_envelope(artifact.envelope, is_experimental=is_experimental)
        else:
            _validate_front_11_envelope(artifact.envelope, is_experimental=is_experimental)

        return rule

    def to_measurement_quantity(
        self, artifact: ThzTomographyPhotonicsArtifact
    ) -> MeasurementQuantity:
        """Converte métrica principal de um artefato Frentes 9–11 em ``MeasurementQuantity``."""
        self.validate_artifact(artifact)
        env = artifact.envelope
        dim, scale_to_si = _require_supported_unit(env.metric_unit)
        return MeasurementQuantity(
            value=env.metric_value,
            unit=env.metric_unit,
            dimension=dim,
            uncertainty=env.metric_uncertainty,
            calibration=artifact.calibration,
            scale_to_si=scale_to_si,
        )

    def to_physical_measurement_node(
        self,
        artifact: ThzTomographyPhotonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> EpistemicNode:
        """Mapeia ``ThzTomographyPhotonicsArtifact`` para ``EpistemicNode`` em ``RealityExtension.PHYSICAL``."""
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
                "schema_version": EMW_THZ_TOMOGRAPHY_PHOTONICS_SCHEMA_VERSION,
                "artifact_id": artifact.artifact_id,
                "front": artifact.front.value,
                "backend": artifact.backend.value,
                "reference_id": artifact.reference_id,
                **_extract_envelope_metadata(artifact.envelope),
            }
        )
        if artifact.sample_fabrication_id is not None:
            node_metadata["sample_fabrication_id"] = artifact.sample_fabrication_id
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
        artifact: ThzTomographyPhotonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
        target_maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    ) -> EpistemicNode:
        """Promove artefato experimental válido das Frentes 9–11 a ``EpistemicCategory.EVIDENCE``."""
        if not isinstance(artifact, ThzTomographyPhotonicsArtifact):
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
                f"Bloqueio anti-laundering: backend numérico/teórico/abstract "
                f"{artifact.backend.value!r} não pode ser promovido a EVIDENCE experimental."
            )
        if artifact.epistemic_category in FORBIDDEN_PROMOTION_SOURCES:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: categoria {artifact.epistemic_category.value} "
                "pertence a FORBIDDEN_PROMOTION_SOURCES."
            )

        rule = self.validate_artifact(artifact)
        if not rule.can_promote_to_empirical_evidence:
            raise EpistemicLaunderingError(
                f"Regra de mapeamento bloqueia promoção do artefato {artifact.artifact_id!r}."
            )
        if observation_record is None:
            raise EpistemicLaunderingError(
                f"Promoção do artefato experimental {artifact.artifact_id!r} exige "
                "RawObservationRecord íntegro."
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
        numerical_artifact: ThzTomographyPhotonicsArtifact,
        experimental_artifact: ThzTomographyPhotonicsArtifact,
        *,
        max_metric_delta: float = 1.0,
    ) -> ThzTomographyPhotonicsVvuqComparisonResult:
        """Compara envelope numérico/teórico contra medição experimental (VVUQ, Frentes 9–11)."""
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
                "DataOrigin em {simulation, theoretical}."
            )
        if (
            experimental_artifact.backend not in EXPERIMENTAL_BACKENDS
            or experimental_artifact.origin not in ALLOWED_EXPERIMENTAL_ORIGINS
        ):
            raise EpistemicLaunderingError(
                "Comparação VVUQ rejeita numérico-vs-numérico: segundo artefato exige backend "
                "experimental com DataOrigin em {experiment, sensor}."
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
            ThzTomographyPhotonicsVvuqVerdict.CONSISTENT_WITHIN_ENVELOPE
            if not reasons
            else ThzTomographyPhotonicsVvuqVerdict.DISCREPANT_OUT_OF_ENVELOPE
        )

        digest_payload = {
            "profile_id": EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID,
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

        return ThzTomographyPhotonicsVvuqComparisonResult(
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
    "DIELECTRIC_THZ_ALLOWED_MODES",
    "DIMENSIONLESS",
    "DIM_ATTENUATION_PER_LENGTH",
    "DIM_FREQUENCY",
    "DIM_TEMPERATURE",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_IDS",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_SCHEMA_VERSION",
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
    "ThzTomographyPhotonicsValidator",
    "ThzTomographyPhotonicsValidatorProtocol",
    "ThzTomographyPhotonicsVvuqComparisonResult",
    "ThzTomographyPhotonicsVvuqVerdict",
    "Vo2TunedThzQclEnvelope",
    "canonical_contract_id_for_front",
    "canonicalize_jcs",
    "resolve_canonical_contract_id",
    "sha256_jcs_digest",
]


_DEPRECATED_MODULAR_CONTRACT_SYMBOLS: frozenset[str] = frozenset(
    {
        "EMW_THZ_TOMOGRAPHY_CONTRACT_ID",
        "EMW_THZ_WAVEGUIDE_QCL_CONTRACT_ID",
    }
)


def __getattr__(name: str) -> Any:
    """Compatibilidade temporária com depreciação explícita para símbolos do par modular removido."""
    if name in _DEPRECATED_MODULAR_CONTRACT_SYMBOLS:
        warnings.warn(
            f"{name} está depreciado (o par modular foi removido do SSOT em arkhe-os em favor "
            f"de {EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID}); use "
            "EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID ou canonical_contract_id_for_front(front).",
            DeprecationWarning,
            stacklevel=2,
        )
        return EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
