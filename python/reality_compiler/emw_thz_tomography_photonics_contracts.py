"""Contratos de domínio `emw_thz_tomography_photonics` para o Reality Compiler (Frentes 9–11).

Espelha a 6ª família contratual SSOT fechada em ``rafael-arkhe/arkhe-os``
(``ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1``) no perfil executável
``RealityIR.Physical``, cobrindo os invariantes fail-closed ``THZ-TP-I01..I06``
com zero ``assert`` em produção e regex ancorada exclusivamente em ``\\A...\\Z``
com ``re.fullmatch`` (seguro sob ``python -O``).
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    DataOrigin,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicNode,
    OntologyValidationError,
    RawObservationRecord,
    RealityExtension,
)

# ---------------------------------------------------------------------------
# Constantes normativas da 6ª família EMW/THz (Frentes 9–11)
# ---------------------------------------------------------------------------

EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID = "emw_thz_tomography_photonics"
EMW_THZ_TOMOGRAPHY_PHOTONICS_SCHEMA_VERSION = "0.1.0"
EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID = "ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1"
LOOP_ID = "jAXBUDt-oNI"

TARGET_EXTENSION: RealityExtension = RealityExtension.PHYSICAL
PHYSICAL_MEASUREMENT_SYMBOL_TYPE = "PhysicalMeasurement"

IDENTIFIER_REGEX = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:/+-]{2,}\Z")

STRICT_SEPARATION_FROM: tuple[str, ...] = (
    "3GLRNV1z9q4",
    "MT50apLf6HA",
    "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1",
    "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1",
    "ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1",
    "ARKHE-HARDWARE-RD-SUPPLY-CHAIN-BOUNDARY-v0.1",
)
REQUIRED_SEPARATION_LOOPS: frozenset[str] = frozenset({"3GLRNV1z9q4", "MT50apLf6HA"})

METALLIC_MATERIALS: frozenset[str] = frozenset({"Au", "Cu", "Al", "Ag", "METALLIC_CONDUCTOR"})
DIELECTRIC_MATERIALS: frozenset[str] = frozenset(
    {"Si", "GaAs", "TiO2", "CERAMIC", "POLYMER_DIELECTRIC"}
)

FORBIDDEN_SOLVER_TOKENS_FOR_EXPERIMENT: tuple[str, ...] = (
    "cst",
    "hfss",
    "comsol",
    "lumerical",
    "meep",
    "fem",
    "fdtd",
    "full_wave",
    "full-wave",
    "simulation",
    "simulated",
    "numerical_only",
    "abstract_only",
    "narrative_review",
)

PLACEHOLDER_STRINGS: frozenset[str] = frozenset(
    {"", "none", "null", "n/a", "na", "tbd", "todo", "unknown", "placeholder", "-"}
)


# ---------------------------------------------------------------------------
# Exceções tipadas fail-closed (THZ-TP-I01..I05)
# ---------------------------------------------------------------------------


class ThzTomographyPhotonicsContractError(OntologyValidationError):
    """Erro base fail-closed para violações do contrato ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1."""


class ThzTerminologyViolationError(ThzTomographyPhotonicsContractError):
    """Violação de THZ-TP-I01 (terminologia física THz em estruturas metálicas/dielétricas)."""


class ThzModalityConflationError(ThzTomographyPhotonicsContractError):
    """Violação de THZ-TP-I02 (conflação de modalidades tomográficas ou classes ópticas)."""


class ThzDlCtGovernanceError(ThzTomographyPhotonicsContractError):
    """Violação de THZ-TP-I03 (governança obrigatória de pipelines DL-CT CNN-PGD / X-CTReNet)."""


class ThzAbstractReviewPromotionError(EpistemicLaunderingError):
    """Violação de THZ-TP-I04 (promoção ou omissão de lacunas em NARRATIVE_REVIEW / ABSTRACT_ONLY)."""


class ThzScopeBoundaryViolationError(ThzTomographyPhotonicsContractError):
    """Violação de THZ-TP-I05 (omissão de strict_separation_from 3GLRNV1z9q4 / MT50apLf6HA)."""


# ---------------------------------------------------------------------------
# Enumerações fechadas das Frentes 9–11
# ---------------------------------------------------------------------------


class ThzTomographyPhotonicsFront(str, Enum):
    """Frentes científicas cobertas pela 6ª família contratual EMW/THz."""

    FRONT_9_THZ_TOMOGRAPHY_METASURFACE = "FRONT_9_THZ_TOMOGRAPHY_METASURFACE"
    FRONT_10_THZ_POLYMER_WAVEGUIDE_RING = "FRONT_10_THZ_POLYMER_WAVEGUIDE_RING"
    FRONT_11_THZ_VO2_QCL = "FRONT_11_THZ_VO2_QCL"


class ThzStructureMaterialClass(str, Enum):
    """Classe física do material ressonante em THz."""

    METALLIC = "METALLIC"
    DIELECTRIC = "DIELECTRIC"


class ThzResonanceMechanism(str, Enum):
    """Mecanismos físicos de ressonância (inclui tokens proibidos para detecção fail-closed)."""

    GEOMETRIC_RESONANCE = "geometric_resonance"
    SPOOF_SPP = "spoof_spp"
    MIE = "mie"
    FABRY_PEROT = "fabry_perot"
    HUYGENS = "huygens"
    Q_BIC = "q_bic"
    OPTICAL_LSPR = "optical_lspr"
    OPTICAL_SPP = "optical_spp"


class ThzTomographyPhysicalMechanism(str, Enum):
    """Mecanismo físico de aquisição tomográfica na Frente 9."""

    RADON_PROJECTION_ROTATION = "RADON_PROJECTION_ROTATION"
    CHROMATIC_CONFOCAL_AXIAL_MULTIPLEXING = "CHROMATIC_CONFOCAL_AXIAL_MULTIPLEXING"
    TIME_OF_FLIGHT_REFLECTION = "TIME_OF_FLIGHT_REFLECTION"
    SYNTHETIC_APERTURE_HOLOGRAPHY = "SYNTHETIC_APERTURE_HOLOGRAPHY"


class ThzDeclaredModality(str, Enum):
    """Modalidade tomográfica declarada."""

    RADON_THZ_CT = "radon_thz_ct"
    CHROMATIC_CONFOCAL_DEPTH_SECTIONING = "chromatic_confocal_depth_sectioning"
    THZ_TOF_IMAGING = "thz_tof_imaging"
    THZ_HOLOGRAPHIC_TOMOGRAPHY = "thz_holographic_tomography"


class ThzOpticsPhysicalType(str, Enum):
    """Tipo físico do elemento óptico THz."""

    SUBWAVELENGTH_META_ATOM_ARRAY = "SUBWAVELENGTH_META_ATOM_ARRAY"
    PLANAR_DIFFRACTIVE_LENS = "PLANAR_DIFFRACTIVE_LENS"
    META_WAVEGUIDE = "META_WAVEGUIDE"
    BULK_REFRACTIVE_OPTICS = "BULK_REFRACTIVE_OPTICS"


class ThzDeclaredOpticsClass(str, Enum):
    """Classe óptica declarada."""

    SUBWAVELENGTH_METASURFACE = "subwavelength_metasurface"
    PLANAR_DIFFRACTIVE_LENS = "planar_diffractive_lens"
    META_WAVEGUIDE = "meta_waveguide"
    BULK_OPTICS = "bulk_optics"


class ThzDlCtArchitecture(str, Enum):
    """Arquitetura de reconstrução DL-CT na Frente 9."""

    NONE = "NONE"
    CNN_PGD = "CNN_PGD"
    X_CTRENET = "X_CTRENET"
    HYBRID_UNROLLED_DL_CT = "HYBRID_UNROLLED_DL_CT"


class ThzEvidenceOrigin(str, Enum):
    """Origem epistêmica fechada da evidência nas Frentes 9–11."""

    NARRATIVE_REVIEW = "NARRATIVE_REVIEW"
    ABSTRACT_ONLY = "ABSTRACT_ONLY"
    FULL_WAVE_SIMULATION = "FULL_WAVE_SIMULATION"
    NUMERICAL_SIMULATION_ONLY = "NUMERICAL_SIMULATION_ONLY"
    THZ_TDS_EXPERIMENTAL = "THZ_TDS_EXPERIMENTAL"
    VNA_EXPERIMENTAL = "VNA_EXPERIMENTAL"
    QCL_CRYO_BENCH_EXPERIMENTAL = "QCL_CRYO_BENCH_EXPERIMENTAL"


METALLIC_ALLOWED_MECHANISMS: frozenset[ThzResonanceMechanism] = frozenset(
    {
        ThzResonanceMechanism.GEOMETRIC_RESONANCE,
        ThzResonanceMechanism.SPOOF_SPP,
    }
)
DIELECTRIC_ALLOWED_MECHANISMS: frozenset[ThzResonanceMechanism] = frozenset(
    {
        ThzResonanceMechanism.MIE,
        ThzResonanceMechanism.FABRY_PEROT,
        ThzResonanceMechanism.HUYGENS,
        ThzResonanceMechanism.Q_BIC,
    }
)
FORBIDDEN_THZ_OPTICAL_MECHANISMS: frozenset[ThzResonanceMechanism] = frozenset(
    {
        ThzResonanceMechanism.OPTICAL_LSPR,
        ThzResonanceMechanism.OPTICAL_SPP,
    }
)

DL_CT_REQUIRES_GOVERNANCE: frozenset[ThzDlCtArchitecture] = frozenset(
    {
        ThzDlCtArchitecture.CNN_PGD,
        ThzDlCtArchitecture.X_CTRENET,
        ThzDlCtArchitecture.HYBRID_UNROLLED_DL_CT,
    }
)

NON_AUTHORITY_EVIDENCE_ORIGINS: frozenset[ThzEvidenceOrigin] = frozenset(
    {
        ThzEvidenceOrigin.NARRATIVE_REVIEW,
        ThzEvidenceOrigin.ABSTRACT_ONLY,
        ThzEvidenceOrigin.FULL_WAVE_SIMULATION,
        ThzEvidenceOrigin.NUMERICAL_SIMULATION_ONLY,
    }
)
ABSTRACT_OR_REVIEW_ORIGINS: frozenset[ThzEvidenceOrigin] = frozenset(
    {
        ThzEvidenceOrigin.NARRATIVE_REVIEW,
        ThzEvidenceOrigin.ABSTRACT_ONLY,
    }
)
EXPERIMENTAL_EVIDENCE_ORIGINS: frozenset[ThzEvidenceOrigin] = frozenset(
    {
        ThzEvidenceOrigin.THZ_TDS_EXPERIMENTAL,
        ThzEvidenceOrigin.VNA_EXPERIMENTAL,
        ThzEvidenceOrigin.QCL_CRYO_BENCH_EXPERIMENTAL,
    }
)

EVIDENCE_ORIGIN_TO_DATA_ORIGIN: Mapping[ThzEvidenceOrigin, DataOrigin] = MappingProxyType(
    {
        ThzEvidenceOrigin.NARRATIVE_REVIEW: DataOrigin.THEORETICAL,
        ThzEvidenceOrigin.ABSTRACT_ONLY: DataOrigin.THEORETICAL,
        ThzEvidenceOrigin.FULL_WAVE_SIMULATION: DataOrigin.SIMULATION,
        ThzEvidenceOrigin.NUMERICAL_SIMULATION_ONLY: DataOrigin.SIMULATION,
        ThzEvidenceOrigin.THZ_TDS_EXPERIMENTAL: DataOrigin.EXPERIMENT,
        ThzEvidenceOrigin.VNA_EXPERIMENTAL: DataOrigin.EXPERIMENT,
        ThzEvidenceOrigin.QCL_CRYO_BENCH_EXPERIMENTAL: DataOrigin.EXPERIMENT,
    }
)

MANDATORY_DISCLOSED_GAPS_BY_FRONT: Mapping[ThzTomographyPhotonicsFront, frozenset[str]] = (
    MappingProxyType(
        {
            ThzTomographyPhotonicsFront.FRONT_9_THZ_TOMOGRAPHY_METASURFACE: frozenset(
                {
                    "simple_phantoms_and_poc_only",
                    "no_clinical_or_industrial_qualification",
                }
            ),
            ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING: frozenset(
                {
                    "full_bibliographic_citation",
                    "q_factor_values",
                    "insertion_loss_db_per_cm",
                    "polymer_fabrication_tolerances",
                }
            ),
            ThzTomographyPhotonicsFront.FRONT_11_THZ_VO2_QCL: frozenset(
                {
                    "full_bibliographic_citation",
                    "output_power_and_smsr",
                    "spectral_linewidth",
                    "vo2_electrical_thermal_cycling",
                }
            ),
        }
    )
)


# ---------------------------------------------------------------------------
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ThzPhysicsTerminologySpec:
    """Especificação de terminologia física THz (THZ-TP-I01)."""

    structure_material_class: ThzStructureMaterialClass
    material_identity: str
    resonance_mechanism: ThzResonanceMechanism
    freq_min_thz: float
    freq_max_thz: float


@dataclass(frozen=True)
class ThzTomographyModalitySpec:
    """Especificação de modalidade tomográfica e classe óptica na Frente 9 (THZ-TP-I02)."""

    physical_mechanism: ThzTomographyPhysicalMechanism
    declared_modality: ThzDeclaredModality
    optics_physical_type: ThzOpticsPhysicalType
    declared_optics_class: ThzDeclaredOpticsClass
    freq_min_ghz: float
    freq_max_ghz: float


@dataclass(frozen=True)
class ThzDlCtGovernanceSpec:
    """Especificação de governança DL-CT na Frente 9 (THZ-TP-I03)."""

    pipeline_architecture: ThzDlCtArchitecture
    uncertainty_quantification: bool
    ood_detection: bool
    physics_constraints_enforced: bool
    human_in_the_loop_required: bool
    simple_phantom_or_poc_only: bool
    clinical_or_industrial_qualified: bool


@dataclass(frozen=True)
class ThzPolymerWaveguideSpec:
    """Especificação de guias poliméricos e anéis de alto Q em THz na Frente 10."""

    component_type: str
    q_factor_reported: float | None = None
    insertion_loss_db_per_cm_reported: float | None = None
    polymer_tolerances_reported: bool = False
    full_bibliographic_citation_present: bool = False


@dataclass(frozen=True)
class ThzVo2QclSpec:
    """Especificação de QCL THz monomodo sintonizado por VO2 na Frente 11."""

    discrete_dbr_tuning_ghz: float
    vo2_continuous_tuning_ghz: float
    second_order_grating_outcoupler: bool = True
    output_power_and_smsr_measured: bool = False
    spectral_linewidth_measured: bool = False
    vo2_electrical_thermal_cycling_tested: bool = False
    full_bibliographic_citation_present: bool = False


@dataclass(frozen=True)
class ThzScopeBoundarySpec:
    """Declaração explícita de fronteiras de não-duplicação (THZ-TP-I05)."""

    strict_separation_from: tuple[str, ...] = STRICT_SEPARATION_FROM
    telecom_cpo_tfln_excluded: bool = True
    hardware_h4_plus_qualification_excluded: bool = True


@dataclass(frozen=True)
class ThzTomographyPhotonicsArtifact:
    """Artefato imutável de entrada para validação e emissão em ``RealityIR.Physical``."""

    artifact_id: str
    front: ThzTomographyPhotonicsFront
    reference_citation: str
    evidence_origin: ThzEvidenceOrigin
    epistemic_category: EpistemicCategory
    maturity: EpistemicMaturity
    source_id: str
    metric_value: float
    metric_uncertainty: float
    metric_unit: str
    physics_terminology: ThzPhysicsTerminologySpec
    authority_eligible: bool = False
    component_qualified: bool = False
    sample_fabrication_id: str | None = None
    instrument_calibration_ref: str | None = None
    tomography_modality: ThzTomographyModalitySpec | None = None
    dl_ct_governance: ThzDlCtGovernanceSpec | None = None
    polymer_waveguide: ThzPolymerWaveguideSpec | None = None
    vo2_qcl: ThzVo2QclSpec | None = None
    disclosed_gaps: tuple[str, ...] = ()
    scope_boundary: ThzScopeBoundarySpec = ThzScopeBoundarySpec()


@dataclass(frozen=True)
class ThzTomographyPhotonicsEmissionResult:
    """Resultado determinístico da emissão em ``RealityIR.Physical`` com digest JCS."""

    node: EpistemicNode
    contract_id: str
    profile_id: str
    front: ThzTomographyPhotonicsFront
    canonical_payload_jcs: str
    jcs_digest_sha256: str
    strict_separation_from: tuple[str, ...]


# ---------------------------------------------------------------------------
# Protocolos de interface (Interface antes da Implementação)
# ---------------------------------------------------------------------------


@runtime_checkable
class ThzTomographyPhotonicsValidatorProtocol(Protocol):
    """Protocolo de validação fail-closed para os invariantes THZ-TP-I01..I06."""

    def validate_artifact(self, artifact: ThzTomographyPhotonicsArtifact) -> DataOrigin:
        """Valida fail-closed o artefato e retorna o ``DataOrigin`` canônico."""
        ...


@runtime_checkable
class ThzTomographyPhotonicsEmitterProtocol(Protocol):
    """Protocolo de emissão determinística em ``RealityIR.Physical`` com digest JCS."""

    def emit_reality_ir_physical(
        self,
        artifact: ThzTomographyPhotonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> ThzTomographyPhotonicsEmissionResult:
        """Emite ``EpistemicNode`` em ``RealityExtension.PHYSICAL`` com digest SHA-256 JCS."""
        ...


__all__ = [
    "ABSTRACT_OR_REVIEW_ORIGINS",
    "DIELECTRIC_ALLOWED_MECHANISMS",
    "DIELECTRIC_MATERIALS",
    "DL_CT_REQUIRES_GOVERNANCE",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID",
    "EMW_THZ_TOMOGRAPHY_PHOTONICS_SCHEMA_VERSION",
    "EVIDENCE_ORIGIN_TO_DATA_ORIGIN",
    "EXPERIMENTAL_EVIDENCE_ORIGINS",
    "FORBIDDEN_SOLVER_TOKENS_FOR_EXPERIMENT",
    "FORBIDDEN_THZ_OPTICAL_MECHANISMS",
    "IDENTIFIER_REGEX",
    "LOOP_ID",
    "MANDATORY_DISCLOSED_GAPS_BY_FRONT",
    "METALLIC_ALLOWED_MECHANISMS",
    "METALLIC_MATERIALS",
    "NON_AUTHORITY_EVIDENCE_ORIGINS",
    "PHYSICAL_MEASUREMENT_SYMBOL_TYPE",
    "PLACEHOLDER_STRINGS",
    "REQUIRED_SEPARATION_LOOPS",
    "STRICT_SEPARATION_FROM",
    "TARGET_EXTENSION",
    "ThzAbstractReviewPromotionError",
    "ThzDeclaredModality",
    "ThzDeclaredOpticsClass",
    "ThzDlCtArchitecture",
    "ThzDlCtGovernanceError",
    "ThzDlCtGovernanceSpec",
    "ThzEvidenceOrigin",
    "ThzModalityConflationError",
    "ThzOpticsPhysicalType",
    "ThzPhysicsTerminologySpec",
    "ThzPolymerWaveguideSpec",
    "ThzResonanceMechanism",
    "ThzScopeBoundarySpec",
    "ThzScopeBoundaryViolationError",
    "ThzStructureMaterialClass",
    "ThzTerminologyViolationError",
    "ThzTomographyModalitySpec",
    "ThzTomographyPhotonicsArtifact",
    "ThzTomographyPhotonicsContractError",
    "ThzTomographyPhotonicsEmissionResult",
    "ThzTomographyPhotonicsEmitterProtocol",
    "ThzTomographyPhotonicsFront",
    "ThzTomographyPhotonicsValidatorProtocol",
    "ThzTomographyPhysicalMechanism",
    "ThzVo2QclSpec",
]
