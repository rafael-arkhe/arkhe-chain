"""Contratos de domínio `emw_thz_tomography_photonics` para o Reality Compiler (Frentes 9–11).

Espelha a 6ª família contratual SSOT fechada em ``rafael-arkhe/arkhe-os``
(``ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1``) no perfil executável
``RealityIR.Physical``, cobrindo os invariantes fail-closed ``THZ-TP-I01..I06``
com zero ``assert`` em produção e regex ancorada exclusivamente em ``\\A...\\Z``
com ``re.fullmatch`` (seguro sob ``python -O``).
"""

from __future__ import annotations

import math
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Protocol, runtime_checkable

from reality_compiler.ir_contracts import (
    FORBIDDEN_PROMOTION_SOURCES,
    PROTECTED_EMPIRICAL_CATEGORIES,
    SYNTHETIC_ORIGINS,
    DataOrigin,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicMaturity,
    EpistemicNode,
    EpistemicParser,
    OntologyRegistry,
    OntologyValidationError,
    RawObservationRecord,
    RealityExtension,
    ShaclShapeValidator,
    canonicalize_jcs,
    sha256_jcs_digest,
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


# ---------------------------------------------------------------------------
# Helpers puros de validação fail-closed (zero assert, regex \A...\Z + fullmatch)
# ---------------------------------------------------------------------------


def _require_finite_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ThzTomographyPhotonicsContractError(
            f"Campo {field_name!r} exige valor numérico finito; recebido {value!r}."
        )
    result = float(value)
    if not math.isfinite(result):
        raise ThzTomographyPhotonicsContractError(
            f"Campo {field_name!r} rejeita valor não-finito: {value!r}."
        )
    return result


def _is_valid_non_placeholder_id(value: Any, *, min_length: int = 4) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    if len(stripped) < min_length:
        return False
    return stripped.lower() not in PLACEHOLDER_STRINGS


# ---------------------------------------------------------------------------
# Validador fail-closed e emissor RealityIR.Physical com digest JCS
# ---------------------------------------------------------------------------


class ThzTomographyPhotonicsValidator:
    """Validador fail-closed (THZ-TP-I01..I06) e emissor ``RealityIR.Physical`` para Frentes 9–11."""

    def __init__(
        self,
        *,
        parser: EpistemicParser | None = None,
        ontology_registry: OntologyRegistry | None = None,
    ) -> None:
        self._parser = parser if parser is not None else EpistemicParser()
        registry = (
            ontology_registry
            if ontology_registry is not None
            else OntologyRegistry(load_defaults=True)
        )
        self._shacl = ShaclShapeValidator(registry)

    def _validate_physics_terminology(self, phys: ThzPhysicsTerminologySpec) -> None:
        if not isinstance(phys, ThzPhysicsTerminologySpec):
            raise ThzTerminologyViolationError(
                "THZ-TP-I01: physics_terminology deve ser ThzPhysicsTerminologySpec."
            )
        if phys.resonance_mechanism in FORBIDDEN_THZ_OPTICAL_MECHANISMS:
            raise ThzTerminologyViolationError(
                f"THZ-TP-I01: mecanismo óptico proibido em THz: {phys.resonance_mechanism.value!r} "
                "(usar geometric_resonance ou spoof_spp para estruturas metálicas)."
            )
        if phys.structure_material_class is ThzStructureMaterialClass.METALLIC:
            if phys.material_identity not in METALLIC_MATERIALS:
                raise ThzTerminologyViolationError(
                    f"THZ-TP-I01: material {phys.material_identity!r} incompatível com METALLIC."
                )
            if phys.resonance_mechanism not in METALLIC_ALLOWED_MECHANISMS:
                raise ThzTerminologyViolationError(
                    "THZ-TP-I01: estrutura metálica THz exige geometric_resonance ou spoof_spp; "
                    f"recebido {phys.resonance_mechanism.value!r}."
                )
        elif phys.structure_material_class is ThzStructureMaterialClass.DIELECTRIC:
            if phys.material_identity not in DIELECTRIC_MATERIALS:
                raise ThzTerminologyViolationError(
                    f"THZ-TP-I01: material {phys.material_identity!r} incompatível com DIELECTRIC."
                )
            if phys.resonance_mechanism not in DIELECTRIC_ALLOWED_MECHANISMS:
                raise ThzTerminologyViolationError(
                    "THZ-TP-I01: estrutura dielétrica THz exige mie, fabry_perot, huygens ou q_bic; "
                    f"recebido {phys.resonance_mechanism.value!r}."
                )
        else:
            raise ThzTerminologyViolationError(
                f"THZ-TP-I01: structure_material_class inválido: {phys.structure_material_class!r}."
            )

        f_min = _require_finite_float(phys.freq_min_thz, "freq_min_thz")
        f_max = _require_finite_float(phys.freq_max_thz, "freq_max_thz")
        if f_min <= 0.0 or f_max <= f_min or f_max > 30.0:
            raise ThzTerminologyViolationError(
                f"THZ-TP-I01: faixa THz inválida [{f_min}, {f_max}] THz."
            )

    def _validate_tomography_modality(
        self,
        front: ThzTomographyPhotonicsFront,
        tomo: ThzTomographyModalitySpec | None,
    ) -> None:
        if front is ThzTomographyPhotonicsFront.FRONT_9_THZ_TOMOGRAPHY_METASURFACE and tomo is None:
            raise ThzModalityConflationError(
                "THZ-TP-I02: Frente 9 exige ThzTomographyModalitySpec."
            )
        if tomo is None:
            return
        if not isinstance(tomo, ThzTomographyModalitySpec):
            raise ThzModalityConflationError(
                "THZ-TP-I02: tomography_modality deve ser ThzTomographyModalitySpec."
            )
        if (
            tomo.physical_mechanism
            is ThzTomographyPhysicalMechanism.CHROMATIC_CONFOCAL_AXIAL_MULTIPLEXING
            and tomo.declared_modality
            is not ThzDeclaredModality.CHROMATIC_CONFOCAL_DEPTH_SECTIONING
        ):
            raise ThzModalityConflationError(
                "THZ-TP-I02: multiplexação axial confocal cromática (175–525 GHz) "
                "não pode ser classificada como radon_thz_ct "
                f"(recebido {tomo.declared_modality.value!r})."
            )
        if (
            tomo.optics_physical_type
            in (ThzOpticsPhysicalType.PLANAR_DIFFRACTIVE_LENS, ThzOpticsPhysicalType.META_WAVEGUIDE)
            and tomo.declared_optics_class is ThzDeclaredOpticsClass.SUBWAVELENGTH_METASURFACE
        ):
            raise ThzModalityConflationError(
                f"THZ-TP-I02: {tomo.optics_physical_type.value} não pode ser classificado como "
                "subwavelength_metasurface."
            )
        f_min = _require_finite_float(tomo.freq_min_ghz, "freq_min_ghz")
        f_max = _require_finite_float(tomo.freq_max_ghz, "freq_max_ghz")
        if f_min <= 0.0 or f_max <= f_min:
            raise ThzModalityConflationError(f"THZ-TP-I02: faixa GHz inválida [{f_min}, {f_max}].")

    def _validate_dl_ct_governance(
        self,
        evidence_origin: ThzEvidenceOrigin,
        dl_ct: ThzDlCtGovernanceSpec | None,
    ) -> None:
        if dl_ct is None:
            return
        if not isinstance(dl_ct, ThzDlCtGovernanceSpec):
            raise ThzDlCtGovernanceError(
                "THZ-TP-I03: dl_ct_governance deve ser ThzDlCtGovernanceSpec."
            )
        if dl_ct.pipeline_architecture in DL_CT_REQUIRES_GOVERNANCE:
            required_flags = (
                ("uncertainty_quantification", dl_ct.uncertainty_quantification),
                ("ood_detection", dl_ct.ood_detection),
                ("physics_constraints_enforced", dl_ct.physics_constraints_enforced),
                ("human_in_the_loop_required", dl_ct.human_in_the_loop_required),
            )
            for flag_name, flag_val in required_flags:
                if flag_val is not True:
                    raise ThzDlCtGovernanceError(
                        f"THZ-TP-I03: pipeline {dl_ct.pipeline_architecture.value} exige "
                        f"{flag_name}=True."
                    )
        if (
            evidence_origin is ThzEvidenceOrigin.NARRATIVE_REVIEW
            or dl_ct.simple_phantom_or_poc_only is True
        ) and dl_ct.clinical_or_industrial_qualified is not False:
            raise ThzDlCtGovernanceError(
                "THZ-TP-I03: clinical_or_industrial_qualified deve ser False em revisão narrativa "
                "ou phantoms simples/PoC."
            )

    def _validate_scope_boundary(self, scope: ThzScopeBoundarySpec) -> None:
        if not isinstance(scope, ThzScopeBoundarySpec):
            raise ThzScopeBoundaryViolationError(
                "THZ-TP-I05: scope_boundary deve ser ThzScopeBoundarySpec."
            )
        missing_loops = sorted(REQUIRED_SEPARATION_LOOPS - set(scope.strict_separation_from))
        if missing_loops:
            raise ThzScopeBoundaryViolationError(
                f"THZ-TP-I05: strict_separation_from omitiu fronteiras obrigatórias: {missing_loops}."
            )
        if scope.telecom_cpo_tfln_excluded is not True:
            raise ThzScopeBoundaryViolationError(
                "THZ-TP-I05: telecom_cpo_tfln_excluded deve ser True (3GLRNV1z9q4)."
            )
        if scope.hardware_h4_plus_qualification_excluded is not True:
            raise ThzScopeBoundaryViolationError(
                "THZ-TP-I05: hardware_h4_plus_qualification_excluded deve ser True (MT50apLf6HA)."
            )

    def validate_artifact(self, artifact: ThzTomographyPhotonicsArtifact) -> DataOrigin:
        """Valida fail-closed todos os invariantes THZ-TP-I01..I06 e retorna DataOrigin."""
        if not isinstance(artifact, ThzTomographyPhotonicsArtifact):
            raise ThzTomographyPhotonicsContractError(
                f"Artefato inválido: esperado ThzTomographyPhotonicsArtifact, recebido {type(artifact).__name__}."
            )
        if (
            not isinstance(artifact.artifact_id, str)
            or IDENTIFIER_REGEX.fullmatch(artifact.artifact_id) is None
        ):
            raise ThzTomographyPhotonicsContractError(
                f"artifact_id inválido (THZ-TP-I06 \\A...\\Z): {artifact.artifact_id!r}."
            )
        if (
            not isinstance(artifact.source_id, str)
            or IDENTIFIER_REGEX.fullmatch(artifact.source_id) is None
        ):
            raise ThzTomographyPhotonicsContractError(
                f"source_id inválido (THZ-TP-I06 \\A...\\Z): {artifact.source_id!r}."
            )
        if (
            not isinstance(artifact.reference_citation, str)
            or len(artifact.reference_citation.strip()) < 5
        ):
            raise ThzTomographyPhotonicsContractError("reference_citation inválido ou vazio.")

        _require_finite_float(artifact.metric_value, "metric_value")
        m_unc = _require_finite_float(artifact.metric_uncertainty, "metric_uncertainty")
        if m_unc < 0.0:
            raise ThzTomographyPhotonicsContractError("metric_uncertainty deve ser >= 0.")
        if not isinstance(artifact.metric_unit, str) or not artifact.metric_unit.strip():
            raise ThzTomographyPhotonicsContractError("metric_unit não pode ser vazio.")

        # THZ-TP-I01
        self._validate_physics_terminology(artifact.physics_terminology)

        # THZ-TP-I02
        self._validate_tomography_modality(artifact.front, artifact.tomography_modality)

        # THZ-TP-I03
        self._validate_dl_ct_governance(artifact.evidence_origin, artifact.dl_ct_governance)

        # THZ-TP-I04
        if artifact.front is ThzTomographyPhotonicsFront.FRONT_10_THZ_POLYMER_WAVEGUIDE_RING:
            if artifact.polymer_waveguide is None:
                raise ThzAbstractReviewPromotionError(
                    "THZ-TP-I04: Frente 10 exige polymer_waveguide."
                )
        if artifact.front is ThzTomographyPhotonicsFront.FRONT_11_THZ_VO2_QCL:
            if artifact.vo2_qcl is None:
                raise ThzAbstractReviewPromotionError("THZ-TP-I04: Frente 11 exige vo2_qcl.")

        if artifact.evidence_origin in NON_AUTHORITY_EVIDENCE_ORIGINS:
            if artifact.authority_eligible is not False:
                raise ThzAbstractReviewPromotionError(
                    f"THZ-TP-I04: origem {artifact.evidence_origin.value} proíbe authority_eligible=True."
                )
            if artifact.component_qualified is not False:
                raise ThzAbstractReviewPromotionError(
                    f"THZ-TP-I04: origem {artifact.evidence_origin.value} proíbe component_qualified=True."
                )
            if artifact.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES:
                raise ThzAbstractReviewPromotionError(
                    f"THZ-TP-I04: origem {artifact.evidence_origin.value} não pode emitir categoria "
                    f"empírica protegida {artifact.epistemic_category.value}."
                )

        if artifact.evidence_origin in ABSTRACT_OR_REVIEW_ORIGINS:
            required_gaps = MANDATORY_DISCLOSED_GAPS_BY_FRONT[artifact.front]
            missing_gaps = sorted(required_gaps - set(artifact.disclosed_gaps))
            if missing_gaps:
                raise ThzAbstractReviewPromotionError(
                    f"THZ-TP-I04: registro {artifact.evidence_origin.value} na frente "
                    f"{artifact.front.value} omitiu lacunas obrigatórias: {missing_gaps}."
                )

        if artifact.evidence_origin in EXPERIMENTAL_EVIDENCE_ORIGINS:
            if not _is_valid_non_placeholder_id(artifact.sample_fabrication_id):
                raise ThzAbstractReviewPromotionError(
                    "THZ-TP-I04: origem experimental exige sample_fabrication_id válido."
                )
            if not _is_valid_non_placeholder_id(artifact.instrument_calibration_ref):
                raise ThzAbstractReviewPromotionError(
                    "THZ-TP-I04: origem experimental exige instrument_calibration_ref válido."
                )
            src_lower = artifact.source_id.lower()
            matched_tokens = [
                tok for tok in FORBIDDEN_SOLVER_TOKENS_FOR_EXPERIMENT if tok in src_lower
            ]
            if matched_tokens:
                raise ThzAbstractReviewPromotionError(
                    "THZ-TP-I04: origem experimental rejeita solver/revisão em source_id: "
                    f"{matched_tokens}."
                )

        # THZ-TP-I05
        self._validate_scope_boundary(artifact.scope_boundary)

        return EVIDENCE_ORIGIN_TO_DATA_ORIGIN[artifact.evidence_origin]

    def emit_reality_ir_physical(
        self,
        artifact: ThzTomographyPhotonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> ThzTomographyPhotonicsEmissionResult:
        """Valida fail-closed e emite ``EpistemicNode`` em ``RealityIR.Physical`` com digest JCS."""
        data_origin = self.validate_artifact(artifact)
        if (
            artifact.evidence_origin in EXPERIMENTAL_EVIDENCE_ORIGINS
            and artifact.epistemic_category is EpistemicCategory.EVIDENCE
            and observation_record is None
        ):
            raise ThzAbstractReviewPromotionError(
                f"THZ-TP-I04: artefato experimental {artifact.artifact_id!r} em EVIDENCE "
                "exige RawObservationRecord íntegro."
            )

        canonical_record: dict[str, Any] = {
            "contract_id": EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID,
            "profile_id": EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID,
            "schema_version": EMW_THZ_TOMOGRAPHY_PHOTONICS_SCHEMA_VERSION,
            "loop_id": LOOP_ID,
            "artifact_id": artifact.artifact_id,
            "front": artifact.front.value,
            "evidence_origin": artifact.evidence_origin.value,
            "data_origin": data_origin.value,
            "authority_eligible": artifact.authority_eligible,
            "component_qualified": artifact.component_qualified,
            "structure_material_class": artifact.physics_terminology.structure_material_class.value,
            "material_identity": artifact.physics_terminology.material_identity,
            "resonance_mechanism": artifact.physics_terminology.resonance_mechanism.value,
            "disclosed_gaps": sorted(set(artifact.disclosed_gaps)),
            "strict_separation_from": list(artifact.scope_boundary.strict_separation_from),
        }
        canonical_payload_jcs = canonicalize_jcs(canonical_record)
        jcs_digest = sha256_jcs_digest(canonical_record)

        node_metadata = dict(canonical_record)
        node_metadata["jcs_digest_sha256"] = jcs_digest

        node = self._parser.parse_node(
            node_id=artifact.artifact_id,
            category=artifact.epistemic_category,
            maturity=artifact.maturity,
            extension=TARGET_EXTENSION,
            symbol_type=PHYSICAL_MEASUREMENT_SYMBOL_TYPE,
            payload={
                "value": float(artifact.metric_value),
                "uncertainty": float(artifact.metric_uncertainty),
                "unit": artifact.metric_unit,
            },
            origin=data_origin,
            is_synthetic=data_origin in SYNTHETIC_ORIGINS,
            source_id=artifact.source_id,
            observation_record=observation_record,
            metadata=node_metadata,
        )
        self._shacl.validate_node(
            node,
            frozenset({RealityExtension.PHYSICAL}),
            fail_closed=True,
        )
        return ThzTomographyPhotonicsEmissionResult(
            node=node,
            contract_id=EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID,
            profile_id=EMW_THZ_TOMOGRAPHY_PHOTONICS_PROFILE_ID,
            front=artifact.front,
            canonical_payload_jcs=canonical_payload_jcs,
            jcs_digest_sha256=jcs_digest,
            strict_separation_from=artifact.scope_boundary.strict_separation_from,
        )

    def promote_to_empirical_evidence(
        self,
        artifact: ThzTomographyPhotonicsArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
        target_maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    ) -> EpistemicNode:
        """Promove artefato experimental válido para ``EpistemicCategory.EVIDENCE``; bloqueia revisões/abstracts."""
        if not isinstance(artifact, ThzTomographyPhotonicsArtifact):
            raise ThzTomographyPhotonicsContractError("Artefato inválido para promoção.")
        if artifact.evidence_origin not in EXPERIMENTAL_EVIDENCE_ORIGINS:
            raise ThzAbstractReviewPromotionError(
                f"THZ-TP-I04: origem {artifact.evidence_origin.value} "
                f"(artefato {artifact.artifact_id!r}) não pode ser promovida a EVIDENCE experimental."
            )
        if artifact.epistemic_category in FORBIDDEN_PROMOTION_SOURCES:
            raise ThzAbstractReviewPromotionError(
                f"THZ-TP-I04: categoria {artifact.epistemic_category.value} pertence a "
                "FORBIDDEN_PROMOTION_SOURCES e não pode ser promovida a EVIDENCE."
            )
        if observation_record is None:
            raise ThzAbstractReviewPromotionError(
                "THZ-TP-I04: promoção para EVIDENCE exige RawObservationRecord íntegro."
            )
        emission = self.emit_reality_ir_physical(artifact, observation_record=observation_record)
        promoted = self._parser.promote_node(
            emission.node,
            EpistemicCategory.EVIDENCE,
            target_maturity=target_maturity,
        )
        self._shacl.validate_node(
            promoted,
            frozenset({RealityExtension.PHYSICAL}),
            fail_closed=True,
        )
        return promoted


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
    "ThzTomographyPhotonicsValidator",
    "ThzTomographyPhotonicsValidatorProtocol",
    "ThzTomographyPhysicalMechanism",
    "ThzVo2QclSpec",
]
