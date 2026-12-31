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
# Constantes normativas do perfil `emw_thz_pcm_aist`
# ---------------------------------------------------------------------------

EMW_THZ_PCM_AIST_PROFILE_ID = "emw_thz_pcm_aist"
EMW_THZ_PCM_AIST_SCHEMA_VERSION = "0.1.0"
REMON_2026_DOI = "10.1016/j.optlastec.2026.117560"
PCM_AIST_STOICHIOMETRY = "Ag5In5Sb60Te30"
ALLOWED_MF2_DIELECTRIC_SPACERS: frozenset[str] = frozenset(
    {
        "MgF2",
        "CaF2",
        "SrF2",
        "BaF2",
    }
)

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
    """Estado de fase cristalográfica do PCM AIST (Ag5In5Sb60Te30)."""

    AMORPHOUS = "amorphous"
    CRYSTALLINE = "crystalline"


class Mf2DielectricSpacer(str, Enum):
    """Espaçador dielétrico físico fechado da família MF2 (MgF2, CaF2, SrF2, BaF2)."""

    MGF2 = "MgF2"
    CAF2 = "CaF2"
    SRF2 = "SrF2"
    BAF2 = "BaF2"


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
    pcm_stoichiometry: str = PCM_AIST_STOICHIOMETRY
    dielectric_material: Mf2DielectricSpacer = Mf2DielectricSpacer.MGF2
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
        if self.pcm_stoichiometry != PCM_AIST_STOICHIOMETRY:
            raise ValueError(
                f"pcm_stoichiometry inválido: esperado {PCM_AIST_STOICHIOMETRY!r}, "
                f"recebido {self.pcm_stoichiometry!r}."
            )
        if not isinstance(self.dielectric_material, Mf2DielectricSpacer):
            raise ValueError(
                "dielectric_material inválido: literal genérico 'MF2' proibido; "
                f"esperado membro de Mf2DielectricSpacer {sorted(ALLOWED_MF2_DIELECTRIC_SPACERS)!r}, "
                f"recebido {self.dielectric_material!r}."
            )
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


# ---------------------------------------------------------------------------
# Implementação fail-closed do validador e mapeador `emw_thz_pcm_aist`
# ---------------------------------------------------------------------------

_NON_EMPIRICAL_METADATA_TOKENS: frozenset[str] = frozenset(
    {
        "simulation",
        "simulated",
        "synthetic",
        "theoretical",
        "mock",
        "generated",
    }
)


def _metadata_contains_non_empirical_marker(metadata: Mapping[str, Any]) -> bool:
    if metadata.get("is_synthetic") is True or metadata.get("synthetic") is True:
        return True
    raw_origin = metadata.get("origin")
    if isinstance(raw_origin, DataOrigin):
        return raw_origin in FORBIDDEN_EXPERIMENTAL_EVIDENCE_ORIGINS
    if isinstance(raw_origin, str) and raw_origin.strip().lower() in _NON_EMPIRICAL_METADATA_TOKENS:
        return True
    return False


class EmwThzPcmAistValidator:
    """Validador fail-closed e mapeador do perfil ``emw_thz_pcm_aist``.

    Impede epistemic laundering bloqueando ``DataOrigin.SIMULATION``,
    ``DataOrigin.THEORETICAL`` (e qualquer origem fora de ``{EXPERIMENT, SENSOR}``),
    ``FORBIDDEN_PROMOTION_SOURCES`` e falsificação de origem no backend ``CST_FEM``
    em qualquer promoção para ``EpistemicCategory.EVIDENCE`` experimental.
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
        artifact: EmwThzPcmAistArtifact,
    ) -> PhysicalMeasurementMappingRule:
        """Resolve fail-closed a regra de mapeamento para ``PhysicalMeasurement`` + ``DataOrigin``."""
        if not isinstance(artifact, EmwThzPcmAistArtifact):
            raise OntologyValidationError(
                f"Artefato inválido para perfil {EMW_THZ_PCM_AIST_PROFILE_ID!r}: "
                f"{type(artifact).__name__}."
            )
        if artifact.profile_id != EMW_THZ_PCM_AIST_PROFILE_ID:
            raise OntologyValidationError(
                f"profile_id incompatível: esperado {EMW_THZ_PCM_AIST_PROFILE_ID!r}, "
                f"recebido {artifact.profile_id!r}."
            )
        allowed_origins = BACKEND_ALLOWED_ORIGINS.get(artifact.backend, frozenset())
        if artifact.origin not in allowed_origins:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: backend {artifact.backend.value!r} não pode "
                f"declarar DataOrigin={artifact.origin.value!r} no artefato "
                f"{artifact.artifact_id!r}."
            )
        rule = PHYSICAL_MEASUREMENT_MAPPING_RULES.get((artifact.backend, artifact.origin))
        if rule is None:
            raise EpistemicLaunderingError(
                f"Regra de mapeamento inexistente para ({artifact.backend.value!r}, "
                f"{artifact.origin.value!r}) no artefato {artifact.artifact_id!r}."
            )
        return rule

    def validate_artifact(
        self,
        artifact: EmwThzPcmAistArtifact,
    ) -> PhysicalMeasurementMappingRule:
        """Valida fail-closed proveniência, categoria epistêmica e integridade de metadados."""
        rule = self.resolve_mapping_rule(artifact)

        if (
            artifact.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES
            and artifact.origin in FORBIDDEN_EXPERIMENTAL_EVIDENCE_ORIGINS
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

        parsed_meta = artifact.parsed_metadata()
        meta_stoich = parsed_meta.get("pcm_stoichiometry")
        if meta_stoich is not None and meta_stoich != PCM_AIST_STOICHIOMETRY:
            raise OntologyValidationError(
                f"pcm_stoichiometry inválido em metadata_jcs do artefato {artifact.artifact_id!r}: "
                f"esperado {PCM_AIST_STOICHIOMETRY!r}, recebido {meta_stoich!r}."
            )
        meta_dielectric = parsed_meta.get("dielectric_material")
        if meta_dielectric is not None and (
            not isinstance(meta_dielectric, str)
            or meta_dielectric not in ALLOWED_MF2_DIELECTRIC_SPACERS
            or meta_dielectric != artifact.dielectric_material.value
        ):
            raise OntologyValidationError(
                f"dielectric_material inválido em metadata_jcs do artefato {artifact.artifact_id!r}: "
                f"literal genérico 'MF2' proibido; esperado {artifact.dielectric_material.value!r} "
                f"em {sorted(ALLOWED_MF2_DIELECTRIC_SPACERS)!r}, recebido {meta_dielectric!r}."
            )
        if (
            artifact.origin in ALLOWED_EXPERIMENTAL_EVIDENCE_ORIGINS
            or artifact.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES
        ) and _metadata_contains_non_empirical_marker(parsed_meta):
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: metadados do artefato {artifact.artifact_id!r} "
                "contêm marcador de dado simulado/sintético/teórico."
            )

        return rule

    def to_measurement_quantities(
        self,
        artifact: EmwThzPcmAistArtifact,
    ) -> tuple[MeasurementQuantity, MeasurementQuantity]:
        """Projeta a métrica adimensional e a largura de banda espectral (THz) em ``MeasurementQuantity``."""
        self.validate_artifact(artifact)
        env = artifact.envelope
        metric_qty = MeasurementQuantity(
            value=env.metric_value,
            uncertainty=env.metric_uncertainty,
            dimension=DIMENSIONLESS,
            unit_label=env.metric_unit,
            calibration=artifact.calibration,
        )
        bandwidth_uncertainty = math.hypot(env.freq_uncertainty_thz, env.freq_uncertainty_thz)
        bandwidth_qty = MeasurementQuantity(
            value=env.bandwidth_thz,
            uncertainty=bandwidth_uncertainty,
            dimension=DIM_FREQUENCY,
            unit_label="THz",
            calibration=artifact.calibration,
            scale_to_si=THZ_TO_HZ_SCALE,
        )
        return metric_qty, bandwidth_qty

    def to_physical_measurement_node(
        self,
        artifact: EmwThzPcmAistArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
    ) -> EpistemicNode:
        """Mapeia ``EmwThzPcmAistArtifact`` para ``EpistemicNode`` em ``RealityExtension.PHYSICAL``."""
        rule = self.validate_artifact(artifact)
        if (
            rule.requires_observation_record
            and artifact.epistemic_category is EpistemicCategory.EVIDENCE
            and observation_record is None
        ):
            raise EpistemicLaunderingError(
                f"Artefato experimental {artifact.artifact_id!r} em EpistemicCategory.EVIDENCE "
                "exige RawObservationRecord íntegro."
            )

        env = artifact.envelope
        node_metadata: dict[str, Any] = artifact.parsed_metadata()
        node_metadata.update(
            {
                "profile_id": artifact.profile_id,
                "schema_version": EMW_THZ_PCM_AIST_SCHEMA_VERSION,
                "artifact_id": artifact.artifact_id,
                "mode": artifact.mode.value,
                "pcm_phase": artifact.pcm_phase.value,
                "pcm_stoichiometry": artifact.pcm_stoichiometry,
                "dielectric_material": artifact.dielectric_material.value,
                "backend": artifact.backend.value,
                "freq_min_thz": env.freq_min_thz,
                "freq_max_thz": env.freq_max_thz,
                "freq_uncertainty_thz": env.freq_uncertainty_thz,
                "bandwidth_thz": env.bandwidth_thz,
                "center_freq_thz": env.center_freq_thz,
                "relative_bandwidth_percent": env.relative_bandwidth_percent,
                "metric_name": env.metric_name,
                "reference_doi": artifact.reference_doi,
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
            payload=env.to_physical_measurement_payload(),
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

    def promote_to_experimental_evidence(
        self,
        artifact: EmwThzPcmAistArtifact,
        *,
        observation_record: RawObservationRecord | None = None,
        target_maturity: EpistemicMaturity = EpistemicMaturity.VERIFIED_IN_SCOPE,
    ) -> EpistemicNode:
        """Promove artefato experimental válido a ``EpistemicCategory.EVIDENCE`` fail-closed.

        Rejeita explicitamente ``DataOrigin.SIMULATION``, ``DataOrigin.THEORETICAL`` (e qualquer
        origem não experimental), ``EmwAcquisitionBackend.CST_FEM`` e qualquer categoria em
        ``FORBIDDEN_PROMOTION_SOURCES``.
        """
        if not isinstance(artifact, EmwThzPcmAistArtifact):
            raise OntologyValidationError(
                f"Artefato inválido para promoção a EVIDENCE: {type(artifact).__name__}."
            )
        if (
            artifact.origin in FORBIDDEN_EXPERIMENTAL_EVIDENCE_ORIGINS
            or artifact.origin not in ALLOWED_EXPERIMENTAL_EVIDENCE_ORIGINS
        ):
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: DataOrigin={artifact.origin.value!r} "
                f"(artefato {artifact.artifact_id!r}) não pode ser promovido a "
                "EpistemicCategory.EVIDENCE experimental."
            )
        if artifact.backend is EmwAcquisitionBackend.CST_FEM:
            raise EpistemicLaunderingError(
                f"Bloqueio anti-laundering: backend numérico {artifact.backend.value!r} "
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
        if not rule.can_promote_to_experimental_evidence:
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
        numerical_artifact: EmwThzPcmAistArtifact,
        experimental_artifact: EmwThzPcmAistArtifact,
        *,
        max_band_shift_thz: float = 0.5,
        max_metric_delta: float = 10.0,
    ) -> EnvelopeComparisonResult:
        """Compara envelope numérico CST/FEM contra envelope experimental VNA/THz-TDS (VVUQ)."""
        tol_band = _require_finite_float(max_band_shift_thz, "max_band_shift_thz")
        tol_metric = _require_finite_float(max_metric_delta, "max_metric_delta")
        if tol_band < 0.0:
            raise ValueError(f"max_band_shift_thz deve ser >= 0; recebido {tol_band!r}.")
        if tol_metric < 0.0:
            raise ValueError(f"max_metric_delta deve ser >= 0; recebido {tol_metric!r}.")

        self.validate_artifact(numerical_artifact)
        self.validate_artifact(experimental_artifact)

        if (
            numerical_artifact.backend is not EmwAcquisitionBackend.CST_FEM
            or numerical_artifact.origin not in NUMERICAL_ENVELOPE_ORIGINS
        ):
            raise EpistemicLaunderingError(
                "Envelope numérico para comparação VVUQ exige backend CST_FEM com "
                f"DataOrigin em {{simulation, theoretical}}; recebido "
                f"({numerical_artifact.backend.value!r}, {numerical_artifact.origin.value!r})."
            )

        if (
            experimental_artifact.backend
            not in {EmwAcquisitionBackend.VNA, EmwAcquisitionBackend.THZ_TDS}
            or experimental_artifact.origin not in ALLOWED_EXPERIMENTAL_EVIDENCE_ORIGINS
        ):
            raise EpistemicLaunderingError(
                "Envelope experimental para comparação VVUQ exige backend VNA ou THz-TDS com "
                f"DataOrigin em {{experiment, sensor}}; recebido "
                f"({experimental_artifact.backend.value!r}, {experimental_artifact.origin.value!r})."
            )

        if numerical_artifact.mode is not experimental_artifact.mode:
            raise OntologyValidationError(
                f"Modos operacionais incompatíveis na comparação VVUQ: "
                f"{numerical_artifact.mode.value} != {experimental_artifact.mode.value}."
            )
        if numerical_artifact.pcm_phase is not experimental_artifact.pcm_phase:
            raise OntologyValidationError(
                f"Estados de fase PCM AIST incompatíveis na comparação VVUQ: "
                f"{numerical_artifact.pcm_phase.value} != {experimental_artifact.pcm_phase.value}."
            )

        num_env = numerical_artifact.envelope
        exp_env = experimental_artifact.envelope
        if num_env.metric_name != exp_env.metric_name or num_env.metric_unit != exp_env.metric_unit:
            raise DimensionalMismatchError(
                f"Métricas incompatíveis na comparação VVUQ: "
                f"{num_env.metric_name} [{num_env.metric_unit}] vs "
                f"{exp_env.metric_name} [{exp_env.metric_unit}]."
            )

        overlap_min = max(num_env.freq_min_thz, exp_env.freq_min_thz)
        overlap_max = min(num_env.freq_max_thz, exp_env.freq_max_thz)
        overlap_bw = max(0.0, overlap_max - overlap_min)

        lower_shift = abs(exp_env.freq_min_thz - num_env.freq_min_thz)
        upper_shift = abs(exp_env.freq_max_thz - num_env.freq_max_thz)
        combined_freq_unc = math.hypot(num_env.freq_uncertainty_thz, exp_env.freq_uncertainty_thz)
        effective_band_tol = tol_band + combined_freq_unc

        metric_delta = abs(exp_env.metric_value - num_env.metric_value)
        combined_metric_unc = math.hypot(num_env.metric_uncertainty, exp_env.metric_uncertainty)
        effective_metric_tol = tol_metric + combined_metric_unc

        reasons: list[str] = []
        if overlap_bw <= 0.0:
            reasons.append("Sobreposição espectral nula entre envelopes numérico e experimental.")
        if lower_shift > effective_band_tol:
            reasons.append(
                f"Desvio da borda inferior ({lower_shift:.4f} THz) excede tolerância "
                f"efetiva ({effective_band_tol:.4f} THz)."
            )
        if upper_shift > effective_band_tol:
            reasons.append(
                f"Desvio da borda superior ({upper_shift:.4f} THz) excede tolerância "
                f"efetiva ({effective_band_tol:.4f} THz)."
            )
        if metric_delta > effective_metric_tol:
            reasons.append(
                f"Delta de {num_env.metric_name} ({metric_delta:.4f} {num_env.metric_unit}) "
                f"excede tolerância efetiva ({effective_metric_tol:.4f} {num_env.metric_unit})."
            )

        verdict = (
            VvuqEnvelopeVerdict.CONSISTENT_WITHIN_ENVELOPE
            if not reasons
            else VvuqEnvelopeVerdict.DISCREPANT_OUT_OF_ENVELOPE
        )

        digest_payload = {
            "profile_id": EMW_THZ_PCM_AIST_PROFILE_ID,
            "numerical_artifact_id": numerical_artifact.artifact_id,
            "experimental_artifact_id": experimental_artifact.artifact_id,
            "mode": numerical_artifact.mode.value,
            "pcm_phase": numerical_artifact.pcm_phase.value,
            "overlap_freq_min_thz": overlap_min,
            "overlap_freq_max_thz": overlap_max,
            "overlap_bandwidth_thz": overlap_bw,
            "lower_edge_shift_thz": lower_shift,
            "upper_edge_shift_thz": upper_shift,
            "metric_delta": metric_delta,
            "combined_metric_uncertainty": combined_metric_unc,
            "verdict": verdict.value,
            "reasons": reasons,
        }
        comparison_digest = sha256_jcs_digest(digest_payload)

        return EnvelopeComparisonResult(
            numerical_artifact_id=numerical_artifact.artifact_id,
            experimental_artifact_id=experimental_artifact.artifact_id,
            mode=numerical_artifact.mode,
            pcm_phase=numerical_artifact.pcm_phase,
            overlap_freq_min_thz=overlap_min,
            overlap_freq_max_thz=overlap_max,
            overlap_bandwidth_thz=overlap_bw,
            lower_edge_shift_thz=lower_shift,
            upper_edge_shift_thz=upper_shift,
            metric_delta=metric_delta,
            combined_metric_uncertainty=combined_metric_unc,
            verdict=verdict,
            reasons=tuple(reasons),
            comparison_digest_sha256=comparison_digest,
        )


__all__ = [
    "ALLOWED_EXPERIMENTAL_EVIDENCE_ORIGINS",
    "ALLOWED_MF2_DIELECTRIC_SPACERS",
    "BACKEND_ALLOWED_ORIGINS",
    "DIMENSIONLESS",
    "DIM_FREQUENCY",
    "EMW_THZ_PCM_AIST_PROFILE_ID",
    "EMW_THZ_PCM_AIST_SCHEMA_VERSION",
    "FORBIDDEN_EXPERIMENTAL_EVIDENCE_ORIGINS",
    "FORBIDDEN_PROMOTION_SOURCES",
    "NUMERICAL_ENVELOPE_ORIGINS",
    "PCM_AIST_STOICHIOMETRY",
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
    "EmwThzPcmAistValidator",
    "EmwThzPcmAistValidatorProtocol",
    "EnvelopeComparisonResult",
    "Mf2DielectricSpacer",
    "PcmAistPhaseState",
    "PhysicalMeasurementMappingRule",
    "SpectralEnvelope",
    "VvuqEnvelopeVerdict",
    "sha256_jcs_digest",
]
