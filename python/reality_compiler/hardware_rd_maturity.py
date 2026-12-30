"""Contrato de maturidade de Hardware R&D (`H0–H6`) e domínios (`H01–H05`) no Reality Compiler.

Define os tipos públicos, enumerações fechadas, exceções tipadas fail-closed, estruturas
imutáveis (``dataclass(frozen=True)``), catálogos normativos e protocolos
``@runtime_checkable`` da máquina de estados ``H0–H6`` sobre os domínios ``H01–H05``.

Reutiliza diretamente ``EpistemicCategory``, ``DataOrigin``, ``EpistemicMaturity`` e
``RealityExtension.PHYSICAL`` de ``reality_compiler.ir_contracts`` para impor a fronteira
epistêmica entre pesquisa computacional (``H0–H3``) e ensaio físico/qualificação
(``H4–H6``) sem duplicar enumerações VVUQ.
"""

from __future__ import annotations

import json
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
    RawObservationRecord,
    RealityCompilerError,
    RealityExtension,
    canonicalize_jcs,
)

# ---------------------------------------------------------------------------
# Constantes normativas do contrato `hardware-rd-maturity.v1`
# ---------------------------------------------------------------------------

HARDWARE_RD_MATURITY_SCHEMA_VERSION = "hardware-rd-maturity.v1"
TARGET_EXTENSION: RealityExtension = RealityExtension.PHYSICAL
EXPECTED_HARDWARE_RD_DOMAIN_COUNT = 5
EXPECTED_HARDWARE_RD_STATE_COUNT = 7


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class HardwareRdMaturityError(RealityCompilerError):
    """Exceção base tipada para violações do portão de maturidade de Hardware R&D."""


class HardwareRdEpistemicViolationError(EpistemicLaunderingError):
    """Lançada quando dados simulados, sintéticos ou não empíricos tentam avançar em `H4–H6` ou violam a fronteira epistêmica."""


class HardwareRdTransitionError(HardwareRdMaturityError):
    """Lançada quando uma transição na máquina de estados `H0–H6` viola monotonicidade ou adjacência."""


class HardwareRdSchemaValidationError(HardwareRdMaturityError):
    """Lançada quando um artefato, domínio, estado ou registro de observação viola o schema fechado."""


# ---------------------------------------------------------------------------
# Enumerações fechadas (`H0–H6` e `H01–H05`)
# ---------------------------------------------------------------------------


class HardwareRdMaturityState(str, Enum):
    """Os 7 estados canônicos de maturidade de Hardware R&D (`H0–H6`).

    - ``H0–H3``: pesquisa computacional, modelagem, VVUQ numérico e congelamento de projeto;
    - ``H4–H6``: ensaio em bancada física, protótipo integrado e qualificação reproduzível.
    """

    H0 = "H0"
    H1 = "H1"
    H2 = "H2"
    H3 = "H3"
    H4 = "H4"
    H5 = "H5"
    H6 = "H6"


class HardwareRdDomain(str, Enum):
    """Os 5 domínios canônicos de Hardware R&D (`H01–H05`)."""

    H01 = "H01"
    H02 = "H02"
    H03 = "H03"
    H04 = "H04"
    H05 = "H05"


class HardwareRdPhaseKind(str, Enum):
    """Separação normativa entre pesquisa computacional (`H0–H3`) e ensaio físico (`H4–H6`)."""

    COMPUTATIONAL_RESEARCH = "COMPUTATIONAL_RESEARCH"
    PHYSICAL_TESTING = "PHYSICAL_TESTING"


COMPUTATIONAL_RESEARCH_STATES: frozenset[HardwareRdMaturityState] = frozenset(
    {
        HardwareRdMaturityState.H0,
        HardwareRdMaturityState.H1,
        HardwareRdMaturityState.H2,
        HardwareRdMaturityState.H3,
    }
)

PHYSICAL_TESTING_STATES: frozenset[HardwareRdMaturityState] = frozenset(
    {
        HardwareRdMaturityState.H4,
        HardwareRdMaturityState.H5,
        HardwareRdMaturityState.H6,
    }
)

HARDWARE_RD_STATE_ORDER: tuple[HardwareRdMaturityState, ...] = (
    HardwareRdMaturityState.H0,
    HardwareRdMaturityState.H1,
    HardwareRdMaturityState.H2,
    HardwareRdMaturityState.H3,
    HardwareRdMaturityState.H4,
    HardwareRdMaturityState.H5,
    HardwareRdMaturityState.H6,
)

ALLOWED_PHYSICAL_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.EXPERIMENT,
        DataOrigin.SENSOR,
    }
)

FORBIDDEN_PHYSICAL_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.SIMULATION,
        DataOrigin.SYNTHETIC,
        DataOrigin.THEORETICAL,
        DataOrigin.DERIVED,
        DataOrigin.UNKNOWN,
    }
)

ALLOWED_COMPUTATIONAL_ORIGINS: frozenset[DataOrigin] = frozenset(
    {
        DataOrigin.THEORETICAL,
        DataOrigin.SIMULATION,
        DataOrigin.SYNTHETIC,
        DataOrigin.DERIVED,
    }
)

ALLOWED_COMPUTATIONAL_CATEGORIES: frozenset[EpistemicCategory] = frozenset(
    {
        EpistemicCategory.ASSUMPTION,
        EpistemicCategory.HYPOTHESIS,
        EpistemicCategory.MODEL,
        EpistemicCategory.INFERENCE,
        EpistemicCategory.PREDICTION,
    }
)


# ---------------------------------------------------------------------------
# Especificações normativas imutáveis (domínios `H01–H05` e estados `H0–H6`)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HardwareRdDomainSpec:
    """Especificação normativa imutável de um domínio de Hardware R&D (`H01–H05`)."""

    domain: HardwareRdDomain
    slug: str
    title: str
    description: str
    target_extension: RealityExtension
    physical_bench_examples: tuple[str, ...]


@dataclass(frozen=True)
class HardwareRdStateSpec:
    """Especificação normativa imutável de um estado da máquina `H0–H6`."""

    state: HardwareRdMaturityState
    order: int
    slug: str
    title: str
    phase_kind: HardwareRdPhaseKind
    allowed_origins: frozenset[DataOrigin]
    allowed_categories: frozenset[EpistemicCategory]
    allowed_maturities: frozenset[EpistemicMaturity]
    requires_physical_test: bool
    requires_observation_record: bool
    requires_independent_verification: bool


CANONICAL_HARDWARE_RD_DOMAINS: Mapping[HardwareRdDomain, HardwareRdDomainSpec] = MappingProxyType(
    {
        HardwareRdDomain.H01: HardwareRdDomainSpec(
            domain=HardwareRdDomain.H01,
            slug="silicon_compute_accelerators",
            title="Arquitetura de silício e aceleradores computacionais",
            description=(
                "Projeto de microarquitetura, RTL, síntese lógica, validação em FPGA e "
                "caracterização elétrica/térmica em silício físico."
            ),
            target_extension=TARGET_EXTENSION,
            physical_bench_examples=(
                "bancada_fpga_instrumentada",
                "caracterizacao_wafer_bringup",
            ),
        ),
        HardwareRdDomain.H02: HardwareRdDomainSpec(
            domain=HardwareRdDomain.H02,
            slug="photonics_cpo_interconnects",
            title="Fotônica integrada e interconexões ópticas CPO",
            description=(
                "Guias de onda, moduladores, empacotamento co-packaged optics (CPO) e "
                "ensaio óptico de perda de inserção e BER em bancada."
            ),
            target_extension=TARGET_EXTENSION,
            physical_bench_examples=(
                "bancada_optica_ber",
                "analisador_espectro_optico",
            ),
        ),
        HardwareRdDomain.H03: HardwareRdDomainSpec(
            domain=HardwareRdDomain.H03,
            slug="rf_thz_electromagnetics",
            title="Radiofrequência, terahertz e metamateriais eletromagnéticos",
            description=(
                "Antenas, metamateriais PCM/THz, circuitos RF e validação experimental "
                "via VNA, THz-TDS e câmara anecoica."
            ),
            target_extension=TARGET_EXTENSION,
            physical_bench_examples=(
                "bancada_vna_parametros_s",
                "espectroscopia_thz_tds",
            ),
        ),
        HardwareRdDomain.H04: HardwareRdDomainSpec(
            domain=HardwareRdDomain.H04,
            slug="physical_security_root_of_trust",
            title="Segurança física, raiz de confiança e criptografia em hardware",
            description=(
                "Elementos seguros, TPM/HSM, medição de boot e ensaios físicos de "
                "canais laterais (SCA) e injeção de falhas (FI)."
            ),
            target_extension=TARGET_EXTENSION,
            physical_bench_examples=(
                "bancada_sca_potencia_em",
                "ensaio_tpm_quote_medido",
            ),
        ),
        HardwareRdDomain.H05: HardwareRdDomainSpec(
            domain=HardwareRdDomain.H05,
            slug="robotics_actuation_sensing",
            title="Robótica, atuadores eletromecânicos e sensoriamento físico",
            description=(
                "Atuadores, cadeias cinemáticas, sensores inerciais/força e ensaios "
                "físicos de bancada e integração em ambiente controlado."
            ),
            target_extension=TARGET_EXTENSION,
            physical_bench_examples=(
                "bancada_dinamometro_torque",
                "ensaio_atuador_celula_carga",
            ),
        ),
    }
)

CANONICAL_HARDWARE_RD_STATES: Mapping[HardwareRdMaturityState, HardwareRdStateSpec] = (
    MappingProxyType(
        {
            HardwareRdMaturityState.H0: HardwareRdStateSpec(
                state=HardwareRdMaturityState.H0,
                order=0,
                slug="concept_theoretical",
                title="Conceito e formulação teórica",
                phase_kind=HardwareRdPhaseKind.COMPUTATIONAL_RESEARCH,
                allowed_origins=frozenset({DataOrigin.THEORETICAL}),
                allowed_categories=frozenset(
                    {
                        EpistemicCategory.ASSUMPTION,
                        EpistemicCategory.HYPOTHESIS,
                        EpistemicCategory.MODEL,
                    }
                ),
                allowed_maturities=frozenset(
                    {
                        EpistemicMaturity.SPECIFICATION_READY,
                        EpistemicMaturity.IMPLEMENTED,
                        EpistemicMaturity.TESTED,
                        EpistemicMaturity.VERIFIED_IN_SCOPE,
                    }
                ),
                requires_physical_test=False,
                requires_observation_record=False,
                requires_independent_verification=False,
            ),
            HardwareRdMaturityState.H1: HardwareRdStateSpec(
                state=HardwareRdMaturityState.H1,
                order=1,
                slug="numerical_simulation",
                title="Modelagem e simulação numérica",
                phase_kind=HardwareRdPhaseKind.COMPUTATIONAL_RESEARCH,
                allowed_origins=ALLOWED_COMPUTATIONAL_ORIGINS,
                allowed_categories=ALLOWED_COMPUTATIONAL_CATEGORIES,
                allowed_maturities=frozenset(
                    {
                        EpistemicMaturity.IMPLEMENTED,
                        EpistemicMaturity.TESTED,
                        EpistemicMaturity.VERIFIED_IN_SCOPE,
                    }
                ),
                requires_physical_test=False,
                requires_observation_record=False,
                requires_independent_verification=False,
            ),
            HardwareRdMaturityState.H2: HardwareRdStateSpec(
                state=HardwareRdMaturityState.H2,
                order=2,
                slug="computational_vvuq",
                title="Verificação computacional e VVUQ numérico",
                phase_kind=HardwareRdPhaseKind.COMPUTATIONAL_RESEARCH,
                allowed_origins=ALLOWED_COMPUTATIONAL_ORIGINS,
                allowed_categories=ALLOWED_COMPUTATIONAL_CATEGORIES,
                allowed_maturities=frozenset(
                    {
                        EpistemicMaturity.TESTED,
                        EpistemicMaturity.VERIFIED_IN_SCOPE,
                    }
                ),
                requires_physical_test=False,
                requires_observation_record=False,
                requires_independent_verification=False,
            ),
            HardwareRdMaturityState.H3: HardwareRdStateSpec(
                state=HardwareRdMaturityState.H3,
                order=3,
                slug="prototype_design_freeze",
                title="Congelamento de projeto para prototipagem",
                phase_kind=HardwareRdPhaseKind.COMPUTATIONAL_RESEARCH,
                allowed_origins=ALLOWED_COMPUTATIONAL_ORIGINS | ALLOWED_PHYSICAL_ORIGINS,
                allowed_categories=(
                    ALLOWED_COMPUTATIONAL_CATEGORIES | PROTECTED_EMPIRICAL_CATEGORIES
                ),
                allowed_maturities=frozenset(
                    {
                        EpistemicMaturity.TESTED,
                        EpistemicMaturity.VERIFIED_IN_SCOPE,
                    }
                ),
                requires_physical_test=False,
                requires_observation_record=False,
                requires_independent_verification=False,
            ),
            HardwareRdMaturityState.H4: HardwareRdStateSpec(
                state=HardwareRdMaturityState.H4,
                order=4,
                slug="physical_bench_characterization",
                title="Caracterização em bancada física",
                phase_kind=HardwareRdPhaseKind.PHYSICAL_TESTING,
                allowed_origins=ALLOWED_PHYSICAL_ORIGINS,
                allowed_categories=PROTECTED_EMPIRICAL_CATEGORIES,
                allowed_maturities=frozenset(
                    {
                        EpistemicMaturity.TESTED,
                        EpistemicMaturity.VERIFIED_IN_SCOPE,
                    }
                ),
                requires_physical_test=True,
                requires_observation_record=True,
                requires_independent_verification=False,
            ),
            HardwareRdMaturityState.H5: HardwareRdStateSpec(
                state=HardwareRdMaturityState.H5,
                order=5,
                slug="integrated_prototype_test",
                title="Ensaio físico de protótipo integrado",
                phase_kind=HardwareRdPhaseKind.PHYSICAL_TESTING,
                allowed_origins=ALLOWED_PHYSICAL_ORIGINS,
                allowed_categories=PROTECTED_EMPIRICAL_CATEGORIES,
                allowed_maturities=frozenset({EpistemicMaturity.VERIFIED_IN_SCOPE}),
                requires_physical_test=True,
                requires_observation_record=True,
                requires_independent_verification=True,
            ),
            HardwareRdMaturityState.H6: HardwareRdStateSpec(
                state=HardwareRdMaturityState.H6,
                order=6,
                slug="qualified_hardware_release",
                title="Qualificação reproduzível de hardware em produção",
                phase_kind=HardwareRdPhaseKind.PHYSICAL_TESTING,
                allowed_origins=ALLOWED_PHYSICAL_ORIGINS,
                allowed_categories=frozenset({EpistemicCategory.EVIDENCE}),
                allowed_maturities=frozenset({EpistemicMaturity.VERIFIED_IN_SCOPE}),
                requires_physical_test=True,
                requires_observation_record=True,
                requires_independent_verification=True,
            ),
        }
    )
)


# ---------------------------------------------------------------------------
# Estruturas de dados imutáveis (dataclass(frozen=True))
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HardwareRdEvidenceArtifact:
    """Artefato imutável submetido ao portão de maturidade de Hardware R&D (`H0–H6`)."""

    artifact_id: str
    domain: HardwareRdDomain
    target_state: HardwareRdMaturityState
    origin: DataOrigin
    epistemic_category: EpistemicCategory
    epistemic_maturity: EpistemicMaturity
    source_id: str
    target_extension: RealityExtension = TARGET_EXTENSION
    observation_record: RawObservationRecord | None = None
    independent_verifier_id: str | None = None
    metadata_jcs: str = "{}"

    def __post_init__(self) -> None:
        if not isinstance(self.artifact_id, str) or not self.artifact_id.strip():
            raise HardwareRdSchemaValidationError("FAIL_CLOSED: artifact_id não pode ser vazio.")
        if not isinstance(self.source_id, str) or not self.source_id.strip():
            raise HardwareRdSchemaValidationError("FAIL_CLOSED: source_id não pode ser vazio.")
        if not isinstance(self.domain, HardwareRdDomain):
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: domínio Hardware R&D inválido: {self.domain!r}."
            )
        if not isinstance(self.target_state, HardwareRdMaturityState):
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: estado de maturidade H0–H6 inválido: {self.target_state!r}."
            )
        if not isinstance(self.origin, DataOrigin):
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: DataOrigin inválido: {self.origin!r}."
            )
        if not isinstance(self.epistemic_category, EpistemicCategory):
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: EpistemicCategory inválida: {self.epistemic_category!r}."
            )
        if not isinstance(self.epistemic_maturity, EpistemicMaturity):
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: EpistemicMaturity inválida: {self.epistemic_maturity!r}."
            )
        if not isinstance(self.target_extension, RealityExtension):
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: RealityExtension inválida: {self.target_extension!r}."
            )
        if self.observation_record is not None and not isinstance(
            self.observation_record, RawObservationRecord
        ):
            raise HardwareRdSchemaValidationError(
                "FAIL_CLOSED: observation_record deve ser RawObservationRecord ou None."
            )
        if self.independent_verifier_id is not None and (
            not isinstance(self.independent_verifier_id, str)
            or not self.independent_verifier_id.strip()
        ):
            raise HardwareRdSchemaValidationError(
                "FAIL_CLOSED: independent_verifier_id não pode ser vazio quando informado."
            )
        if not isinstance(self.metadata_jcs, str):
            raise HardwareRdSchemaValidationError(
                "FAIL_CLOSED: metadata_jcs deve ser uma string JSON."
            )
        try:
            parsed_meta = json.loads(self.metadata_jcs)
        except json.JSONDecodeError as exc:
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: metadata_jcs inválido: {exc}"
            ) from exc
        if not isinstance(parsed_meta, dict):
            raise HardwareRdSchemaValidationError(
                "FAIL_CLOSED: metadata_jcs deve serializar um objeto JSON."
            )
        canonical_meta = canonicalize_jcs(parsed_meta)
        object.__setattr__(self, "metadata_jcs", canonical_meta)

    def parsed_metadata(self) -> dict[str, Any]:
        """Retorna cópia deserializada do objeto JSON canônico em ``metadata_jcs``."""
        loaded = json.loads(self.metadata_jcs)
        return dict(loaded)


@dataclass(frozen=True)
class HardwareRdTransitionReceipt:
    """Recibo imutável e determinístico de transição aprovada na máquina `H0–H6`."""

    schema_version: str
    artifact_id: str
    domain: HardwareRdDomain
    from_state: HardwareRdMaturityState | None
    to_state: HardwareRdMaturityState
    phase_kind: HardwareRdPhaseKind
    origin: DataOrigin
    epistemic_category: EpistemicCategory
    epistemic_maturity: EpistemicMaturity
    target_extension: RealityExtension
    physical_evidence_verified: bool
    independent_verifier_id: str | None
    observation_digest_sha256: str | None
    receipt_digest_sha256: str


# ---------------------------------------------------------------------------
# Protocolos canônicos (`@runtime_checkable`) da máquina de estados `H0–H6`
# ---------------------------------------------------------------------------


@runtime_checkable
class HardwareRdMaturityGateProtocol(Protocol):
    """Protocolo de validação fail-closed e avaliação de transições `H0–H6`."""

    def get_domain_spec(self, domain: HardwareRdDomain) -> HardwareRdDomainSpec: ...

    def get_state_spec(self, state: HardwareRdMaturityState) -> HardwareRdStateSpec: ...

    def validate_artifact(self, artifact: HardwareRdEvidenceArtifact) -> HardwareRdStateSpec: ...

    def evaluate_transition(
        self,
        current_state: HardwareRdMaturityState | None,
        artifact: HardwareRdEvidenceArtifact,
    ) -> HardwareRdTransitionReceipt: ...


@runtime_checkable
class HardwareRdStateMachineProtocol(Protocol):
    """Protocolo da máquina de estados `H0–H6` vinculada a um domínio `H01–H05`."""

    @property
    def domain(self) -> HardwareRdDomain: ...

    @property
    def current_state(self) -> HardwareRdMaturityState | None: ...

    @property
    def history(self) -> tuple[HardwareRdTransitionReceipt, ...]: ...

    def advance(self, artifact: HardwareRdEvidenceArtifact) -> HardwareRdTransitionReceipt: ...


__all__ = [
    "ALLOWED_COMPUTATIONAL_CATEGORIES",
    "ALLOWED_COMPUTATIONAL_ORIGINS",
    "ALLOWED_PHYSICAL_ORIGINS",
    "CANONICAL_HARDWARE_RD_DOMAINS",
    "CANONICAL_HARDWARE_RD_STATES",
    "COMPUTATIONAL_RESEARCH_STATES",
    "EXPECTED_HARDWARE_RD_DOMAIN_COUNT",
    "EXPECTED_HARDWARE_RD_STATE_COUNT",
    "FORBIDDEN_PHYSICAL_ORIGINS",
    "FORBIDDEN_PROMOTION_SOURCES",
    "HARDWARE_RD_MATURITY_SCHEMA_VERSION",
    "HARDWARE_RD_STATE_ORDER",
    "PHYSICAL_TESTING_STATES",
    "PROTECTED_EMPIRICAL_CATEGORIES",
    "SYNTHETIC_ORIGINS",
    "TARGET_EXTENSION",
    "DataOrigin",
    "EpistemicCategory",
    "EpistemicMaturity",
    "HardwareRdDomain",
    "HardwareRdDomainSpec",
    "HardwareRdEpistemicViolationError",
    "HardwareRdEvidenceArtifact",
    "HardwareRdMaturityError",
    "HardwareRdMaturityGateProtocol",
    "HardwareRdMaturityState",
    "HardwareRdPhaseKind",
    "HardwareRdSchemaValidationError",
    "HardwareRdStateMachineProtocol",
    "HardwareRdStateSpec",
    "HardwareRdTransitionError",
    "HardwareRdTransitionReceipt",
    "RealityExtension",
]
