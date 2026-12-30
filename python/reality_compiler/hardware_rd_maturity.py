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
    sha256_jcs_digest,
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


# ---------------------------------------------------------------------------
# Helpers internos de validação fail-closed (sem `assert` em produção)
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

_HEX_DIGITS: frozenset[str] = frozenset("0123456789abcdef")


def _is_valid_sha256_hex(digest: str) -> bool:
    return (
        isinstance(digest, str)
        and len(digest) == 64
        and all(char in _HEX_DIGITS for char in digest.lower())
    )


def _metadata_contains_non_empirical_marker(metadata: Mapping[str, Any]) -> bool:
    if (
        metadata.get("is_synthetic") is True
        or metadata.get("synthetic") is True
        or metadata.get("simulated") is True
        or metadata.get("is_simulated") is True
    ):
        return True
    raw_origin = metadata.get("origin")
    if isinstance(raw_origin, DataOrigin):
        return raw_origin in FORBIDDEN_PHYSICAL_ORIGINS
    if isinstance(raw_origin, str) and raw_origin.strip().lower() in _NON_EMPIRICAL_METADATA_TOKENS:
        return True
    for nested_value in metadata.values():
        if isinstance(nested_value, Mapping) and _metadata_contains_non_empirical_marker(
            nested_value
        ):
            return True
    return False


# ---------------------------------------------------------------------------
# Implementação fail-closed do portão e máquina de estados `H0–H6`
# ---------------------------------------------------------------------------


class HardwareRdMaturityGate:
    """Portão normativo fail-closed para validação de artefatos e transições `H0–H6` (`H01–H05`)."""

    def get_domain_spec(self, domain: HardwareRdDomain) -> HardwareRdDomainSpec:
        if not isinstance(domain, HardwareRdDomain) or domain not in CANONICAL_HARDWARE_RD_DOMAINS:
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: domínio Hardware R&D fora do catálogo fechado H01–H05: {domain!r}."
            )
        return CANONICAL_HARDWARE_RD_DOMAINS[domain]

    def get_state_spec(self, state: HardwareRdMaturityState) -> HardwareRdStateSpec:
        if (
            not isinstance(state, HardwareRdMaturityState)
            or state not in CANONICAL_HARDWARE_RD_STATES
        ):
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: estado de maturidade fora do catálogo fechado H0–H6: {state!r}."
            )
        return CANONICAL_HARDWARE_RD_STATES[state]

    def validate_artifact(self, artifact: HardwareRdEvidenceArtifact) -> HardwareRdStateSpec:
        if not isinstance(artifact, HardwareRdEvidenceArtifact):
            raise HardwareRdSchemaValidationError(
                "FAIL_CLOSED: artefato deve ser instância de HardwareRdEvidenceArtifact."
            )

        domain_spec = self.get_domain_spec(artifact.domain)
        state_spec = self.get_state_spec(artifact.target_state)

        if artifact.target_extension is not domain_spec.target_extension:
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: extensão ontológica {artifact.target_extension.value!r} incompatível "
                f"com o domínio {artifact.domain.value}; esperado {domain_spec.target_extension.value!r}."
            )

        if artifact.origin is DataOrigin.UNKNOWN:
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: DataOrigin.UNKNOWN é proibido no portão H0–H6 (estado {artifact.target_state.value})."
            )

        if artifact.epistemic_category is EpistemicCategory.UNKNOWN:
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: EpistemicCategory.UNKNOWN é proibida no portão H0–H6 (estado {artifact.target_state.value})."
            )

        if (
            artifact.origin in SYNTHETIC_ORIGINS
            and artifact.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES
        ):
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: epistemic laundering detectado — origem {artifact.origin.value!r} "
                f"não pode ser rotulada como {artifact.epistemic_category.value!r} em {artifact.target_state.value}."
            )

        if state_spec.requires_physical_test:
            self._validate_physical_boundary(artifact, state_spec)
        else:
            self._validate_computational_boundary(artifact, state_spec)

        if artifact.epistemic_maturity not in state_spec.allowed_maturities:
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: EpistemicMaturity {artifact.epistemic_maturity.value!r} não é permitida "
                f"no estado {artifact.target_state.value}."
            )

        return state_spec

    def _validate_physical_boundary(
        self,
        artifact: HardwareRdEvidenceArtifact,
        state_spec: HardwareRdStateSpec,
    ) -> None:
        if (
            artifact.origin in FORBIDDEN_PHYSICAL_ORIGINS
            or artifact.origin not in ALLOWED_PHYSICAL_ORIGINS
        ):
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: estado físico {artifact.target_state.value} ({state_spec.slug}) "
                f"rejeita dados de origem {artifact.origin.value!r}; exige ensaio físico real "
                f"com DataOrigin.EXPERIMENT ou DataOrigin.SENSOR."
            )

        if (
            artifact.epistemic_category in FORBIDDEN_PROMOTION_SOURCES
            or artifact.epistemic_category not in state_spec.allowed_categories
        ):
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: estado físico {artifact.target_state.value} rejeita categoria "
                f"epistêmica {artifact.epistemic_category.value!r}; categorias permitidas: "
                f"{sorted(cat.value for cat in state_spec.allowed_categories)}."
            )

        metadata = artifact.parsed_metadata()
        if _metadata_contains_non_empirical_marker(metadata):
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: metadados de {artifact.artifact_id!r} contêm marcador não empírico "
                f"(simulação/sintético/teórico), proibido em {artifact.target_state.value}."
            )

        if state_spec.requires_observation_record:
            obs = artifact.observation_record
            if obs is None:
                raise HardwareRdSchemaValidationError(
                    f"FAIL_CLOSED: estado físico {artifact.target_state.value} exige "
                    f"RawObservationRecord de ensaio físico."
                )
            if not _is_valid_sha256_hex(obs.raw_digest_sha256):
                raise HardwareRdSchemaValidationError(
                    f"FAIL_CLOSED: RawObservationRecord.raw_digest_sha256 inválido em "
                    f"{artifact.artifact_id!r}."
                )

        if state_spec.requires_independent_verification:
            verifier = artifact.independent_verifier_id
            if verifier is None or not verifier.strip():
                raise HardwareRdEpistemicViolationError(
                    f"FAIL_CLOSED: estado físico {artifact.target_state.value} exige "
                    f"verificador independente (independent_verifier_id)."
                )
            if verifier.strip().lower() == artifact.source_id.strip().lower():
                raise HardwareRdEpistemicViolationError(
                    f"FAIL_CLOSED: verificação circular rejeitada em {artifact.target_state.value} — "
                    f"independent_verifier_id ({verifier!r}) não pode coincidir com source_id ({artifact.source_id!r})."
                )

    def _validate_computational_boundary(
        self,
        artifact: HardwareRdEvidenceArtifact,
        state_spec: HardwareRdStateSpec,
    ) -> None:
        if artifact.origin not in state_spec.allowed_origins:
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: origem {artifact.origin.value!r} não permitida no estado "
                f"{artifact.target_state.value} ({state_spec.slug})."
            )
        if artifact.epistemic_category not in state_spec.allowed_categories:
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: categoria epistêmica {artifact.epistemic_category.value!r} não permitida "
                f"no estado {artifact.target_state.value} ({state_spec.slug})."
            )
        if (
            artifact.origin in FORBIDDEN_PHYSICAL_ORIGINS
            and artifact.epistemic_category in PROTECTED_EMPIRICAL_CATEGORIES
        ):
            raise HardwareRdEpistemicViolationError(
                f"FAIL_CLOSED: origem não empírica {artifact.origin.value!r} não pode reivindicar "
                f"categoria empírica {artifact.epistemic_category.value!r} em {artifact.target_state.value}."
            )

    def evaluate_transition(
        self,
        current_state: HardwareRdMaturityState | None,
        artifact: HardwareRdEvidenceArtifact,
    ) -> HardwareRdTransitionReceipt:
        if current_state is not None and not isinstance(current_state, HardwareRdMaturityState):
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: current_state inválido: {current_state!r}."
            )

        state_spec = self.validate_artifact(artifact)

        if current_state is None:
            if artifact.target_state is not HardwareRdMaturityState.H0:
                raise HardwareRdTransitionError(
                    f"FAIL_CLOSED: máquina H0–H6 deve iniciar obrigatoriamente em H0; "
                    f"recebido {artifact.target_state.value}."
                )
        else:
            current_spec = self.get_state_spec(current_state)
            if current_state is HardwareRdMaturityState.H6:
                raise HardwareRdTransitionError(
                    f"FAIL_CLOSED: estado terminal H6 já alcançado; transição para "
                    f"{artifact.target_state.value} rejeitada."
                )
            expected_order = current_spec.order + 1
            if state_spec.order != expected_order:
                expected_state = HARDWARE_RD_STATE_ORDER[expected_order]
                raise HardwareRdTransitionError(
                    f"FAIL_CLOSED: transição inválida {current_state.value} -> "
                    f"{artifact.target_state.value}; próximo estado obrigatório é "
                    f"{expected_state.value}."
                )

        observation_digest = (
            artifact.observation_record.raw_digest_sha256
            if artifact.observation_record is not None
            else None
        )
        receipt_payload: dict[str, Any] = {
            "schema_version": HARDWARE_RD_MATURITY_SCHEMA_VERSION,
            "artifact_id": artifact.artifact_id,
            "domain": artifact.domain.value,
            "from_state": current_state.value if current_state is not None else None,
            "to_state": artifact.target_state.value,
            "phase_kind": state_spec.phase_kind.value,
            "origin": artifact.origin.value,
            "epistemic_category": artifact.epistemic_category.value,
            "epistemic_maturity": artifact.epistemic_maturity.value,
            "target_extension": artifact.target_extension.value,
            "physical_evidence_verified": state_spec.requires_physical_test,
            "independent_verifier_id": artifact.independent_verifier_id,
            "observation_digest_sha256": observation_digest,
            "metadata_jcs": artifact.metadata_jcs,
        }
        receipt_digest = sha256_jcs_digest(receipt_payload)

        return HardwareRdTransitionReceipt(
            schema_version=HARDWARE_RD_MATURITY_SCHEMA_VERSION,
            artifact_id=artifact.artifact_id,
            domain=artifact.domain,
            from_state=current_state,
            to_state=artifact.target_state,
            phase_kind=state_spec.phase_kind,
            origin=artifact.origin,
            epistemic_category=artifact.epistemic_category,
            epistemic_maturity=artifact.epistemic_maturity,
            target_extension=artifact.target_extension,
            physical_evidence_verified=state_spec.requires_physical_test,
            independent_verifier_id=artifact.independent_verifier_id,
            observation_digest_sha256=observation_digest,
            receipt_digest_sha256=receipt_digest,
        )


class HardwareRdMaturityStateMachine:
    """Máquina de estados determinística e fail-closed `H0–H6` vinculada a um domínio `H01–H05`."""

    def __init__(
        self,
        domain: HardwareRdDomain,
        *,
        gate: HardwareRdMaturityGateProtocol | None = None,
    ) -> None:
        resolved_gate: HardwareRdMaturityGateProtocol = (
            gate if gate is not None else HardwareRdMaturityGate()
        )
        resolved_gate.get_domain_spec(domain)
        self._domain: HardwareRdDomain = domain
        self._gate: HardwareRdMaturityGateProtocol = resolved_gate
        self._current_state: HardwareRdMaturityState | None = None
        self._history: list[HardwareRdTransitionReceipt] = []

    @property
    def domain(self) -> HardwareRdDomain:
        return self._domain

    @property
    def current_state(self) -> HardwareRdMaturityState | None:
        return self._current_state

    @property
    def history(self) -> tuple[HardwareRdTransitionReceipt, ...]:
        return tuple(self._history)

    def advance(self, artifact: HardwareRdEvidenceArtifact) -> HardwareRdTransitionReceipt:
        if not isinstance(artifact, HardwareRdEvidenceArtifact):
            raise HardwareRdSchemaValidationError(
                "FAIL_CLOSED: artefato deve ser instância de HardwareRdEvidenceArtifact."
            )
        if artifact.domain is not self._domain:
            raise HardwareRdSchemaValidationError(
                f"FAIL_CLOSED: artefato do domínio {artifact.domain.value} não pode avançar "
                f"máquina vinculada ao domínio {self._domain.value}."
            )
        receipt = self._gate.evaluate_transition(self._current_state, artifact)
        self._current_state = receipt.to_state
        self._history.append(receipt)
        return receipt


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
    "HardwareRdMaturityGate",
    "HardwareRdMaturityGateProtocol",
    "HardwareRdMaturityState",
    "HardwareRdMaturityStateMachine",
    "HardwareRdPhaseKind",
    "HardwareRdSchemaValidationError",
    "HardwareRdStateMachineProtocol",
    "HardwareRdStateSpec",
    "HardwareRdTransitionError",
    "HardwareRdTransitionReceipt",
    "RealityExtension",
]
