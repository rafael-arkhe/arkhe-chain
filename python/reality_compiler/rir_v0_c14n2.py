"""Interfaces normativas do Reality IR v0 (`arkhe.reality-ir`) e canonicalização `RIR-C14N-2`.

Derivado de `RIR-TRACEABILITY-MATRIX-v0.2` para o pacote `arkhe.reality_ir.v0`.
Implementado exclusivamente com a biblioteca padrão do Python 3.12+.

Nota de governança (`architecture-registry.toml`):
O enum correspondente ao `EpistemicState` do contrato `arkhe.reality_ir.v0` é
nomeado `RealityIrEpistemicState` em Python para respeitar o AST guard do
repositório; os nomes canônicos `EpistemicState` são preservados integralmente
nos artefatos JSON Schema draft 2020-12 e `proto3`.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, runtime_checkable

# ---------------------------------------------------------------------------
# Constantes normativas do contrato
# ---------------------------------------------------------------------------

REALITY_IR_FORMAT: str = "arkhe.reality-ir"
REALITY_IR_FORMAT_VERSION: str = "0"
RIR_C14N_2_PROFILE: str = "RIR-C14N-2"
RIR_C14N_2_DOMAIN_SEPARATOR: str = "arkhe.reality-ir.v0:RIR-C14N-2"
REALITY_IR_SCHEMA_ID: str = "https://arkhe.example/schemas/reality-ir/v0/reality_ir.schema.json"
REALITY_IR_JSON_SCHEMA_DRAFT: str = "https://json-schema.org/draft/2020-12/schema"
REALITY_IR_PROTO_PACKAGE: str = "arkhe.reality_ir.v0"
REALITY_IR_TRACEABILITY_MATRIX_VERSION: str = "RIR-TRACEABILITY-MATRIX-v0.2"

REALITY_IR_REQUIRED_TOP_LEVEL_FIELDS: tuple[str, ...] = (
    "format",
    "format_version",
    "canonicalization_profile",
    "header",
    "semantic_contract",
    "provenance",
)

REALITY_IR_COLLECTION_NAMES: tuple[str, ...] = (
    "domain_registry",
    "entities",
    "state_variables",
    "relations",
    "equations",
    "constraints",
    "causal_structure",
    "observations",
    "hypotheses",
    "assumptions",
    "inferences",
    "predictions",
    "interventions",
    "evidence",
    "validity_conditions",
)


# ---------------------------------------------------------------------------
# Exceções tipadas (fail-closed)
# ---------------------------------------------------------------------------


class RealityIrError(ValueError):
    """Erro base para violações de contrato do Reality IR v0."""


class RealityIrSchemaError(RealityIrError):
    """Erro estrutural ou de esquema (ex.: campo desconhecido ou tipo inválido)."""


class RealityIrSemanticError(RealityIrError):
    """Erro de validação semântica fail-closed (Belnap, autorização, numéricos)."""


class RealityIrCanonicalizationError(RealityIrError):
    """Erro durante a canonicalização determinística RIR-C14N-2."""


# ---------------------------------------------------------------------------
# 7 Enums canônicos + CollectionPresence
# ---------------------------------------------------------------------------


class RealityIrEpistemicState(str, Enum):
    """Estado epistêmico canônico (`EpistemicState` em `arkhe.reality_ir.v0`)."""

    UNASSESSED = "UNASSESSED"
    PROPOSED = "PROPOSED"
    SUPPORTED_WITHIN_SCOPE = "SUPPORTED_WITHIN_SCOPE"
    CONTRADICTED = "CONTRADICTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    RESTRICTED = "RESTRICTED"
    RETIRED = "RETIRED"


class ValidationState(str, Enum):
    """Estado de validação formal/empírica do documento ou item."""

    NOT_VALIDATED = "NOT_VALIDATED"
    VALID = "VALID"
    INVALID = "INVALID"
    INCONCLUSIVE = "INCONCLUSIVE"


class EvidenceTruth(str, Enum):
    """Valor de verdade de evidência na lógica de Belnap (4 valores)."""

    TRUE_ONLY = "TRUE_ONLY"
    FALSE_ONLY = "FALSE_ONLY"
    BOTH = "BOTH"
    NEITHER = "NEITHER"


class NumericKind(str, Enum):
    """Tipo de representação numérica exata ou IEEE-754 finita."""

    INTEGER = "INTEGER"
    RATIONAL = "RATIONAL"
    DECIMAL_EXACT = "DECIMAL_EXACT"
    FLOAT64 = "FLOAT64"


class UncertaintyProfile(str, Enum):
    """Perfil global de incerteza declarado no documento."""

    EXACT = "EXACT"
    INTERVAL = "INTERVAL"
    PROBABILISTIC = "PROBABILISTIC"
    MEASUREMENT = "MEASUREMENT"
    EPISTEMIC = "EPISTEMIC"
    STRUCTURAL = "STRUCTURAL"
    MIXED = "MIXED"


class UncertaintyKind(str, Enum):
    """Tipo específico de incerteza de uma especificação individual."""

    EXACT = "EXACT"
    INTERVAL = "INTERVAL"
    PROBABILISTIC = "PROBABILISTIC"
    MEASUREMENT = "MEASUREMENT"
    EPISTEMIC = "EPISTEMIC"
    STRUCTURAL = "STRUCTURAL"


class InterventionStatus(str, Enum):
    """Ciclo de vida auditável de uma intervenção causal."""

    PROPOSED = "PROPOSED"
    AUTHORIZED = "AUTHORIZED"
    EXECUTING = "EXECUTING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    UNCONFIRMED = "UNCONFIRMED"


class CollectionPresence(str, Enum):
    """Presença explícita de cada uma das 15 coleções do Reality IR v0."""

    ABSENT = "ABSENT"
    EMPTY = "EMPTY"
    PRESENT = "PRESENT"


# ---------------------------------------------------------------------------
# Dataclasses imutáveis do modelo de dados
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class JsonValue:
    """Valor JSON tipado e imutável para `ExtensionMap` (rejeita NaN/Inf)."""

    kind: str
    value: (
        None | bool | int | float | str | tuple[JsonValue, ...] | tuple[tuple[str, JsonValue], ...]
    ) = None


@dataclass(frozen=True, slots=True)
class ExtensionMap:
    """Mapa imutável e determinístico de extensões (`str -> JsonValue`)."""

    entries: tuple[tuple[str, JsonValue], ...] = ()


@dataclass(frozen=True, slots=True)
class Digest:
    """Resumo criptográfico canônico com separador de domínio obrigatório."""

    algorithm: str
    hex: str
    domain_separator: str


@dataclass(frozen=True, slots=True)
class DimensionVector:
    """Vetor de expoentes inteiros exatos nas 7 dimensões base do SI."""

    length: int = 0
    mass: int = 0
    time: int = 0
    electric_current: int = 0
    thermodynamic_temperature: int = 0
    amount_of_substance: int = 0
    luminous_intensity: int = 0


@dataclass(frozen=True, slots=True)
class NumericValue:
    """Valor numérico exato (`INTEGER`, `RATIONAL`, `DECIMAL_EXACT`) ou `FLOAT64` finito."""

    kind: NumericKind
    integer_exact: int | None = None
    numerator: int | None = None
    denominator: int | None = None
    decimal_exact: str | None = None
    float64: float | None = None


@dataclass(frozen=True, slots=True)
class Quantity:
    """Grandeza física ou lógica com valor numérico, dimensão SI e referência de incerteza."""

    value: NumericValue
    dimensions: DimensionVector = field(default_factory=DimensionVector)
    unit: str = "1"
    uncertainty_ref: str | None = None


@dataclass(frozen=True, slots=True)
class DocumentHeader:
    """Cabeçalho normativo do documento Reality IR v0."""

    document_id: str
    title: str
    created_at: str
    epistemic_state: RealityIrEpistemicState = RealityIrEpistemicState.UNASSESSED
    validation_state: ValidationState = ValidationState.NOT_VALIDATED
    source_digest: Digest | None = None


@dataclass(frozen=True, slots=True)
class SemanticContract:
    """Contrato semântico que governa o escopo e as invariantes do documento."""

    domain: str
    scope: str
    strict_additional_properties: bool = True
    belnap_four_valued: bool = True
    require_intervention_authorization: bool = True


@dataclass(frozen=True, slots=True)
class ProvenanceRecord:
    """Registro de proveniência e rastreabilidade do documento."""

    producer: str
    traceability_matrix_version: str = REALITY_IR_TRACEABILITY_MATRIX_VERSION
    input_digests: tuple[Digest, ...] = ()
    canonical_digest: Digest | None = None


@dataclass(frozen=True, slots=True)
class UncertaintySpec:
    """Especificação individual de incerteza referenciável por `uncertainty_ref`."""

    spec_id: str
    kind: UncertaintyKind
    description: str = ""
    parameters: ExtensionMap = field(default_factory=ExtensionMap)


@dataclass(frozen=True, slots=True)
class UncertaintyModel:
    """Modelo de incerteza do documento Reality IR v0."""

    profile: UncertaintyProfile = UncertaintyProfile.EXACT
    specs: tuple[UncertaintySpec, ...] = ()


@dataclass(frozen=True, slots=True)
class CollectionPresenceMap:
    """Mapa explícito de `CollectionPresence` para todas as 15 coleções."""

    domain_registry: CollectionPresence = CollectionPresence.ABSENT
    entities: CollectionPresence = CollectionPresence.ABSENT
    state_variables: CollectionPresence = CollectionPresence.ABSENT
    relations: CollectionPresence = CollectionPresence.ABSENT
    equations: CollectionPresence = CollectionPresence.ABSENT
    constraints: CollectionPresence = CollectionPresence.ABSENT
    causal_structure: CollectionPresence = CollectionPresence.ABSENT
    observations: CollectionPresence = CollectionPresence.ABSENT
    hypotheses: CollectionPresence = CollectionPresence.ABSENT
    assumptions: CollectionPresence = CollectionPresence.ABSENT
    inferences: CollectionPresence = CollectionPresence.ABSENT
    predictions: CollectionPresence = CollectionPresence.ABSENT
    interventions: CollectionPresence = CollectionPresence.ABSENT
    evidence: CollectionPresence = CollectionPresence.ABSENT
    validity_conditions: CollectionPresence = CollectionPresence.ABSENT


@dataclass(frozen=True, slots=True)
class RealityIRDocument:
    """Documento raiz normativo `arkhe.reality-ir` v0."""

    header: DocumentHeader
    semantic_contract: SemanticContract
    provenance: ProvenanceRecord
    format: str = REALITY_IR_FORMAT
    format_version: str = REALITY_IR_FORMAT_VERSION
    canonicalization_profile: str = RIR_C14N_2_PROFILE
    uncertainty_model: UncertaintyModel = field(default_factory=UncertaintyModel)
    extensions: ExtensionMap = field(default_factory=ExtensionMap)
    collection_presence: CollectionPresenceMap = field(default_factory=CollectionPresenceMap)
    domain_registry: tuple[dict[str, Any], ...] = ()
    entities: tuple[dict[str, Any], ...] = ()
    state_variables: tuple[dict[str, Any], ...] = ()
    relations: tuple[dict[str, Any], ...] = ()
    equations: tuple[dict[str, Any], ...] = ()
    constraints: tuple[dict[str, Any], ...] = ()
    causal_structure: tuple[dict[str, Any], ...] = ()
    observations: tuple[dict[str, Any], ...] = ()
    hypotheses: tuple[dict[str, Any], ...] = ()
    assumptions: tuple[dict[str, Any], ...] = ()
    inferences: tuple[dict[str, Any], ...] = ()
    predictions: tuple[dict[str, Any], ...] = ()
    interventions: tuple[dict[str, Any], ...] = ()
    evidence: tuple[dict[str, Any], ...] = ()
    validity_conditions: tuple[dict[str, Any], ...] = ()


@dataclass(frozen=True, slots=True)
class CanonicalizationResult:
    """Resultado determinístico da canonicalização `RIR-C14N-2`."""

    profile: str
    canonical_bytes: bytes
    digest: Digest


@dataclass(frozen=True, slots=True)
class ValidationReport:
    """Relatório estruturado produzido pela validação fail-closed."""

    valid: bool
    format: str
    format_version: str
    canonicalization_profile: str
    checked_collections: tuple[str, ...]
    digest: Digest


# ---------------------------------------------------------------------------
# Protocolos públicos
# ---------------------------------------------------------------------------


@runtime_checkable
class RealityIrCanonicalizer(Protocol):
    """Protocolo para canonicalizadores determinísticos do Reality IR v0."""

    def canonicalize(
        self,
        document: RealityIRDocument | Mapping[str, Any],
    ) -> CanonicalizationResult:
        """Canonicaliza um documento em bytes UTF-8 determinísticos e computa seu `Digest`."""
        ...


@runtime_checkable
class RealityIrValidator(Protocol):
    """Protocolo para validadores semânticos e de esquema fail-closed."""

    def validate(
        self,
        payload_or_doc: RealityIRDocument | Mapping[str, Any],
    ) -> ValidationReport:
        """Valida um documento ou payload JSON em modo fail-closed."""
        ...


@runtime_checkable
class RealityIrContractExporter(Protocol):
    """Protocolo para exportação dos contratos JSON Schema draft 2020-12 e `proto3`."""

    def export_json_schema(self) -> dict[str, Any]:
        """Retorna o JSON Schema draft 2020-12 canônico do Reality IR v0."""
        ...

    def export_proto3(self) -> str:
        """Retorna a definição `proto3` canônica de `package arkhe.reality_ir.v0`."""
        ...


# ---------------------------------------------------------------------------
# Assinaturas públicas (implementadas no Commit 2)
# ---------------------------------------------------------------------------


def export_json_schema() -> dict[str, Any]:
    """Exporta o contrato JSON Schema draft 2020-12 canônico de `arkhe.reality-ir` v0."""
    raise NotImplementedError("Implementação pendente no commit de implementação.")


def export_proto3() -> str:
    """Exporta o contrato `proto3` canônico de `package arkhe.reality_ir.v0`."""
    raise NotImplementedError("Implementação pendente no commit de implementação.")


def compute_rir_c14n_2_digest(
    canonical_bytes: bytes,
    *,
    domain_separator: str = RIR_C14N_2_DOMAIN_SEPARATOR,
    algorithm: str = "sha256",
) -> Digest:
    """Calcula o `Digest` criptográfico com separador de domínio para bytes canônicos."""
    raise NotImplementedError("Implementação pendente no commit de implementação.")


def canonicalize_rir_c14n_2(
    document: RealityIRDocument | Mapping[str, Any],
) -> CanonicalizationResult:
    """Canonicaliza um documento Reality IR v0 segundo o perfil `RIR-C14N-2`."""
    raise NotImplementedError("Implementação pendente no commit de implementação.")


def validate_reality_ir_v0(
    payload_or_doc: RealityIRDocument | Mapping[str, Any],
) -> ValidationReport:
    """Valida um documento ou dicionário Reality IR v0 em modo fail-closed."""
    raise NotImplementedError("Implementação pendente no commit de implementação.")


def document_to_dict(document: RealityIRDocument) -> dict[str, Any]:
    """Serializa um `RealityIRDocument` para um dicionário JSON-compatível."""
    raise NotImplementedError("Implementação pendente no commit de implementação.")


def document_from_dict(payload: Mapping[str, Any]) -> RealityIRDocument:
    """Desserializa e valida estruturalmente um payload JSON em `RealityIRDocument`."""
    raise NotImplementedError("Implementação pendente no commit de implementação.")


__all__ = [
    "REALITY_IR_COLLECTION_NAMES",
    "REALITY_IR_FORMAT",
    "REALITY_IR_FORMAT_VERSION",
    "REALITY_IR_JSON_SCHEMA_DRAFT",
    "REALITY_IR_PROTO_PACKAGE",
    "REALITY_IR_REQUIRED_TOP_LEVEL_FIELDS",
    "REALITY_IR_SCHEMA_ID",
    "REALITY_IR_TRACEABILITY_MATRIX_VERSION",
    "RIR_C14N_2_DOMAIN_SEPARATOR",
    "RIR_C14N_2_PROFILE",
    "CanonicalizationResult",
    "CollectionPresence",
    "CollectionPresenceMap",
    "Digest",
    "DimensionVector",
    "DocumentHeader",
    "EvidenceTruth",
    "ExtensionMap",
    "InterventionStatus",
    "JsonValue",
    "NumericKind",
    "NumericValue",
    "ProvenanceRecord",
    "Quantity",
    "RealityIRDocument",
    "RealityIrCanonicalizationError",
    "RealityIrCanonicalizer",
    "RealityIrContractExporter",
    "RealityIrEpistemicState",
    "RealityIrError",
    "RealityIrSchemaError",
    "RealityIrSemanticError",
    "RealityIrValidator",
    "SemanticContract",
    "UncertaintyKind",
    "UncertaintyModel",
    "UncertaintyProfile",
    "UncertaintySpec",
    "ValidationReport",
    "ValidationState",
    "canonicalize_rir_c14n_2",
    "compute_rir_c14n_2_digest",
    "document_from_dict",
    "document_to_dict",
    "export_json_schema",
    "export_proto3",
    "validate_reality_ir_v0",
]
