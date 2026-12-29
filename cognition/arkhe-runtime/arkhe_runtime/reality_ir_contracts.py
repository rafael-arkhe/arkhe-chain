"""Contratos canônicos mínimos da Reality IR (Slice Rank 2 — RC-M03 + RC-M06).

Este módulo define exclusivamente os contratos executáveis mínimos da
Reality Intermediate Representation (RC-M06) e do Epistemic Parser (RC-M03),
cobrindo os invariantes normativos:

- `RC-I03` (Separação de Validades e anti-*epistemic laundering*): separa os
  planos de validade de execução, matemática e empírica, e impede promoção
  silenciosa ou indevida de hipóteses/inferências/predições/desconhecidos para
  observações ou afirmações sustentadas;
- `RC-I06` (Preservação Semântica e Canonicalização JCS): delega integralmente
  a serialização canônica `UTF-8 -> NFC -> RFC 8785 JCS -> SHA-256` ao núcleo
  stdlib `f01_jcs_core.py`, sem duplicação de canonicalizador.

Escopo intencionalmente reduzido (Rank 2): `RC-M01`, `RC-M02`, `RC-M04` e
`RC-M05` ficam fora deste slice inicial.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any

from arkhe_runtime.f01_jcs_core import (
    F01JcsCanonicalizationError,
    jcs_canonical_bytes,
    normalize_utf8_nfc,
    sha256_jcs_canonical,
)

# =============================================================================
# Constantes Canônicas do Slice Mínimo Reality IR (RC-M03 + RC-M06)
# =============================================================================

REALITY_IR_SCHEMA_VERSION: str = "0.1.0-minimal"
REALITY_IR_CORE_DOMAIN: str = "RealityIR.Core"
REALITY_IR_CANONICALIZATION_PROFILE: str = "UTF-8->NFC->RFC8785-JCS->SHA-256"
REALITY_IR_SUPPORTED_INVARIANTS: tuple[str, ...] = ("RC-I03", "RC-I06")

FORBIDDEN_FREE_TRUTH_KEYS: frozenset[str] = frozenset(
    {"truth", "is_truth", "ground_truth_override"}
)

ALLOWED_PROVENANCE_KEYS: frozenset[str] = frozenset(
    {
        "origin_id",
        "source_kind",
        "acquisition_method",
        "actor_id",
        "parent_ids",
        "justification",
        "verifier_id",
        "independent_evidence_id",
    }
)

ALLOWED_VALIDATION_KEYS: frozenset[str] = frozenset(
    {
        "execution_validity",
        "mathematical_validity",
        "empirical_validity",
    }
)

ALLOWED_NODE_KEYS: frozenset[str] = frozenset(
    {
        "node_id",
        "category",
        "status",
        "scope",
        "payload",
        "provenance",
        "validation",
    }
)

ALLOWED_SEMANTIC_CONTRACT_KEYS: frozenset[str] = frozenset(
    {
        "contract_id",
        "canonicalization",
        "preserved_invariants",
        "equivalence_class",
        "allow_approximation",
    }
)

ALLOWED_DOCUMENT_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "model_id",
        "model_version",
        "domain",
        "scope",
        "nodes",
        "semantic_contract",
    }
)


# =============================================================================
# Exceções Tipadas Fail-Closed
# =============================================================================


class RealityIRError(ValueError):
    """Erro determinístico fail-closed para violações de contrato da Reality IR."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "reality_ir_contract_violation",
        invariant: str = "RC-I03",
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.invariant = invariant


class EpistemicLaunderingError(RealityIRError):
    """Violação de `RC-I03`: tentativa de *epistemic laundering* ou mistura de validades."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "epistemic_laundering_blocked",
        invariant: str = "RC-I03",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class RealityIRCanonicalizationError(RealityIRError):
    """Violação de `RC-I06`: falha na canonicalização ou desserialização estrita JCS."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "reality_ir_canonicalization_error",
        invariant: str = "RC-I06",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


class SemanticPreservationError(RealityIRError):
    """Violação de `RC-I06`: transformação divergente ou aproximação não declarada."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "semantic_preservation_violation",
        invariant: str = "RC-I06",
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)


# =============================================================================
# Enums Fechados (`RC-M03` e `RC-M06`)
# =============================================================================


class EpistemicCategory(str, Enum):
    """Categorias epistemológicas obrigatórias especificadas em `RC-M03`."""

    OBSERVATION = "OBSERVATION"
    HYPOTHESIS = "HYPOTHESIS"
    ASSUMPTION = "ASSUMPTION"
    INFERENCE = "INFERENCE"
    PREDICTION = "PREDICTION"
    INTERVENTION = "INTERVENTION"
    EVIDENCE = "EVIDENCE"
    UNKNOWN = "UNKNOWN"


class EpistemicStatus(str, Enum):
    """Estados epistemológicos derivados (sem campo livre `truth=true`)."""

    UNASSESSED = "UNASSESSED"
    PROPOSED = "PROPOSED"
    SUPPORTED_WITHIN_SCOPE = "SUPPORTED_WITHIN_SCOPE"
    CONTRADICTED = "CONTRADICTED"
    INCONCLUSIVE = "INCONCLUSIVE"
    RESTRICTED = "RESTRICTED"
    RETIRED = "RETIRED"


class PlaneValidity(str, Enum):
    """Estado de validade para cada plano semântico independente (`RC-I03`)."""

    UNASSESSED = "UNASSESSED"
    VALID = "VALID"
    INVALID = "INVALID"
    INCONCLUSIVE = "INCONCLUSIVE"


class SourceKind(str, Enum):
    """Origem declarada de um registro epistemológico para bloqueio de lavagem sintética."""

    INSTRUMENT_MEASUREMENT = "INSTRUMENT_MEASUREMENT"
    HUMAN_ANNOTATION = "HUMAN_ANNOTATION"
    MODEL_GENERATOR = "MODEL_GENERATOR"
    HYPOTHESIS_GENERATOR = "HYPOTHESIS_GENERATOR"
    SIMULATION = "SIMULATION"
    INDEPENDENT_EVALUATOR = "INDEPENDENT_EVALUATOR"
    EXTERNAL_DOCUMENT = "EXTERNAL_DOCUMENT"
    UNKNOWN = "UNKNOWN"


SYNTHETIC_OR_GENERATOR_SOURCES: frozenset[SourceKind] = frozenset(
    {
        SourceKind.MODEL_GENERATOR,
        SourceKind.HYPOTHESIS_GENERATOR,
        SourceKind.SIMULATION,
        SourceKind.UNKNOWN,
    }
)

NON_OBSERVATIONAL_CATEGORIES: frozenset[EpistemicCategory] = frozenset(
    {
        EpistemicCategory.HYPOTHESIS,
        EpistemicCategory.ASSUMPTION,
        EpistemicCategory.INFERENCE,
        EpistemicCategory.PREDICTION,
        EpistemicCategory.INTERVENTION,
        EpistemicCategory.UNKNOWN,
    }
)


# =============================================================================
# Auxiliares de Normalização e Imutabilidade
# =============================================================================


def require_non_empty_nfc_str(
    value: Any,
    *,
    field_name: str,
    invariant: str = "RC-I06",
) -> str:
    """Valida string não vazia em UTF-8 estrito e retorna forma Unicode NFC."""
    if not isinstance(value, str):
        raise RealityIRError(
            f"Campo obrigatório '{field_name}' deve ser str, obtido {type(value).__name__}.",
            reason=f"invalid_{field_name}_type",
            invariant=invariant,
        )
    try:
        normalized = normalize_utf8_nfc(value)
    except F01JcsCanonicalizationError as exc:
        raise RealityIRCanonicalizationError(
            f"Campo '{field_name}' contém UTF-8 inválido: {exc}",
            reason=exc.reason,
            invariant="RC-I06",
        ) from exc
    if not normalized.strip():
        raise RealityIRError(
            f"Campo obrigatório '{field_name}' não pode ser vazio.",
            reason=f"empty_{field_name}",
            invariant=invariant,
        )
    return normalized


def freeze_json_value(value: Any, *, field_path: str = "payload") -> Any:
    """Valida, normaliza em NFC e congela recursivamente valores JSON-compatíveis."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        try:
            jcs_canonical_bytes(value)
        except F01JcsCanonicalizationError as exc:
            raise RealityIRCanonicalizationError(
                f"Valor numérico inválido em '{field_path}': {exc}",
                reason=exc.reason,
                invariant="RC-I06",
            ) from exc
        return value
    if isinstance(value, str):
        try:
            return normalize_utf8_nfc(value)
        except F01JcsCanonicalizationError as exc:
            raise RealityIRCanonicalizationError(
                f"String inválida em UTF-8 em '{field_path}': {exc}",
                reason=exc.reason,
                invariant="RC-I06",
            ) from exc
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return tuple(
            freeze_json_value(item, field_path=f"{field_path}[{idx}]")
            for idx, item in enumerate(value)
        )
    if isinstance(value, Mapping):
        normalized_map: dict[str, Any] = {}
        for raw_key, item_value in value.items():
            if not isinstance(raw_key, str):
                raise RealityIRCanonicalizationError(
                    f"Chave em '{field_path}' deve ser str, obtido {type(raw_key).__name__}.",
                    reason="invalid_payload_key_type",
                    invariant="RC-I06",
                )
            try:
                norm_key = normalize_utf8_nfc(raw_key)
            except F01JcsCanonicalizationError as exc:
                raise RealityIRCanonicalizationError(
                    f"Chave UTF-8 inválida em '{field_path}': {exc}",
                    reason=exc.reason,
                    invariant="RC-I06",
                ) from exc
            if norm_key in FORBIDDEN_FREE_TRUTH_KEYS:
                raise EpistemicLaunderingError(
                    f"Campo livre proibido '{norm_key}' em '{field_path}': "
                    "a Reality IR proíbe atribuição direta de verdade (`truth=true`).",
                    reason="forbidden_free_truth_field",
                    invariant="RC-I03",
                )
            if norm_key in normalized_map:
                raise RealityIRCanonicalizationError(
                    f"Colisão de chaves após normalização NFC em '{field_path}': {norm_key!r}.",
                    reason="jcs_nfc_key_collision",
                    invariant="RC-I06",
                )
            normalized_map[norm_key] = freeze_json_value(
                item_value,
                field_path=f"{field_path}.{norm_key}",
            )
        return MappingProxyType(normalized_map)
    raise RealityIRCanonicalizationError(
        f"Tipo não suportado em '{field_path}' para serialização JCS: {type(value).__name__}.",
        reason="unsupported_jcs_value_type",
        invariant="RC-I06",
    )


def thaw_json_value(value: Any) -> Any:
    """Converte estruturas congeladas (`MappingProxyType`/`tuple`) em dicts/lists puros para JCS."""
    if isinstance(value, Mapping):
        return {k: thaw_json_value(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [thaw_json_value(item) for item in value]
    return value


# =============================================================================
# Contratos Imutáveis da AST Mínima (RC-M03 + RC-M06)
# =============================================================================


@dataclass(frozen=True)
class ProvenanceRecord:
    """Proveniência mínima obrigatória de um nó epistemológico."""

    origin_id: str
    source_kind: SourceKind
    acquisition_method: str
    actor_id: str
    parent_ids: tuple[str, ...] = ()
    justification: str | None = None
    verifier_id: str | None = None
    independent_evidence_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "origin_id",
            require_non_empty_nfc_str(self.origin_id, field_name="origin_id", invariant="RC-I03"),
        )
        if not isinstance(self.source_kind, SourceKind):
            raise RealityIRError(
                f"source_kind deve ser SourceKind, obtido {type(self.source_kind).__name__}.",
                reason="invalid_source_kind",
                invariant="RC-I03",
            )
        object.__setattr__(
            self,
            "acquisition_method",
            require_non_empty_nfc_str(
                self.acquisition_method,
                field_name="acquisition_method",
                invariant="RC-I03",
            ),
        )
        object.__setattr__(
            self,
            "actor_id",
            require_non_empty_nfc_str(self.actor_id, field_name="actor_id", invariant="RC-I03"),
        )
        normalized_parents = tuple(
            require_non_empty_nfc_str(pid, field_name="parent_ids", invariant="RC-I03")
            for pid in self.parent_ids
        )
        object.__setattr__(self, "parent_ids", normalized_parents)
        if self.justification is not None:
            object.__setattr__(
                self,
                "justification",
                require_non_empty_nfc_str(
                    self.justification,
                    field_name="justification",
                    invariant="RC-I03",
                ),
            )
        if self.verifier_id is not None:
            object.__setattr__(
                self,
                "verifier_id",
                require_non_empty_nfc_str(
                    self.verifier_id,
                    field_name="verifier_id",
                    invariant="RC-I03",
                ),
            )
        if self.independent_evidence_id is not None:
            object.__setattr__(
                self,
                "independent_evidence_id",
                require_non_empty_nfc_str(
                    self.independent_evidence_id,
                    field_name="independent_evidence_id",
                    invariant="RC-I03",
                ),
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica pronta para serialização JCS."""
        return {
            "origin_id": self.origin_id,
            "source_kind": self.source_kind.value,
            "acquisition_method": self.acquisition_method,
            "actor_id": self.actor_id,
            "parent_ids": list(self.parent_ids),
            "justification": self.justification,
            "verifier_id": self.verifier_id,
            "independent_evidence_id": self.independent_evidence_id,
        }


@dataclass(frozen=True)
class ValidationSeparation:
    """Três planos de validade estritamente independentes (`RC-I03`).

    A validade em um plano (ex.: execução bem-sucedida ou consistência matemática)
    jamais implica validade em outro plano (ex.: validade empírica).
    """

    execution_validity: PlaneValidity = PlaneValidity.UNASSESSED
    mathematical_validity: PlaneValidity = PlaneValidity.UNASSESSED
    empirical_validity: PlaneValidity = PlaneValidity.UNASSESSED

    def __post_init__(self) -> None:
        for attr in ("execution_validity", "mathematical_validity", "empirical_validity"):
            val = getattr(self, attr)
            if not isinstance(val, PlaneValidity):
                raise RealityIRError(
                    f"Campo '{attr}' deve ser PlaneValidity, obtido {type(val).__name__}.",
                    reason=f"invalid_{attr}",
                    invariant="RC-I03",
                )

    def to_canonical_dict(self) -> dict[str, str]:
        """Retorna representação canônica dos três planos de validade."""
        return {
            "execution_validity": self.execution_validity.value,
            "mathematical_validity": self.mathematical_validity.value,
            "empirical_validity": self.empirical_validity.value,
        }


@dataclass(frozen=True)
class EpistemicNode:
    """Nó epistemológico tipado da Reality IR mínima (`RC-M03` + `RC-M06`)."""

    node_id: str
    category: EpistemicCategory
    status: EpistemicStatus
    scope: str
    payload: Mapping[str, Any]
    provenance: ProvenanceRecord
    validation: ValidationSeparation = field(default_factory=ValidationSeparation)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "node_id",
            require_non_empty_nfc_str(self.node_id, field_name="node_id", invariant="RC-I06"),
        )
        if not isinstance(self.category, EpistemicCategory):
            raise RealityIRError(
                f"category deve ser EpistemicCategory, obtido {type(self.category).__name__}.",
                reason="invalid_epistemic_category",
                invariant="RC-I03",
            )
        if not isinstance(self.status, EpistemicStatus):
            raise RealityIRError(
                f"status deve ser EpistemicStatus, obtido {type(self.status).__name__}.",
                reason="invalid_epistemic_status",
                invariant="RC-I03",
            )
        object.__setattr__(
            self,
            "scope",
            require_non_empty_nfc_str(self.scope, field_name="scope", invariant="RC-I03"),
        )
        if not isinstance(self.payload, Mapping):
            raise RealityIRCanonicalizationError(
                f"payload deve ser um mapeamento JSON, obtido {type(self.payload).__name__}.",
                reason="invalid_payload_type",
                invariant="RC-I06",
            )
        frozen_payload = freeze_json_value(self.payload, field_path="payload")
        object.__setattr__(self, "payload", frozen_payload)
        if not isinstance(self.provenance, ProvenanceRecord):
            raise RealityIRError(
                f"provenance deve ser ProvenanceRecord, obtido {type(self.provenance).__name__}.",
                reason="invalid_provenance_type",
                invariant="RC-I03",
            )
        if not isinstance(self.validation, ValidationSeparation):
            raise RealityIRError(
                f"validation deve ser ValidationSeparation, obtido {type(self.validation).__name__}.",
                reason="invalid_validation_type",
                invariant="RC-I03",
            )
        enforce_node_epistemic_invariants(self)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica pronta para JCS (`RC-I06`)."""
        return {
            "node_id": self.node_id,
            "category": self.category.value,
            "status": self.status.value,
            "scope": self.scope,
            "payload": thaw_json_value(self.payload),
            "provenance": self.provenance.to_canonical_dict(),
            "validation": self.validation.to_canonical_dict(),
        }


def enforce_node_epistemic_invariants(node: EpistemicNode) -> None:
    """Aplica regras *fail-closed* de `RC-I03` (anti-*epistemic laundering* e validades separadas)."""
    prov = node.provenance
    val = node.validation

    # 1. Bloqueio de auto-aprovação: o ator gerador nunca pode atuar como verificador independente.
    if prov.verifier_id is not None and prov.verifier_id == prov.actor_id:
        raise EpistemicLaunderingError(
            f"Auto-aprovação bloqueada no nó '{node.node_id}': "
            f"actor_id '{prov.actor_id}' não pode coincidir com verifier_id.",
            reason="self_approval_blocked",
            invariant="RC-I03",
        )

    # 2. Bloqueio de dados sintéticos ou gerados por modelo rotulados como OBSERVATION.
    if (
        node.category is EpistemicCategory.OBSERVATION
        and prov.source_kind in SYNTHETIC_OR_GENERATOR_SOURCES
    ):
        raise EpistemicLaunderingError(
            f"Epistemic laundering bloqueado no nó '{node.node_id}': "
            f"origem '{prov.source_kind.value}' não pode ser rotulada como OBSERVATION.",
            reason="synthetic_source_labeled_as_observation",
            invariant="RC-I03",
        )

    # 3. Inferência exige premissas explícitas (`parent_ids` não vazio).
    if node.category is EpistemicCategory.INFERENCE and not prov.parent_ids:
        raise EpistemicLaunderingError(
            f"Nó INFERENCE '{node.node_id}' exige ao menos uma premissa em provenance.parent_ids.",
            reason="inference_missing_premises",
            invariant="RC-I03",
        )

    # 4. Separação de validades (`RC-I03`): SUPPORTED_WITHIN_SCOPE exige validade empírica
    # independente; validade de execução ou matemática sozinhas não promovem status empírico.
    if node.status is EpistemicStatus.SUPPORTED_WITHIN_SCOPE:
        if val.empirical_validity is not PlaneValidity.VALID:
            raise EpistemicLaunderingError(
                f"Promoção indevida para SUPPORTED_WITHIN_SCOPE no nó '{node.node_id}': "
                f"empirical_validity={val.empirical_validity.value} "
                f"(execution={val.execution_validity.value}, "
                f"mathematical={val.mathematical_validity.value}). "
                "Validade de execução ou matemática não implica validade empírica (RC-I03).",
                reason="validation_plane_conflation",
                invariant="RC-I03",
            )
        if prov.verifier_id is None or prov.independent_evidence_id is None:
            raise EpistemicLaunderingError(
                f"Status SUPPORTED_WITHIN_SCOPE no nó '{node.node_id}' exige "
                "verifier_id e independent_evidence_id independentes.",
                reason="missing_independent_empirical_verification",
                invariant="RC-I03",
            )


@dataclass(frozen=True)
class SemanticContract:
    """Contrato semântico explícito anexado a um documento Reality IR (`RC-I06`)."""

    contract_id: str
    canonicalization: str = REALITY_IR_CANONICALIZATION_PROFILE
    preserved_invariants: tuple[str, ...] = REALITY_IR_SUPPORTED_INVARIANTS
    equivalence_class: str = "CANONICAL_AST_EXACT"
    allow_approximation: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "contract_id",
            require_non_empty_nfc_str(
                self.contract_id,
                field_name="contract_id",
                invariant="RC-I06",
            ),
        )
        canonicalization = require_non_empty_nfc_str(
            self.canonicalization,
            field_name="canonicalization",
            invariant="RC-I06",
        )
        if canonicalization != REALITY_IR_CANONICALIZATION_PROFILE:
            raise SemanticPreservationError(
                f"Perfil de canonicalização não suportado: {canonicalization!r}. "
                f"Esperado: {REALITY_IR_CANONICALIZATION_PROFILE!r}.",
                reason="unsupported_canonicalization_profile",
                invariant="RC-I06",
            )
        object.__setattr__(self, "canonicalization", canonicalization)

        invariants = tuple(
            require_non_empty_nfc_str(inv, field_name="preserved_invariants", invariant="RC-I06")
            for inv in self.preserved_invariants
        )
        if not set(REALITY_IR_SUPPORTED_INVARIANTS).issubset(set(invariants)):
            raise SemanticPreservationError(
                "SemanticContract deve preservar obrigatoriamente RC-I03 e RC-I06.",
                reason="missing_required_preserved_invariants",
                invariant="RC-I06",
            )
        object.__setattr__(self, "preserved_invariants", invariants)

        object.__setattr__(
            self,
            "equivalence_class",
            require_non_empty_nfc_str(
                self.equivalence_class,
                field_name="equivalence_class",
                invariant="RC-I06",
            ),
        )
        if not isinstance(self.allow_approximation, bool):
            raise SemanticPreservationError(
                "allow_approximation deve ser bool.",
                reason="invalid_allow_approximation_type",
                invariant="RC-I06",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica do contrato semântico."""
        return {
            "contract_id": self.contract_id,
            "canonicalization": self.canonicalization,
            "preserved_invariants": list(self.preserved_invariants),
            "equivalence_class": self.equivalence_class,
            "allow_approximation": self.allow_approximation,
        }


@dataclass(frozen=True)
class TransformationContract:
    """Declaração explícita de transformação sobre um documento Reality IR (`RC-I06`)."""

    transformation_id: str
    declared_equivalence_class: str = "CANONICAL_AST_EXACT"
    allows_approximation: bool = False
    justification: str = "canonical_roundtrip"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "transformation_id",
            require_non_empty_nfc_str(
                self.transformation_id,
                field_name="transformation_id",
                invariant="RC-I06",
            ),
        )
        object.__setattr__(
            self,
            "declared_equivalence_class",
            require_non_empty_nfc_str(
                self.declared_equivalence_class,
                field_name="declared_equivalence_class",
                invariant="RC-I06",
            ),
        )
        if not isinstance(self.allows_approximation, bool):
            raise SemanticPreservationError(
                "allows_approximation deve ser bool.",
                reason="invalid_allows_approximation_type",
                invariant="RC-I06",
            )
        object.__setattr__(
            self,
            "justification",
            require_non_empty_nfc_str(
                self.justification,
                field_name="justification",
                invariant="RC-I06",
            ),
        )


@dataclass(frozen=True)
class RealityIRDocument:
    """Documento mínimo da Reality IR (`RC-M06`) com canonicalização JCS (`RC-I06`)."""

    model_id: str
    model_version: str
    scope: str
    nodes: tuple[EpistemicNode, ...]
    semantic_contract: SemanticContract
    schema_version: str = REALITY_IR_SCHEMA_VERSION
    domain: str = REALITY_IR_CORE_DOMAIN

    def __post_init__(self) -> None:
        schema_version = require_non_empty_nfc_str(
            self.schema_version,
            field_name="schema_version",
            invariant="RC-I06",
        )
        if schema_version != REALITY_IR_SCHEMA_VERSION:
            raise RealityIRCanonicalizationError(
                f"Versão de schema Reality IR incompatível: {schema_version!r}. "
                f"Esperado: {REALITY_IR_SCHEMA_VERSION!r}.",
                reason="incompatible_schema_version",
                invariant="RC-I06",
            )
        object.__setattr__(self, "schema_version", schema_version)
        object.__setattr__(
            self,
            "model_id",
            require_non_empty_nfc_str(self.model_id, field_name="model_id", invariant="RC-I06"),
        )
        object.__setattr__(
            self,
            "model_version",
            require_non_empty_nfc_str(
                self.model_version,
                field_name="model_version",
                invariant="RC-I06",
            ),
        )
        object.__setattr__(
            self,
            "domain",
            require_non_empty_nfc_str(self.domain, field_name="domain", invariant="RC-I06"),
        )
        object.__setattr__(
            self,
            "scope",
            require_non_empty_nfc_str(self.scope, field_name="scope", invariant="RC-I06"),
        )
        if not isinstance(self.nodes, tuple) or not self.nodes:
            raise RealityIRError(
                "RealityIRDocument exige uma tupla não vazia de EpistemicNode.",
                reason="empty_or_invalid_nodes",
                invariant="RC-I06",
            )
        seen_ids: set[str] = set()
        for node in self.nodes:
            if not isinstance(node, EpistemicNode):
                raise RealityIRError(
                    f"Elemento de nodes deve ser EpistemicNode, obtido {type(node).__name__}.",
                    reason="invalid_node_element",
                    invariant="RC-I06",
                )
            if node.node_id in seen_ids:
                raise RealityIRCanonicalizationError(
                    f"Identificador de nó duplicado em RealityIRDocument: {node.node_id!r}.",
                    reason="duplicate_node_id",
                    invariant="RC-I06",
                )
            seen_ids.add(node.node_id)
        if not isinstance(self.semantic_contract, SemanticContract):
            raise SemanticPreservationError(
                "semantic_contract deve ser SemanticContract.",
                reason="invalid_semantic_contract_type",
                invariant="RC-I06",
            )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna estrutura determinística pronta para `f01_jcs_core.jcs_canonical_bytes`."""
        return {
            "schema_version": self.schema_version,
            "model_id": self.model_id,
            "model_version": self.model_version,
            "domain": self.domain,
            "scope": self.scope,
            "nodes": [node.to_canonical_dict() for node in self.nodes],
            "semantic_contract": self.semantic_contract.to_canonical_dict(),
        }

    def canonical_bytes(self) -> bytes:
        """Serializa o documento em bytes canônicos RFC 8785 JCS via `f01_jcs_core.py`."""
        try:
            return jcs_canonical_bytes(self.to_canonical_dict())
        except F01JcsCanonicalizationError as exc:
            raise RealityIRCanonicalizationError(
                f"Falha ao canonicalizar RealityIRDocument via JCS: {exc}",
                reason=exc.reason,
                invariant="RC-I06",
            ) from exc

    def canonical_sha256(self) -> str:
        """Calcula o digest SHA-256 (64 hex minúsculos) sobre os bytes canônicos JCS."""
        try:
            return sha256_jcs_canonical(self.to_canonical_dict())
        except F01JcsCanonicalizationError as exc:
            raise RealityIRCanonicalizationError(
                f"Falha ao calcular SHA-256 canônico JCS de RealityIRDocument: {exc}",
                reason=exc.reason,
                invariant="RC-I06",
            ) from exc


__all__ = [
    "ALLOWED_DOCUMENT_KEYS",
    "ALLOWED_NODE_KEYS",
    "ALLOWED_PROVENANCE_KEYS",
    "ALLOWED_SEMANTIC_CONTRACT_KEYS",
    "ALLOWED_VALIDATION_KEYS",
    "FORBIDDEN_FREE_TRUTH_KEYS",
    "NON_OBSERVATIONAL_CATEGORIES",
    "REALITY_IR_CANONICALIZATION_PROFILE",
    "REALITY_IR_CORE_DOMAIN",
    "REALITY_IR_SCHEMA_VERSION",
    "REALITY_IR_SUPPORTED_INVARIANTS",
    "SYNTHETIC_OR_GENERATOR_SOURCES",
    "EpistemicCategory",
    "EpistemicLaunderingError",
    "EpistemicNode",
    "EpistemicStatus",
    "PlaneValidity",
    "ProvenanceRecord",
    "RealityIRCanonicalizationError",
    "RealityIRDocument",
    "RealityIRError",
    "SemanticContract",
    "SemanticPreservationError",
    "SourceKind",
    "TransformationContract",
    "ValidationSeparation",
    "enforce_node_epistemic_invariants",
    "freeze_json_value",
    "require_non_empty_nfc_str",
    "thaw_json_value",
]
