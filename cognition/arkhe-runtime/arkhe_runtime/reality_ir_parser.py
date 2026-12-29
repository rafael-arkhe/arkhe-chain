"""Parser epistemológico mínimo e canonicalizador JCS da Reality IR (`RC-M03` + `RC-M06`).

Implementa o slice mínimo executável cobrindo exclusivamente:
- `RC-I03`: bloqueio *fail-closed* contra *epistemic laundering* e confusão entre
  validade de execução, validade matemática e validade empírica;
- `RC-I06`: desserialização JSON estrita, canonicalização determinística via
  `f01_jcs_core.py` (`UTF-8 -> NFC -> RFC 8785 JCS -> SHA-256`) e verificação de
  preservação semântica de transformações.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from arkhe_runtime.f01_jcs_core import (
    F01JcsCanonicalizationError,
    normalize_utf8_nfc,
    strict_json_loads,
)
from arkhe_runtime.reality_ir_contracts import (
    ALLOWED_DOCUMENT_KEYS,
    ALLOWED_NODE_KEYS,
    ALLOWED_PROVENANCE_KEYS,
    ALLOWED_SEMANTIC_CONTRACT_KEYS,
    ALLOWED_VALIDATION_KEYS,
    FORBIDDEN_FREE_TRUTH_KEYS,
    NON_OBSERVATIONAL_CATEGORIES,
    REALITY_IR_CORE_DOMAIN,
    REALITY_IR_SCHEMA_VERSION,
    SYNTHETIC_OR_GENERATOR_SOURCES,
    EpistemicCategory,
    EpistemicLaunderingError,
    EpistemicNode,
    EpistemicStatus,
    PlaneValidity,
    ProvenanceRecord,
    RealityIRCanonicalizationError,
    RealityIRDocument,
    RealityIRError,
    SemanticContract,
    SemanticPreservationError,
    SourceKind,
    TransformationContract,
    ValidationSeparation,
    require_non_empty_nfc_str,
)


def _normalize_and_check_closed_keys(
    raw: Any,
    *,
    allowed_keys: frozenset[str],
    context_name: str,
    invariant: str = "RC-I06",
) -> dict[str, Any]:
    """Valida mapeamento sob esquema fechado, normalizando chaves em NFC e bloqueando `truth`."""
    if not isinstance(raw, Mapping):
        raise RealityIRCanonicalizationError(
            f"{context_name} deve ser um objeto JSON/Mapping, obtido {type(raw).__name__}.",
            reason=f"invalid_{context_name}_type",
            invariant=invariant,
        )
    normalized: dict[str, Any] = {}
    for raw_key, value in raw.items():
        if not isinstance(raw_key, str):
            raise RealityIRCanonicalizationError(
                f"Chave em {context_name} deve ser str, obtido {type(raw_key).__name__}.",
                reason="invalid_object_key_type",
                invariant="RC-I06",
            )
        try:
            key = normalize_utf8_nfc(raw_key)
        except F01JcsCanonicalizationError as exc:
            raise RealityIRCanonicalizationError(
                f"Chave UTF-8 inválida em {context_name}: {exc}",
                reason=exc.reason,
                invariant="RC-I06",
            ) from exc
        if key in FORBIDDEN_FREE_TRUTH_KEYS:
            raise EpistemicLaunderingError(
                f"Campo livre proibido '{key}' em {context_name}: "
                "a Reality IR proíbe atribuição direta de verdade (`truth=true`).",
                reason="forbidden_free_truth_field",
                invariant="RC-I03",
            )
        if key in normalized:
            raise RealityIRCanonicalizationError(
                f"Colisão de chaves após normalização NFC em {context_name}: {key!r}.",
                reason="jcs_nfc_key_collision",
                invariant="RC-I06",
            )
        if key not in allowed_keys:
            raise RealityIRCanonicalizationError(
                f"Campo desconhecido '{key}' em {context_name} rejeitado (esquema fechado).",
                reason="unknown_schema_field",
                invariant="RC-I06",
            )
        normalized[key] = value
    return normalized


def _parse_enum(
    enum_cls: type[Any],
    raw_value: Any,
    *,
    field_name: str,
    invariant: str,
) -> Any:
    """Converte string normalizada em NFC para membro de enum fechado, *fail-closed*."""
    if isinstance(raw_value, enum_cls):
        return raw_value
    text = require_non_empty_nfc_str(raw_value, field_name=field_name, invariant=invariant)
    try:
        return enum_cls(text)
    except ValueError as exc:
        raise RealityIRError(
            f"Valor inválido para '{field_name}': {text!r}.",
            reason=f"invalid_{field_name}",
            invariant=invariant,
        ) from exc


def parse_provenance(raw: Mapping[str, Any]) -> ProvenanceRecord:
    """Desserializa e valida `ProvenanceRecord` sob esquema fechado."""
    data = _normalize_and_check_closed_keys(
        raw,
        allowed_keys=ALLOWED_PROVENANCE_KEYS,
        context_name="provenance",
        invariant="RC-I03",
    )
    for required in ("origin_id", "source_kind", "acquisition_method", "actor_id"):
        if required not in data:
            raise RealityIRError(
                f"Campo obrigatório '{required}' ausente em provenance.",
                reason=f"missing_provenance_{required}",
                invariant="RC-I03",
            )
    raw_parents = data.get("parent_ids", ())
    if not isinstance(raw_parents, (list, tuple)):
        raise RealityIRError(
            "Campo 'parent_ids' em provenance deve ser lista ou tupla de strings.",
            reason="invalid_parent_ids_type",
            invariant="RC-I03",
        )
    return ProvenanceRecord(
        origin_id=data["origin_id"],
        source_kind=_parse_enum(
            SourceKind,
            data["source_kind"],
            field_name="source_kind",
            invariant="RC-I03",
        ),
        acquisition_method=data["acquisition_method"],
        actor_id=data["actor_id"],
        parent_ids=tuple(raw_parents),
        justification=data.get("justification"),
        verifier_id=data.get("verifier_id"),
        independent_evidence_id=data.get("independent_evidence_id"),
    )


def parse_validation_separation(raw: Mapping[str, Any]) -> ValidationSeparation:
    """Desserializa os três planos independentes de validade (`RC-I03`)."""
    data = _normalize_and_check_closed_keys(
        raw,
        allowed_keys=ALLOWED_VALIDATION_KEYS,
        context_name="validation",
        invariant="RC-I03",
    )
    return ValidationSeparation(
        execution_validity=_parse_enum(
            PlaneValidity,
            data.get("execution_validity", PlaneValidity.UNASSESSED.value),
            field_name="execution_validity",
            invariant="RC-I03",
        ),
        mathematical_validity=_parse_enum(
            PlaneValidity,
            data.get("mathematical_validity", PlaneValidity.UNASSESSED.value),
            field_name="mathematical_validity",
            invariant="RC-I03",
        ),
        empirical_validity=_parse_enum(
            PlaneValidity,
            data.get("empirical_validity", PlaneValidity.UNASSESSED.value),
            field_name="empirical_validity",
            invariant="RC-I03",
        ),
    )


def parse_epistemic_node(raw: Mapping[str, Any]) -> EpistemicNode:
    """Analisa um nó epistemológico (`RC-M03`) aplicando proteção `RC-I03` *fail-closed*."""
    data = _normalize_and_check_closed_keys(
        raw,
        allowed_keys=ALLOWED_NODE_KEYS,
        context_name="node",
        invariant="RC-I03",
    )
    for required in ("node_id", "category", "scope", "payload", "provenance"):
        if required not in data:
            raise RealityIRError(
                f"Campo obrigatório '{required}' ausente no nó epistemológico.",
                reason=f"missing_node_{required}",
                invariant="RC-I03",
            )
    category = _parse_enum(
        EpistemicCategory,
        data["category"],
        field_name="category",
        invariant="RC-I03",
    )
    status = _parse_enum(
        EpistemicStatus,
        data.get("status", EpistemicStatus.PROPOSED.value),
        field_name="status",
        invariant="RC-I03",
    )
    provenance = parse_provenance(data["provenance"])
    validation = (
        parse_validation_separation(data["validation"])
        if "validation" in data
        else ValidationSeparation()
    )
    return EpistemicNode(
        node_id=data["node_id"],
        category=category,
        status=status,
        scope=data["scope"],
        payload=data["payload"],
        provenance=provenance,
        validation=validation,
    )


def propose_epistemic_classification(
    *,
    node_id: str,
    proposed_category: EpistemicCategory,
    scope: str,
    payload: Mapping[str, Any],
    origin_id: str,
    source_kind: SourceKind,
    acquisition_method: str,
    actor_id: str,
    parent_ids: tuple[str, ...] = (),
    justification: str | None = None,
) -> EpistemicNode:
    """Cria uma classificação proposta pelo Epistemic Parser (`RC-M03`).

    Regras normativas:
    - Toda classificação automática entra como `EpistemicStatus.PROPOSED`, nunca
      como `SUPPORTED_WITHIN_SCOPE`;
    - Bloqueia promoção silenciosa de `SourceKind.UNKNOWN` ou fontes sintéticas/geradoras
      para `EpistemicCategory.OBSERVATION` (`RC-I03`);
    - Inicializa os três planos de validade independentes como `UNASSESSED`.
    """
    if not isinstance(proposed_category, EpistemicCategory):
        raise RealityIRError(
            "proposed_category deve ser EpistemicCategory.",
            reason="invalid_proposed_category",
            invariant="RC-I03",
        )
    if (
        proposed_category is EpistemicCategory.OBSERVATION
        and source_kind in SYNTHETIC_OR_GENERATOR_SOURCES
    ):
        raise EpistemicLaunderingError(
            f"Promoção silenciosa bloqueada no parser RC-M03 para '{node_id}': "
            f"origem '{source_kind.value}' não pode ser classificada como OBSERVATION.",
            reason="silent_promotion_to_observation_blocked",
            invariant="RC-I03",
        )
    provenance = ProvenanceRecord(
        origin_id=origin_id,
        source_kind=source_kind,
        acquisition_method=acquisition_method,
        actor_id=actor_id,
        parent_ids=parent_ids,
        justification=justification,
    )
    return EpistemicNode(
        node_id=node_id,
        category=proposed_category,
        status=EpistemicStatus.PROPOSED,
        scope=scope,
        payload=payload,
        provenance=provenance,
        validation=ValidationSeparation(),
    )


def transition_epistemic_category(
    node: EpistemicNode,
    target_category: EpistemicCategory,
    *,
    justification: str,
    actor_id: str,
    verifier_id: str | None = None,
    independent_evidence_id: str | None = None,
) -> EpistemicNode:
    """Executa transição explícita de categoria epistemológica sob `RC-I03`.

    Bloqueia *epistemic laundering*:
    - Nenhum registro não observacional (`UNKNOWN`, `HYPOTHESIS`, `ASSUMPTION`,
      `INFERENCE`, `PREDICTION`, `INTERVENTION`) pode ser promovido a `OBSERVATION`;
    - Transição para `EVIDENCE` exige `verifier_id` independente (distinto do ator
      de origem e do solicitante) e `independent_evidence_id`;
    - Transição sempre exige justificativa explícita e preserva histórico de
      contradição (`CONTRADICTED`) e linhagem em `parent_ids`.
    """
    if not isinstance(node, EpistemicNode):
        raise RealityIRError(
            "node deve ser EpistemicNode.",
            reason="invalid_node_type",
            invariant="RC-I03",
        )
    if not isinstance(target_category, EpistemicCategory):
        raise RealityIRError(
            "target_category deve ser EpistemicCategory.",
            reason="invalid_target_category",
            invariant="RC-I03",
        )
    clean_justification = require_non_empty_nfc_str(
        justification,
        field_name="justification",
        invariant="RC-I03",
    )
    clean_actor = require_non_empty_nfc_str(
        actor_id,
        field_name="actor_id",
        invariant="RC-I03",
    )

    if (
        node.category in NON_OBSERVATIONAL_CATEGORIES
        and target_category is EpistemicCategory.OBSERVATION
    ):
        raise EpistemicLaunderingError(
            f"Epistemic laundering bloqueado no nó '{node.node_id}': "
            f"categoria '{node.category.value}' não pode ser promovida a OBSERVATION.",
            reason="category_laundering_to_observation",
            invariant="RC-I03",
        )

    if (
        target_category is EpistemicCategory.EVIDENCE
        and node.category is not EpistemicCategory.EVIDENCE
    ):
        if verifier_id is None or independent_evidence_id is None:
            raise EpistemicLaunderingError(
                f"Promoção de '{node.category.value}' para EVIDENCE no nó '{node.node_id}' "
                "exige verifier_id e independent_evidence_id independentes.",
                reason="unverified_promotion_to_evidence",
                invariant="RC-I03",
            )
        if verifier_id in {clean_actor, node.provenance.actor_id}:
            raise EpistemicLaunderingError(
                f"Auto-aprovação bloqueada na transição do nó '{node.node_id}' para EVIDENCE.",
                reason="self_approval_blocked",
                invariant="RC-I03",
            )

    parent_ids = (
        node.provenance.parent_ids
        if node.node_id in node.provenance.parent_ids
        else (*node.provenance.parent_ids, node.node_id)
    )
    next_status = (
        EpistemicStatus.CONTRADICTED
        if node.status is EpistemicStatus.CONTRADICTED
        else EpistemicStatus.PROPOSED
    )
    updated_provenance = ProvenanceRecord(
        origin_id=node.provenance.origin_id,
        source_kind=node.provenance.source_kind,
        acquisition_method=node.provenance.acquisition_method,
        actor_id=clean_actor,
        parent_ids=parent_ids,
        justification=clean_justification,
        verifier_id=verifier_id,
        independent_evidence_id=independent_evidence_id,
    )
    return EpistemicNode(
        node_id=node.node_id,
        category=target_category,
        status=next_status,
        scope=node.scope,
        payload=node.payload,
        provenance=updated_provenance,
        validation=node.validation,
    )


def promote_epistemic_status(
    node: EpistemicNode,
    target_status: EpistemicStatus,
    *,
    validation: ValidationSeparation,
    verifier_id: str,
    justification: str,
    independent_evidence_id: str | None = None,
) -> EpistemicNode:
    """Atualiza o status epistemológico de um nó preservando `RC-I03`.

    Garante que validade de execução ou matemática nunca promovam um nó para
    `SUPPORTED_WITHIN_SCOPE` sem validade empírica independente (`empirical_validity=VALID`),
    bloqueia auto-aprovação e impede reversão silenciosa de `CONTRADICTED`.
    """
    if not isinstance(node, EpistemicNode):
        raise RealityIRError(
            "node deve ser EpistemicNode.",
            reason="invalid_node_type",
            invariant="RC-I03",
        )
    if not isinstance(target_status, EpistemicStatus):
        raise RealityIRError(
            "target_status deve ser EpistemicStatus.",
            reason="invalid_target_status",
            invariant="RC-I03",
        )
    if not isinstance(validation, ValidationSeparation):
        raise RealityIRError(
            "validation deve ser ValidationSeparation.",
            reason="invalid_validation_type",
            invariant="RC-I03",
        )
    clean_verifier = require_non_empty_nfc_str(
        verifier_id,
        field_name="verifier_id",
        invariant="RC-I03",
    )
    clean_justification = require_non_empty_nfc_str(
        justification,
        field_name="justification",
        invariant="RC-I03",
    )
    if clean_verifier == node.provenance.actor_id:
        raise EpistemicLaunderingError(
            f"Auto-aprovação bloqueada no nó '{node.node_id}': "
            f"verifier_id '{clean_verifier}' coincide com actor_id gerador.",
            reason="self_approval_blocked",
            invariant="RC-I03",
        )
    if (
        node.status is EpistemicStatus.CONTRADICTED
        and target_status is EpistemicStatus.SUPPORTED_WITHIN_SCOPE
    ):
        if (
            independent_evidence_id is None
            or independent_evidence_id == node.provenance.independent_evidence_id
        ):
            raise EpistemicLaunderingError(
                f"Nó CONTRADICTED '{node.node_id}' não pode ser convertido para "
                "SUPPORTED_WITHIN_SCOPE sem nova evidência independente documentada.",
                reason="contradicted_reversion_without_new_evidence",
                invariant="RC-I03",
            )

    updated_provenance = ProvenanceRecord(
        origin_id=node.provenance.origin_id,
        source_kind=node.provenance.source_kind,
        acquisition_method=node.provenance.acquisition_method,
        actor_id=node.provenance.actor_id,
        parent_ids=node.provenance.parent_ids,
        justification=clean_justification,
        verifier_id=clean_verifier,
        independent_evidence_id=independent_evidence_id,
    )
    return EpistemicNode(
        node_id=node.node_id,
        category=node.category,
        status=target_status,
        scope=node.scope,
        payload=node.payload,
        provenance=updated_provenance,
        validation=validation,
    )


def parse_semantic_contract(raw: Mapping[str, Any]) -> SemanticContract:
    """Desserializa e valida `SemanticContract` sob esquema fechado (`RC-I06`)."""
    data = _normalize_and_check_closed_keys(
        raw,
        allowed_keys=ALLOWED_SEMANTIC_CONTRACT_KEYS,
        context_name="semantic_contract",
        invariant="RC-I06",
    )
    if "contract_id" not in data:
        raise SemanticPreservationError(
            "Campo obrigatório 'contract_id' ausente em semantic_contract.",
            reason="missing_contract_id",
            invariant="RC-I06",
        )
    kwargs: dict[str, Any] = {"contract_id": data["contract_id"]}
    if "canonicalization" in data:
        kwargs["canonicalization"] = data["canonicalization"]
    if "preserved_invariants" in data:
        raw_invs = data["preserved_invariants"]
        if not isinstance(raw_invs, (list, tuple)):
            raise SemanticPreservationError(
                "preserved_invariants deve ser lista ou tupla de strings.",
                reason="invalid_preserved_invariants_type",
                invariant="RC-I06",
            )
        kwargs["preserved_invariants"] = tuple(raw_invs)
    if "equivalence_class" in data:
        kwargs["equivalence_class"] = data["equivalence_class"]
    if "allow_approximation" in data:
        kwargs["allow_approximation"] = data["allow_approximation"]
    return SemanticContract(**kwargs)


def parse_reality_ir_document(raw: Mapping[str, Any]) -> RealityIRDocument:
    """Analisa um documento completo da Reality IR mínima (`RC-M06`) sob esquema fechado."""
    data = _normalize_and_check_closed_keys(
        raw,
        allowed_keys=ALLOWED_DOCUMENT_KEYS,
        context_name="document",
        invariant="RC-I06",
    )
    for required in ("model_id", "model_version", "scope", "nodes", "semantic_contract"):
        if required not in data:
            raise RealityIRCanonicalizationError(
                f"Campo obrigatório '{required}' ausente em RealityIRDocument.",
                reason=f"missing_document_{required}",
                invariant="RC-I06",
            )
    raw_nodes = data["nodes"]
    if not isinstance(raw_nodes, (list, tuple)) or not raw_nodes:
        raise RealityIRCanonicalizationError(
            "Campo 'nodes' deve ser lista não vazia de nós epistemológicos.",
            reason="empty_or_invalid_nodes",
            invariant="RC-I06",
        )
    nodes = tuple(parse_epistemic_node(item) for item in raw_nodes)
    semantic_contract = parse_semantic_contract(data["semantic_contract"])
    return RealityIRDocument(
        schema_version=data.get("schema_version", REALITY_IR_SCHEMA_VERSION),
        model_id=data["model_id"],
        model_version=data["model_version"],
        domain=data.get("domain", REALITY_IR_CORE_DOMAIN),
        scope=data["scope"],
        nodes=nodes,
        semantic_contract=semantic_contract,
    )


def parse_reality_ir_json(raw_json: str) -> RealityIRDocument:
    """Desserializa JSON estrito via `f01_jcs_core.strict_json_loads` em `RealityIRDocument`."""
    try:
        parsed = strict_json_loads(raw_json)
    except F01JcsCanonicalizationError as exc:
        raise RealityIRCanonicalizationError(
            f"JSON rejeitado sob disciplina estrita F0.1 JCS (`RC-I06`): {exc}",
            reason=exc.reason,
            invariant="RC-I06",
        ) from exc
    return parse_reality_ir_document(parsed)


def canonicalize_reality_ir(document: RealityIRDocument) -> bytes:
    """Retorna bytes UTF-8 canônicos RFC 8785 JCS do documento Reality IR (`RC-I06`)."""
    if not isinstance(document, RealityIRDocument):
        raise RealityIRCanonicalizationError(
            f"Esperado RealityIRDocument, obtido {type(document).__name__}.",
            reason="invalid_document_type",
            invariant="RC-I06",
        )
    return document.canonical_bytes()


def reality_ir_digest(document: RealityIRDocument) -> str:
    """Retorna digest SHA-256 canônico JCS (64 hex minúsculos) do documento (`RC-I06`)."""
    if not isinstance(document, RealityIRDocument):
        raise RealityIRCanonicalizationError(
            f"Esperado RealityIRDocument, obtido {type(document).__name__}.",
            reason="invalid_document_type",
            invariant="RC-I06",
        )
    return document.canonical_sha256()


def verify_semantic_preservation(
    source: RealityIRDocument,
    target: RealityIRDocument,
    transformation: TransformationContract,
) -> str:
    """Verifica preservação semântica (`RC-I06`) entre `source` e `target`.

    Bloqueia *fail-closed*:
    - Aproximação não autorizada pelo `SemanticContract` de origem;
    - Divergência de classe de equivalência declarada;
    - Transformação divergente cujos bytes canônicos JCS ou digest SHA-256 difiram
      sob `CANONICAL_AST_EXACT`.

    Retorna o digest SHA-256 canônico verificado em caso de conformidade.
    """
    if not isinstance(source, RealityIRDocument) or not isinstance(target, RealityIRDocument):
        raise SemanticPreservationError(
            "source e target devem ser instâncias de RealityIRDocument.",
            reason="invalid_document_type",
            invariant="RC-I06",
        )
    if not isinstance(transformation, TransformationContract):
        raise SemanticPreservationError(
            "transformation deve ser instância de TransformationContract.",
            reason="invalid_transformation_contract",
            invariant="RC-I06",
        )
    if transformation.allows_approximation and not source.semantic_contract.allow_approximation:
        raise SemanticPreservationError(
            f"Transformação '{transformation.transformation_id}' solicita aproximação "
            "não autorizada pelo SemanticContract de origem (`RC-I06`).",
            reason="undeclared_or_unauthorized_approximation",
            invariant="RC-I06",
        )
    if transformation.declared_equivalence_class != source.semantic_contract.equivalence_class:
        raise SemanticPreservationError(
            f"Classe de equivalência incompatível na transformação "
            f"'{transformation.transformation_id}': "
            f"declarada={transformation.declared_equivalence_class!r} vs "
            f"contrato={source.semantic_contract.equivalence_class!r}.",
            reason="equivalence_class_mismatch",
            invariant="RC-I06",
        )
    source_bytes = canonicalize_reality_ir(source)
    target_bytes = canonicalize_reality_ir(target)
    source_digest = reality_ir_digest(source)
    target_digest = reality_ir_digest(target)

    if source_bytes != target_bytes or source_digest != target_digest:
        raise SemanticPreservationError(
            f"Transformação divergente bloqueada em '{transformation.transformation_id}': "
            f"digest origem={source_digest} != digest destino={target_digest} (`RC-I06`).",
            reason="divergent_transformation_blocked",
            invariant="RC-I06",
        )
    return source_digest


__all__ = [
    "canonicalize_reality_ir",
    "parse_epistemic_node",
    "parse_provenance",
    "parse_reality_ir_document",
    "parse_reality_ir_json",
    "parse_semantic_contract",
    "parse_validation_separation",
    "promote_epistemic_status",
    "propose_epistemic_classification",
    "reality_ir_digest",
    "transition_epistemic_category",
    "verify_semantic_preservation",
]
