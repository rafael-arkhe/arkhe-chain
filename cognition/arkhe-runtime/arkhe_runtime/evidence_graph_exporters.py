"""Contratos, exportadores e validadores determinísticos do Evidence Graph F0.4.

Define os protocolos canônicos `EvidenceGraphExporter` e `EvidenceGraphValidator`,
os tipos imutáveis do Evidence Graph F0.4 e os códigos de rejeição fail-closed
para os quatro formatos suportados:

- `.og` (ObjectGraph sobre Markdown com integridade referencial e round-trip);
- `.graphml` (XML determinístico fail-closed anti-XXE);
- `.dot` (Graphviz determinístico com escape seguro);
- `.gai` (envelope JSON canônico de round-trip completo vinculado ao digest F0.4).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import unicodedata
import xml.etree.ElementTree as ET
import xml.parsers.expat as xml_expat
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable
from xml.sax.saxutils import escape as xml_escape
from xml.sax.saxutils import quoteattr as xml_quoteattr

EVIDENCE_GRAPH_F04_SCHEMA_VERSION = "arkhe.f0_4.evidence-graph.v1"
EVIDENCE_GRAPH_EXPORTERS_SCHEMA_VERSION = "arkhe.f0_4.evidence-graph-exporters.v1"
EVIDENCE_GRAPH_DIGEST_DOMAIN = "ARKHE:F0.4:EVIDENCE-GRAPH:v1"

GAI_FORMAT_VERSION = "arkhe.gai.v1"
OG_FORMAT_VERSION = "arkhe.og.v1"
GRAPHML_NAMESPACE = "http://graphml.graphdrawing.org/xmlns"
MAX_EXPORT_PAYLOAD_BYTES = 16 * 1024 * 1024

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_GAI_ENVELOPE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"format", "graph", "graph_digest", "schema_version"}
)
_EVIDENCE_GRAPH_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "dependency_root_digest",
        "edges",
        "graph_id",
        "metadata",
        "nodes",
        "schema_version",
    }
)
_EVIDENCE_NODE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "attributes",
        "digest_sha256",
        "epistemic_state",
        "kind",
        "label",
        "node_id",
    }
)
_EVIDENCE_EDGE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"attributes", "edge_id", "relation", "source_id", "target_id"}
)


class EvidenceGraphFormat(str, Enum):
    """Os quatro formatos canônicos de exportação e validação do Evidence Graph F0.4."""

    OG = "og"
    GRAPHML = "graphml"
    DOT = "dot"
    GAI = "gai"

    @property
    def extension(self) -> str:
        """Retorna a extensão canônica com ponto (ex.: `.og`, `.graphml`, `.dot`, `.gai`)."""
        return f".{self.value}"

    @classmethod
    def coerce(cls, value: EvidenceGraphFormat | str) -> EvidenceGraphFormat:
        """Converte nome ou extensão de formato de forma fail-closed."""
        if isinstance(value, cls):
            return value
        if not isinstance(value, str) or not value.strip():
            raise EvidenceGraphExportError(
                "Formato de exportação deve ser string não vazia ou EvidenceGraphFormat.",
                code=EvidenceGraphRejectionCode.UNSUPPORTED_FORMAT,
            )
        normalized = value.strip().lower().lstrip(".")
        try:
            return cls(normalized)
        except ValueError as exc:
            raise EvidenceGraphExportError(
                f"Formato de exportação não suportado: {value!r}.",
                code=EvidenceGraphRejectionCode.UNSUPPORTED_FORMAT,
            ) from exc


class EvidenceGraphRejectionCode(str, Enum):
    """Códigos canônicos de rejeição fail-closed para exportação e validação."""

    INVALID_SCHEMA_VERSION = "REJECTED_INVALID_SCHEMA_VERSION"
    INVALID_GRAPH_STRUCTURE = "REJECTED_INVALID_GRAPH_STRUCTURE"
    EMPTY_GRAPH_ID = "REJECTED_EMPTY_GRAPH_ID"
    INVALID_NODE_ID = "REJECTED_INVALID_NODE_ID"
    DUPLICATE_NODE_ID = "REJECTED_DUPLICATE_NODE_ID"
    INVALID_EDGE_ID = "REJECTED_INVALID_EDGE_ID"
    DUPLICATE_EDGE_ID = "REJECTED_DUPLICATE_EDGE_ID"
    BROKEN_EDGE_REFERENCE = "REJECTED_BROKEN_EDGE_REFERENCE"
    INVALID_DIGEST = "REJECTED_INVALID_DIGEST"
    DIGEST_MISMATCH = "REJECTED_DIGEST_MISMATCH"
    UNSUPPORTED_FORMAT = "REJECTED_UNSUPPORTED_FORMAT"
    PAYLOAD_TOO_LARGE = "REJECTED_PAYLOAD_TOO_LARGE"
    EMPTY_PAYLOAD = "REJECTED_EMPTY_PAYLOAD"
    XXE_DOCTYPE_FORBIDDEN = "REJECTED_XXE_DOCTYPE_FORBIDDEN"
    XXE_ENTITY_FORBIDDEN = "REJECTED_XXE_ENTITY_FORBIDDEN"
    MALFORMED_XML = "REJECTED_MALFORMED_XML"
    INVALID_GRAPHML_SCHEMA = "REJECTED_INVALID_GRAPHML_SCHEMA"
    MALFORMED_DOT = "REJECTED_MALFORMED_DOT"
    UNSAFE_DOT_ESCAPE = "REJECTED_UNSAFE_DOT_ESCAPE"
    MALFORMED_OG_MARKDOWN = "REJECTED_MALFORMED_OG_MARKDOWN"
    MALFORMED_GAI_PAYLOAD = "REJECTED_MALFORMED_GAI_PAYLOAD"
    NON_CANONICAL_ORDERING = "REJECTED_NON_CANONICAL_ORDERING"
    METADATA_TYPE_INVALID = "REJECTED_METADATA_TYPE_INVALID"
    INVALID_UTF8_SURROGATE = "REJECTED_INVALID_UTF8_SURROGATE"
    NON_FINITE_NUMBER = "REJECTED_NON_FINITE_NUMBER"
    UNEXPECTED_FIELD = "REJECTED_UNEXPECTED_FIELD"


class EvidenceGraphExportError(ValueError):
    """Erro fail-closed lançado ao violar contratos do Evidence Graph F0.4."""

    def __init__(
        self,
        message: str,
        *,
        code: EvidenceGraphRejectionCode = EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.details = message


def _require_strict_utf8_nfc(value: str, *, field_name: str) -> str:
    """Valida UTF-8 estrito (bloqueando lone surrogates) e normaliza para Unicode NFC."""
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise EvidenceGraphExportError(
            f"invalid_utf8_surrogate: Campo '{field_name}' contém sequência UTF-8/surrogate inválida.",
            code=EvidenceGraphRejectionCode.INVALID_UTF8_SURROGATE,
        ) from exc
    return unicodedata.normalize("NFC", value)


def _reject_unexpected_fields(
    payload: Mapping[str, Any],
    *,
    allowed_fields: frozenset[str],
    context: str,
) -> None:
    """Aplica semântica fechada (F0.2) rejeitando campos desconhecidos em O(1) por chave."""
    for key in payload:
        if not isinstance(key, str) or key not in allowed_fields:
            raise EvidenceGraphExportError(
                f"unexpected_field: Campo desconhecido {key!r} em {context}.",
                code=EvidenceGraphRejectionCode.UNEXPECTED_FIELD,
            )


def _require_identifier(
    value: object,
    *,
    field_name: str,
    code: EvidenceGraphRejectionCode,
) -> str:
    """Exige identificador textual não vazio, UTF-8 estrito, NFC e livre de caracteres de controle."""
    if not isinstance(value, str):
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' deve ser string.",
            code=code,
        )
    normalized = _require_strict_utf8_nfc(value, field_name=field_name)
    stripped = normalized.strip()
    if not stripped or _CONTROL_CHAR_RE.search(stripped) or "\n" in stripped or "\r" in stripped:
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' inválido ou com caracteres de controle: {value!r}.",
            code=code,
        )
    return stripped


def _require_text(
    value: object,
    *,
    field_name: str,
    code: EvidenceGraphRejectionCode = EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
) -> str:
    """Exige string não vazia, UTF-8 estrito, NFC e sem byte NUL."""
    if not isinstance(value, str):
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' deve ser string não vazia sem byte NUL.",
            code=code,
        )
    normalized = _require_strict_utf8_nfc(value, field_name=field_name)
    if not normalized.strip() or "\x00" in normalized:
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' deve ser string não vazia sem byte NUL.",
            code=code,
        )
    return normalized


def _validate_optional_sha256(value: object, *, field_name: str) -> str | None:
    """Valida digest SHA-256 hexadecimal canônico (64 chars minúsculos) quando fornecido."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' deve ser digest SHA-256 hexadecimal ou None.",
            code=EvidenceGraphRejectionCode.INVALID_DIGEST,
        )
    normalized = value.strip().lower()
    if not _SHA256_HEX_RE.match(normalized):
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' não é um SHA-256 hexadecimal válido de 64 caracteres.",
            code=EvidenceGraphRejectionCode.INVALID_DIGEST,
        )
    return normalized


def _normalize_kv_pairs(
    raw: Mapping[str, str] | tuple[tuple[str, str], ...],
    *,
    field_name: str,
) -> tuple[tuple[str, str], ...]:
    """Normaliza pares chave-valor para tupla ordenada deterministicamente sem chaves duplicadas."""
    if isinstance(raw, Mapping):
        items = list(raw.items())
    elif isinstance(raw, tuple):
        items = list(raw)
    else:
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' deve ser Mapping ou tupla de pares (str, str).",
            code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
        )

    seen_nfc_keys: set[str] = set()
    seen: dict[str, str] = {}
    for entry in items:
        if not isinstance(entry, tuple) or len(entry) != 2:
            raise EvidenceGraphExportError(
                f"Entrada inválida em '{field_name}': esperado par (chave, valor).",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        k, v = entry
        if not isinstance(k, str) or not isinstance(v, str):
            raise EvidenceGraphExportError(
                f"Chaves e valores em '{field_name}' devem ser strings.",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        key = _require_identifier(
            k,
            field_name=f"{field_name}.key",
            code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
        )
        normalized_val = _require_strict_utf8_nfc(
            v,
            field_name=f"{field_name}[{key}]",
        )
        if "\x00" in normalized_val:
            raise EvidenceGraphExportError(
                f"Valor em '{field_name}[{key}]' contém byte NUL proibido.",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        if key in seen_nfc_keys:
            raise EvidenceGraphExportError(
                f"Chave duplicada pós-NFC '{key}' em '{field_name}'.",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        seen_nfc_keys.add(key)
        seen[key] = normalized_val
    return tuple(sorted(seen.items(), key=lambda pair: pair[0].encode("utf-16-be")))


@dataclass(frozen=True)
class EvidenceGraphNode:
    """Nó imutável do Evidence Graph F0.4."""

    node_id: str
    kind: str
    label: str
    digest_sha256: str | None = None
    epistemic_state: str | None = None
    attributes: tuple[tuple[str, str], ...] = ()

    def canonicalized(self) -> EvidenceGraphNode:
        """Valida e retorna representação canônica com atributos ordenados por chave."""
        node_id = _require_identifier(
            self.node_id,
            field_name="node_id",
            code=EvidenceGraphRejectionCode.INVALID_NODE_ID,
        )
        kind = _require_identifier(
            self.kind,
            field_name="kind",
            code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
        )
        label = _require_text(
            self.label,
            field_name="label",
            code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
        )
        digest_sha256 = _validate_optional_sha256(
            self.digest_sha256,
            field_name="digest_sha256",
        )
        epistemic_state: str | None = None
        if self.epistemic_state is not None:
            epistemic_state = _require_identifier(
                self.epistemic_state,
                field_name="epistemic_state",
                code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
            )
        attrs = _normalize_kv_pairs(self.attributes, field_name="node.attributes")
        return EvidenceGraphNode(
            node_id=node_id,
            kind=kind,
            label=label,
            digest_sha256=digest_sha256,
            epistemic_state=epistemic_state,
            attributes=attrs,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o nó em dicionário canônico com chaves ordenadas."""
        node = self.canonicalized()
        return {
            "attributes": dict(node.attributes),
            "digest_sha256": node.digest_sha256,
            "epistemic_state": node.epistemic_state,
            "kind": node.kind,
            "label": node.label,
            "node_id": node.node_id,
        }

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> EvidenceGraphNode:
        """Reconstrói e valida um `EvidenceGraphNode` a partir de um mapeamento."""
        if not isinstance(payload, Mapping):
            raise EvidenceGraphExportError(
                "Nó do Evidence Graph deve ser um mapeamento.",
                code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
            )
        _reject_unexpected_fields(
            payload,
            allowed_fields=_EVIDENCE_NODE_ALLOWED_KEYS,
            context="EvidenceGraphNode",
        )
        raw_attrs = payload.get("attributes", {})
        if not isinstance(raw_attrs, Mapping):
            raise EvidenceGraphExportError(
                "Campo 'attributes' do nó deve ser um mapeamento.",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        node = cls(
            node_id=payload.get("node_id"),  # type: ignore[arg-type]
            kind=payload.get("kind"),  # type: ignore[arg-type]
            label=payload.get("label"),  # type: ignore[arg-type]
            digest_sha256=payload.get("digest_sha256"),
            epistemic_state=payload.get("epistemic_state"),
            attributes=_normalize_kv_pairs(raw_attrs, field_name="node.attributes"),
        )
        return node.canonicalized()


@dataclass(frozen=True)
class EvidenceGraphEdge:
    """Aresta direcionada imutável do Evidence Graph F0.4."""

    edge_id: str
    source_id: str
    target_id: str
    relation: str
    attributes: tuple[tuple[str, str], ...] = ()

    def canonicalized(self) -> EvidenceGraphEdge:
        """Valida e retorna representação canônica com atributos ordenados por chave."""
        edge_id = _require_identifier(
            self.edge_id,
            field_name="edge_id",
            code=EvidenceGraphRejectionCode.INVALID_EDGE_ID,
        )
        source_id = _require_identifier(
            self.source_id,
            field_name="source_id",
            code=EvidenceGraphRejectionCode.INVALID_NODE_ID,
        )
        target_id = _require_identifier(
            self.target_id,
            field_name="target_id",
            code=EvidenceGraphRejectionCode.INVALID_NODE_ID,
        )
        relation = _require_identifier(
            self.relation,
            field_name="relation",
            code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
        )
        attrs = _normalize_kv_pairs(self.attributes, field_name="edge.attributes")
        return EvidenceGraphEdge(
            edge_id=edge_id,
            source_id=source_id,
            target_id=target_id,
            relation=relation,
            attributes=attrs,
        )

    def sort_key(self) -> tuple[str, str, str, str]:
        """Chave de ordenação determinística canônica para arestas."""
        return (self.edge_id, self.source_id, self.target_id, self.relation)

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa a aresta em dicionário canônico com chaves ordenadas."""
        edge = self.canonicalized()
        return {
            "attributes": dict(edge.attributes),
            "edge_id": edge.edge_id,
            "relation": edge.relation,
            "source_id": edge.source_id,
            "target_id": edge.target_id,
        }

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> EvidenceGraphEdge:
        """Reconstrói e valida uma `EvidenceGraphEdge` a partir de um mapeamento."""
        if not isinstance(payload, Mapping):
            raise EvidenceGraphExportError(
                "Aresta do Evidence Graph deve ser um mapeamento.",
                code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
            )
        _reject_unexpected_fields(
            payload,
            allowed_fields=_EVIDENCE_EDGE_ALLOWED_KEYS,
            context="EvidenceGraphEdge",
        )
        raw_attrs = payload.get("attributes", {})
        if not isinstance(raw_attrs, Mapping):
            raise EvidenceGraphExportError(
                "Campo 'attributes' da aresta deve ser um mapeamento.",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        edge = cls(
            edge_id=payload.get("edge_id"),  # type: ignore[arg-type]
            source_id=payload.get("source_id"),  # type: ignore[arg-type]
            target_id=payload.get("target_id"),  # type: ignore[arg-type]
            relation=payload.get("relation"),  # type: ignore[arg-type]
            attributes=_normalize_kv_pairs(raw_attrs, field_name="edge.attributes"),
        )
        return edge.canonicalized()


@dataclass(frozen=True)
class EvidenceGraphF04:
    """Snapshot canônico e determinístico do Evidence Graph F0.4."""

    graph_id: str
    nodes: tuple[EvidenceGraphNode, ...]
    edges: tuple[EvidenceGraphEdge, ...] = ()
    schema_version: str = EVIDENCE_GRAPH_F04_SCHEMA_VERSION
    dependency_root_digest: str | None = None
    metadata: tuple[tuple[str, str], ...] = ()

    def canonicalized(self) -> EvidenceGraphF04:
        """Valida integridade referencial, unicidade de IDs e ordena nós/arestas por ID canônico."""
        if self.schema_version != EVIDENCE_GRAPH_F04_SCHEMA_VERSION:
            raise EvidenceGraphExportError(
                f"schema_version inválido: {self.schema_version!r} "
                f"(esperado {EVIDENCE_GRAPH_F04_SCHEMA_VERSION!r}).",
                code=EvidenceGraphRejectionCode.INVALID_SCHEMA_VERSION,
            )
        graph_id = _require_identifier(
            self.graph_id,
            field_name="graph_id",
            code=EvidenceGraphRejectionCode.EMPTY_GRAPH_ID,
        )
        dep_digest = _validate_optional_sha256(
            self.dependency_root_digest,
            field_name="dependency_root_digest",
        )
        metadata = _normalize_kv_pairs(self.metadata, field_name="metadata")

        canonical_nodes: dict[str, EvidenceGraphNode] = {}
        for raw_node in self.nodes:
            if not isinstance(raw_node, EvidenceGraphNode):
                raise EvidenceGraphExportError(
                    "Todos os nós devem ser instâncias de EvidenceGraphNode.",
                    code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
                )
            node = raw_node.canonicalized()
            if node.node_id in canonical_nodes:
                raise EvidenceGraphExportError(
                    f"node_id duplicado no Evidence Graph: '{node.node_id}'.",
                    code=EvidenceGraphRejectionCode.DUPLICATE_NODE_ID,
                )
            canonical_nodes[node.node_id] = node

        canonical_edges: dict[str, EvidenceGraphEdge] = {}
        for raw_edge in self.edges:
            if not isinstance(raw_edge, EvidenceGraphEdge):
                raise EvidenceGraphExportError(
                    "Todas as arestas devem ser instâncias de EvidenceGraphEdge.",
                    code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
                )
            edge = raw_edge.canonicalized()
            if edge.edge_id in canonical_edges:
                raise EvidenceGraphExportError(
                    f"edge_id duplicado no Evidence Graph: '{edge.edge_id}'.",
                    code=EvidenceGraphRejectionCode.DUPLICATE_EDGE_ID,
                )
            if edge.source_id not in canonical_nodes or edge.target_id not in canonical_nodes:
                raise EvidenceGraphExportError(
                    f"Integridade referencial violada na aresta '{edge.edge_id}': "
                    f"source='{edge.source_id}', target='{edge.target_id}'.",
                    code=EvidenceGraphRejectionCode.BROKEN_EDGE_REFERENCE,
                )
            canonical_edges[edge.edge_id] = edge

        ordered_nodes = tuple(
            canonical_nodes[node_id] for node_id in sorted(canonical_nodes.keys())
        )
        ordered_edges = tuple(sorted(canonical_edges.values(), key=lambda edge: edge.sort_key()))
        return EvidenceGraphF04(
            graph_id=graph_id,
            nodes=ordered_nodes,
            edges=ordered_edges,
            schema_version=EVIDENCE_GRAPH_F04_SCHEMA_VERSION,
            dependency_root_digest=dep_digest,
            metadata=metadata,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Serializa o Evidence Graph F0.4 validado em dicionário canônico determinístico."""
        graph = self.canonicalized()
        return {
            "dependency_root_digest": graph.dependency_root_digest,
            "edges": [edge.to_canonical_dict() for edge in graph.edges],
            "graph_id": graph.graph_id,
            "metadata": dict(graph.metadata),
            "nodes": [node.to_canonical_dict() for node in graph.nodes],
            "schema_version": graph.schema_version,
        }

    def canonical_digest(self) -> str:
        """Retorna o digest SHA-256 canônico (UTF-8 -> NFC -> JCS) com separador de domínio F0.4."""
        canonical_json = _dumps_canonical_json(self.to_canonical_dict()).encode(
            "utf-8",
            errors="strict",
        )
        payload = EVIDENCE_GRAPH_DIGEST_DOMAIN.encode("utf-8") + b"\x00" + canonical_json
        return hashlib.sha256(payload).hexdigest()

    @classmethod
    def from_mapping(cls, payload: Mapping[str, Any]) -> EvidenceGraphF04:
        """Reconstrói e valida um `EvidenceGraphF04` a partir de um mapeamento serializado."""
        if not isinstance(payload, Mapping):
            raise EvidenceGraphExportError(
                "Evidence Graph serializado deve ser um mapeamento.",
                code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
            )
        _reject_unexpected_fields(
            payload,
            allowed_fields=_EVIDENCE_GRAPH_ALLOWED_KEYS,
            context="EvidenceGraphF04",
        )
        raw_nodes = payload.get("nodes")
        raw_edges = payload.get("edges", [])
        raw_metadata = payload.get("metadata", {})
        if not isinstance(raw_nodes, (list, tuple)) or not isinstance(raw_edges, (list, tuple)):
            raise EvidenceGraphExportError(
                "Campos 'nodes' e 'edges' devem ser sequências.",
                code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
            )
        if not isinstance(raw_metadata, Mapping):
            raise EvidenceGraphExportError(
                "Campo 'metadata' deve ser um mapeamento.",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        graph = cls(
            graph_id=payload.get("graph_id"),  # type: ignore[arg-type]
            nodes=tuple(EvidenceGraphNode.from_mapping(item) for item in raw_nodes),
            edges=tuple(EvidenceGraphEdge.from_mapping(item) for item in raw_edges),
            schema_version=str(payload.get("schema_version", "")),
            dependency_root_digest=payload.get("dependency_root_digest"),
            metadata=_normalize_kv_pairs(raw_metadata, field_name="metadata"),
        )
        return graph.canonicalized()


@dataclass(frozen=True)
class EvidenceGraphExportArtifact:
    """Artefato imutável produzido por um `EvidenceGraphExporter`."""

    format: EvidenceGraphFormat
    graph_id: str
    graph_digest: str
    payload: str
    payload_sha256: str
    node_count: int
    edge_count: int
    schema_version: str = EVIDENCE_GRAPH_EXPORTERS_SCHEMA_VERSION


@dataclass(frozen=True)
class EvidenceGraphValidationResult:
    """Veredito imutável fail-closed produzido por um `EvidenceGraphValidator`."""

    valid: bool
    format: EvidenceGraphFormat
    rejection_code: EvidenceGraphRejectionCode | None = None
    message: str = ""
    graph_id: str | None = None
    graph_digest: str | None = None
    node_count: int = 0
    edge_count: int = 0
    parsed_graph: EvidenceGraphF04 | None = None


@runtime_checkable
class EvidenceGraphExporter(Protocol):
    """Protocolo canônico de exportação determinística do Evidence Graph F0.4."""

    @property
    def format(self) -> EvidenceGraphFormat:
        """Formato alvo do exportador (`.og`, `.graphml`, `.dot` ou `.gai`)."""
        ...

    def export(self, graph: EvidenceGraphF04) -> EvidenceGraphExportArtifact:
        """Exporta o grafo validado de forma determinística byte-a-byte."""
        ...


@runtime_checkable
class EvidenceGraphValidator(Protocol):
    """Protocolo canônico de validação fail-closed de artefatos exportados."""

    @property
    def format(self) -> EvidenceGraphFormat:
        """Formato validado (`.og`, `.graphml`, `.dot` ou `.gai`)."""
        ...

    def validate(
        self,
        payload: str,
        *,
        expected_graph_digest: str | None = None,
    ) -> EvidenceGraphValidationResult:
        """Valida o payload em modo fail-closed sem lançar exceções para entradas malformadas."""
        ...


_XXE_DOCTYPE_RE = re.compile(r"<!\s*DOCTYPE\b", re.IGNORECASE)
_XXE_ENTITY_RE = re.compile(r"<!\s*ENTITY\b", re.IGNORECASE)
_DOT_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _check_payload_bounds(
    payload: object,
    fmt: EvidenceGraphFormat,
) -> EvidenceGraphValidationResult | None:
    """Valida tipo, não vacuidade e limite de tamanho do payload em modo fail-closed."""
    if not isinstance(payload, str) or not payload.strip():
        return EvidenceGraphValidationResult(
            valid=False,
            format=fmt,
            rejection_code=EvidenceGraphRejectionCode.EMPTY_PAYLOAD,
            message="Payload de exportação vazio ou inválido.",
        )
    try:
        encoded = payload.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return EvidenceGraphValidationResult(
            valid=False,
            format=fmt,
            rejection_code=EvidenceGraphRejectionCode.INVALID_UTF8_SURROGATE,
            message="invalid_utf8_surrogate: Payload contém sequência UTF-8/surrogate inválida.",
        )
    if len(encoded) > MAX_EXPORT_PAYLOAD_BYTES:
        return EvidenceGraphValidationResult(
            valid=False,
            format=fmt,
            rejection_code=EvidenceGraphRejectionCode.PAYLOAD_TOO_LARGE,
            message=f"Payload excede o limite de {MAX_EXPORT_PAYLOAD_BYTES} bytes.",
        )
    return None


def _build_export_artifact(
    fmt: EvidenceGraphFormat,
    graph: EvidenceGraphF04,
    payload: str,
) -> EvidenceGraphExportArtifact:
    """Empacota o artefato determinístico com digests do grafo e do payload."""
    canonical = graph.canonicalized()
    payload_bytes = payload.encode("utf-8")
    return EvidenceGraphExportArtifact(
        format=fmt,
        graph_id=canonical.graph_id,
        graph_digest=canonical.canonical_digest(),
        payload=payload,
        payload_sha256=hashlib.sha256(payload_bytes).hexdigest(),
        node_count=len(canonical.nodes),
        edge_count=len(canonical.edges),
    )


def _check_expected_digest(
    actual_digest: str | None,
    expected_graph_digest: str | None,
    fmt: EvidenceGraphFormat,
) -> EvidenceGraphValidationResult | None:
    """Compara digest esperado em tempo constante quando fornecido."""
    if expected_graph_digest is None:
        return None
    try:
        normalized_expected = _validate_optional_sha256(
            expected_graph_digest,
            field_name="expected_graph_digest",
        )
    except EvidenceGraphExportError as exc:
        return EvidenceGraphValidationResult(
            valid=False,
            format=fmt,
            rejection_code=exc.code,
            message=exc.details,
        )
    if (
        actual_digest is None
        or normalized_expected is None
        or not hmac.compare_digest(actual_digest, normalized_expected)
    ):
        return EvidenceGraphValidationResult(
            valid=False,
            format=fmt,
            rejection_code=EvidenceGraphRejectionCode.DIGEST_MISMATCH,
            message="Digest do Evidence Graph diverge do digest esperado.",
            graph_digest=actual_digest,
        )
    return None


def _reject_json_constant(token: str) -> Any:
    """Rejeita NaN, Infinity e -Infinity em JSON estrito."""
    raise EvidenceGraphExportError(
        f"Constante JSON não finita proibida: {token!r}.",
        code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
    )


def _parse_strict_finite_float(token: str) -> float:
    """Converte literal float JSON rejeitando overflow IEEE-754 (ex.: `1e309`, `-1e309`)."""
    value = float(token)
    if not math.isfinite(value):
        raise EvidenceGraphExportError(
            f"Valor numérico JSON não finito (overflow IEEE-754) proibido: {token!r}.",
            code=EvidenceGraphRejectionCode.NON_FINITE_NUMBER,
        )
    return value


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas (incluindo colisões pós-NFC) em objetos JSON em modo fail-closed."""
    seen_nfc: set[str] = set()
    result: dict[str, Any] = {}
    for key, value in pairs:
        nfc_key = _require_strict_utf8_nfc(key, field_name="json_key")
        if nfc_key in seen_nfc:
            raise EvidenceGraphExportError(
                f"Chave JSON duplicada (pós-NFC) proibida: {nfc_key!r}.",
                code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
            )
        seen_nfc.add(nfc_key)
        result[nfc_key] = value
    return result


def _normalize_strict_utf8_value(value: Any) -> Any:
    """Valida UTF-8 estrito (sem surrogates isolados) e normaliza strings decodificadas em NFC."""
    if isinstance(value, str):
        return _require_strict_utf8_nfc(value, field_name="json_string")
    if isinstance(value, list):
        return [_normalize_strict_utf8_value(item) for item in value]
    if isinstance(value, dict):
        return {key: _normalize_strict_utf8_value(item) for key, item in value.items()}
    return value


def _loads_strict_json(
    raw: str,
    *,
    error_code: EvidenceGraphRejectionCode,
) -> Any:
    """Decodifica JSON sob disciplina F0.1 na fronteira de entrada.

    Invariantes fail-closed aplicados na decodificação:
    - UTF-8 estrito (rejeita surrogates isolados literais ou escapados como `\\ud800`);
    - Números finitos IEEE-754 (rejeita `NaN`, `Infinity`, `-Infinity` e overflow como `1e309`/`-1e309`);
    - Normalização Unicode NFC de todas as chaves e valores string decodificados;
    - Rejeição de chaves duplicadas e colisões pós-NFC.
    """
    if not isinstance(raw, str):
        raise EvidenceGraphExportError(
            "Entrada JSON deve ser string.",
            code=error_code,
        )
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise EvidenceGraphExportError(
            "invalid_utf8_surrogate: Entrada JSON contém sequência UTF-8/surrogate inválida.",
            code=error_code,
        ) from exc
    try:
        parsed = json.loads(
            raw,
            parse_constant=_reject_json_constant,
            parse_float=_parse_strict_finite_float,
            object_pairs_hook=_reject_duplicate_json_keys,
        )
        return _normalize_strict_utf8_value(parsed)
    except EvidenceGraphExportError as exc:
        raise EvidenceGraphExportError(exc.details, code=error_code) from exc
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise EvidenceGraphExportError(
            f"JSON inválido: {exc}.",
            code=error_code,
        ) from exc


def _jcs_serialize_value(value: Any) -> str:
    """Serializa valor JSON segundo RFC 8785 (JCS) com validação UTF-8 estrita e normalização NFC."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EvidenceGraphExportError(
                f"Valor numérico não finito proibido em JCS: {value!r}.",
                code=EvidenceGraphRejectionCode.NON_FINITE_NUMBER,
            )
        if value == 0.0:
            return "0"
        return json.dumps(value, allow_nan=False)
    if isinstance(value, str):
        normalized = _require_strict_utf8_nfc(value, field_name="json_string")
        return json.dumps(normalized, ensure_ascii=False, allow_nan=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs_serialize_value(item) for item in value) + "]"
    if isinstance(value, Mapping):
        seen_nfc_keys: set[str] = set()
        entries: list[tuple[bytes, str, Any]] = []
        for raw_key, item_val in value.items():
            if not isinstance(raw_key, str):
                raise EvidenceGraphExportError(
                    f"Chave de objeto JSON deve ser string, recebido: {type(raw_key).__name__}.",
                    code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
                )
            nfc_key = _require_strict_utf8_nfc(raw_key, field_name="json_key")
            if nfc_key in seen_nfc_keys:
                raise EvidenceGraphExportError(
                    f"Colisão de chave pós-NFC proibida em JCS: {nfc_key!r}.",
                    code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
                )
            seen_nfc_keys.add(nfc_key)
            # RFC 8785 §3.2.3: ordenação lexicográfica por unidades de código UTF-16-BE.
            entries.append((nfc_key.encode("utf-16-be"), nfc_key, item_val))
        entries.sort(key=lambda entry: entry[0])
        serialized_pairs = [
            f"{json.dumps(k, ensure_ascii=False, allow_nan=False)}:{_jcs_serialize_value(v)}"
            for _, k, v in entries
        ]
        return "{" + ",".join(serialized_pairs) + "}"
    raise EvidenceGraphExportError(
        f"Tipo não suportado para serialização canônica JCS: {type(value).__name__}.",
        code=EvidenceGraphRejectionCode.INVALID_GRAPH_STRUCTURE,
    )


def _dumps_canonical_json(obj: Any) -> str:
    """Serializa objeto em JSON canônico JCS (RFC 8785) com UTF-8 estrito, NFC e allow_nan=False."""
    return _jcs_serialize_value(obj)


# ---------------------------------------------------------------------------
# 1. Formato `.gai` — Round-trip completo vinculado ao Evidence Graph F0.4
# ---------------------------------------------------------------------------


class GaiEvidenceExporter:
    """Exportador determinístico `.gai` com round-trip completo do Evidence Graph F0.4."""

    @property
    def format(self) -> EvidenceGraphFormat:
        return EvidenceGraphFormat.GAI

    def export(self, graph: EvidenceGraphF04) -> EvidenceGraphExportArtifact:
        """Exporta o Evidence Graph F0.4 como envelope `.gai` JSON canônico."""
        canonical = graph.canonicalized()
        digest = canonical.canonical_digest()
        envelope = {
            "format": GAI_FORMAT_VERSION,
            "graph": canonical.to_canonical_dict(),
            "graph_digest": digest,
            "schema_version": canonical.schema_version,
        }
        payload = _dumps_canonical_json(envelope) + "\n"
        return _build_export_artifact(self.format, canonical, payload)


class GaiEvidenceValidator:
    """Validador fail-closed `.gai` com reconstrução lossless e verificação de digest."""

    @property
    def format(self) -> EvidenceGraphFormat:
        return EvidenceGraphFormat.GAI

    def validate(
        self,
        payload: str,
        *,
        expected_graph_digest: str | None = None,
    ) -> EvidenceGraphValidationResult:
        """Valida envelope `.gai`, integridade referencial e digest SHA-256."""
        bounds_err = _check_payload_bounds(payload, self.format)
        if bounds_err is not None:
            return bounds_err

        try:
            decoded = _loads_strict_json(
                payload,
                error_code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
            )
            if not isinstance(decoded, dict):
                raise EvidenceGraphExportError(
                    "Envelope .gai deve ser um objeto JSON.",
                    code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
                )
            _reject_unexpected_fields(
                decoded,
                allowed_fields=_GAI_ENVELOPE_ALLOWED_KEYS,
                context="envelope .gai",
            )
            if decoded.get("format") != GAI_FORMAT_VERSION:
                raise EvidenceGraphExportError(
                    f"Versão de formato .gai inválida: {decoded.get('format')!r}.",
                    code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
                )
            if decoded.get("schema_version") != EVIDENCE_GRAPH_F04_SCHEMA_VERSION:
                raise EvidenceGraphExportError(
                    f"schema_version .gai inválido: {decoded.get('schema_version')!r}.",
                    code=EvidenceGraphRejectionCode.INVALID_SCHEMA_VERSION,
                )
            declared_digest = _validate_optional_sha256(
                decoded.get("graph_digest"),
                field_name="graph_digest",
            )
            if declared_digest is None:
                raise EvidenceGraphExportError(
                    "Campo 'graph_digest' obrigatório ausente no envelope .gai.",
                    code=EvidenceGraphRejectionCode.INVALID_DIGEST,
                )
            raw_graph = decoded.get("graph")
            if not isinstance(raw_graph, Mapping):
                raise EvidenceGraphExportError(
                    "Campo 'graph' ausente ou inválido no envelope .gai.",
                    code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
                )
            graph = EvidenceGraphF04.from_mapping(raw_graph)
            recomputed_digest = graph.canonical_digest()
            if not hmac.compare_digest(declared_digest, recomputed_digest):
                return EvidenceGraphValidationResult(
                    valid=False,
                    format=self.format,
                    rejection_code=EvidenceGraphRejectionCode.DIGEST_MISMATCH,
                    message=(
                        "Digest declarado no envelope .gai não confere com o digest "
                        "canônico recalculado do Evidence Graph F0.4."
                    ),
                    graph_id=graph.graph_id,
                    graph_digest=recomputed_digest,
                    node_count=len(graph.nodes),
                    edge_count=len(graph.edges),
                )
            expected_err = _check_expected_digest(
                recomputed_digest,
                expected_graph_digest,
                self.format,
            )
            if expected_err is not None:
                return expected_err
            return EvidenceGraphValidationResult(
                valid=True,
                format=self.format,
                message="Envelope .gai válido com integridade referencial e digest verificados.",
                graph_id=graph.graph_id,
                graph_digest=recomputed_digest,
                node_count=len(graph.nodes),
                edge_count=len(graph.edges),
                parsed_graph=graph,
            )
        except EvidenceGraphExportError as exc:
            return EvidenceGraphValidationResult(
                valid=False,
                format=self.format,
                rejection_code=exc.code,
                message=exc.details,
            )


# ---------------------------------------------------------------------------
# 2. Formato `.og` — ObjectGraph sobre Markdown
# ---------------------------------------------------------------------------


class ObjectGraphMarkdownExporter:
    """Exportador determinístico `.og` (ObjectGraph sobre Markdown) com round-trip completo."""

    @property
    def format(self) -> EvidenceGraphFormat:
        return EvidenceGraphFormat.OG

    def export(self, graph: EvidenceGraphF04) -> EvidenceGraphExportArtifact:
        """Exporta o Evidence Graph F0.4 como documento Markdown ObjectGraph determinístico."""
        canonical = graph.canonicalized()
        digest = canonical.canonical_digest()

        lines: list[str] = [
            f"# ObjectGraph: {canonical.graph_id}",
            "",
            f"- format: {_dumps_canonical_json(OG_FORMAT_VERSION)}",
            f"- schema_version: {_dumps_canonical_json(canonical.schema_version)}",
            f"- graph_id: {_dumps_canonical_json(canonical.graph_id)}",
            f"- graph_digest: {_dumps_canonical_json(digest)}",
            f"- dependency_root_digest: {_dumps_canonical_json(canonical.dependency_root_digest)}",
            "",
            "## Metadata",
        ]
        if canonical.metadata:
            for key, value in canonical.metadata:
                lines.append(f"- {key}: {_dumps_canonical_json(value)}")
        else:
            lines.append("_none_")

        lines.extend(["", "## Nodes"])
        if canonical.nodes:
            for node in canonical.nodes:
                lines.extend(
                    [
                        f"### node:{node.node_id}",
                        f"- kind: {_dumps_canonical_json(node.kind)}",
                        f"- label: {_dumps_canonical_json(node.label)}",
                        f"- digest_sha256: {_dumps_canonical_json(node.digest_sha256)}",
                        f"- epistemic_state: {_dumps_canonical_json(node.epistemic_state)}",
                        f"- attributes: {_dumps_canonical_json(dict(node.attributes))}",
                    ]
                )
        else:
            lines.append("_none_")

        lines.extend(["", "## Edges"])
        if canonical.edges:
            for edge in canonical.edges:
                lines.extend(
                    [
                        f"### edge:{edge.edge_id}",
                        f"- source_id: {_dumps_canonical_json(edge.source_id)}",
                        f"- target_id: {_dumps_canonical_json(edge.target_id)}",
                        f"- relation: {_dumps_canonical_json(edge.relation)}",
                        f"- attributes: {_dumps_canonical_json(dict(edge.attributes))}",
                    ]
                )
        else:
            lines.append("_none_")

        payload = "\n".join(lines) + "\n"
        return _build_export_artifact(self.format, canonical, payload)


class ObjectGraphMarkdownValidator:
    """Validador fail-closed `.og` com verificação de integridade referencial e round-trip."""

    @property
    def format(self) -> EvidenceGraphFormat:
        return EvidenceGraphFormat.OG

    def validate(
        self,
        payload: str,
        *,
        expected_graph_digest: str | None = None,
    ) -> EvidenceGraphValidationResult:
        """Valida documento `.og` Markdown, reconstruindo o grafo e checando integridade."""
        bounds_err = _check_payload_bounds(payload, self.format)
        if bounds_err is not None:
            return bounds_err

        try:
            graph, declared_digest = _parse_og_markdown(payload)
            recomputed_digest = graph.canonical_digest()
            if not hmac.compare_digest(declared_digest, recomputed_digest):
                return EvidenceGraphValidationResult(
                    valid=False,
                    format=self.format,
                    rejection_code=EvidenceGraphRejectionCode.DIGEST_MISMATCH,
                    message=(
                        "Digest declarado no documento .og diverge do digest "
                        "canônico recalculado do Evidence Graph F0.4."
                    ),
                    graph_id=graph.graph_id,
                    graph_digest=recomputed_digest,
                    node_count=len(graph.nodes),
                    edge_count=len(graph.edges),
                )
            expected_err = _check_expected_digest(
                recomputed_digest,
                expected_graph_digest,
                self.format,
            )
            if expected_err is not None:
                return expected_err
            return EvidenceGraphValidationResult(
                valid=True,
                format=self.format,
                message="Documento .og válido com integridade referencial e digest verificados.",
                graph_id=graph.graph_id,
                graph_digest=recomputed_digest,
                node_count=len(graph.nodes),
                edge_count=len(graph.edges),
                parsed_graph=graph,
            )
        except EvidenceGraphExportError as exc:
            return EvidenceGraphValidationResult(
                valid=False,
                format=self.format,
                rejection_code=exc.code,
                message=exc.details,
            )


def _parse_og_kv_line(line: str) -> tuple[str, Any]:
    """Extrai par `- key: <json>` de uma linha de lista Markdown `.og`."""
    if not line.startswith("- ") or ":" not in line[2:]:
        raise EvidenceGraphExportError(
            f"Linha Markdown .og malformada: {line!r}.",
            code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
        )
    key_part, raw_val = line[2:].split(":", 1)
    key = key_part.strip()
    if not key:
        raise EvidenceGraphExportError(
            f"Chave vazia em linha Markdown .og: {line!r}.",
            code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
        )
    value = _loads_strict_json(
        raw_val.strip(),
        error_code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
    )
    return key, value


def _parse_og_markdown(payload: str) -> tuple[EvidenceGraphF04, str]:
    """Analisa documento `.og` Markdown em modo estrito e retorna `(grafo, digest_declarado)`."""
    lines = payload.splitlines()
    if not lines or not lines[0].startswith("# ObjectGraph: "):
        raise EvidenceGraphExportError(
            "Cabeçalho '# ObjectGraph: <graph_id>' obrigatório ausente no documento .og.",
            code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
        )
    title_graph_id = lines[0][len("# ObjectGraph: ") :].strip()

    section = "header"
    header: dict[str, Any] = {}
    metadata: dict[str, str] = {}
    raw_nodes: list[dict[str, Any]] = []
    raw_edges: list[dict[str, Any]] = []
    current_item: dict[str, Any] | None = None
    seen_sections: set[str] = set()

    for line in lines[1:]:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped == "## Metadata":
            section = "metadata"
            seen_sections.add("metadata")
            current_item = None
            continue
        if stripped == "## Nodes":
            section = "nodes"
            seen_sections.add("nodes")
            current_item = None
            continue
        if stripped == "## Edges":
            section = "edges"
            seen_sections.add("edges")
            current_item = None
            continue
        if stripped == "_none_":
            if section not in {"metadata", "nodes", "edges"} or current_item is not None:
                raise EvidenceGraphExportError(
                    "Marcador '_none_' fora de seção vazia no documento .og.",
                    code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
                )
            continue

        if section == "header":
            key, val = _parse_og_kv_line(stripped)
            if key in header:
                raise EvidenceGraphExportError(
                    f"Campo de cabeçalho duplicado no documento .og: '{key}'.",
                    code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
                )
            header[key] = val
        elif section == "metadata":
            key, val = _parse_og_kv_line(stripped)
            if not isinstance(val, str):
                raise EvidenceGraphExportError(
                    f"Metadado '{key}' no documento .og deve ser string.",
                    code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
                )
            if key in metadata:
                raise EvidenceGraphExportError(
                    f"Chave de metadado duplicada no documento .og: '{key}'.",
                    code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
                )
            metadata[key] = val
        elif section == "nodes":
            if stripped.startswith("### node:"):
                node_id = stripped[len("### node:") :].strip()
                current_item = {"node_id": node_id}
                raw_nodes.append(current_item)
            elif current_item is not None:
                key, val = _parse_og_kv_line(stripped)
                if key in current_item:
                    raise EvidenceGraphExportError(
                        f"Campo duplicado '{key}' em nó .og.",
                        code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
                    )
                current_item[key] = val
            else:
                raise EvidenceGraphExportError(
                    f"Conteúdo inesperado na seção Nodes do documento .og: {stripped!r}.",
                    code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
                )
        elif section == "edges":
            if stripped.startswith("### edge:"):
                edge_id = stripped[len("### edge:") :].strip()
                current_item = {"edge_id": edge_id}
                raw_edges.append(current_item)
            elif current_item is not None:
                key, val = _parse_og_kv_line(stripped)
                if key in current_item:
                    raise EvidenceGraphExportError(
                        f"Campo duplicado '{key}' em aresta .og.",
                        code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
                    )
                current_item[key] = val
            else:
                raise EvidenceGraphExportError(
                    f"Conteúdo inesperado na seção Edges do documento .og: {stripped!r}.",
                    code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
                )

    if seen_sections != {"metadata", "nodes", "edges"}:
        raise EvidenceGraphExportError(
            "Documento .og deve conter exatamente as seções Metadata, Nodes e Edges.",
            code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
        )
    if header.get("format") != OG_FORMAT_VERSION:
        raise EvidenceGraphExportError(
            f"Versão de formato .og inválida: {header.get('format')!r}.",
            code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
        )
    if header.get("graph_id") != title_graph_id:
        raise EvidenceGraphExportError(
            "graph_id do cabeçalho .og diverge do título '# ObjectGraph:'.",
            code=EvidenceGraphRejectionCode.MALFORMED_OG_MARKDOWN,
        )
    declared_digest = _validate_optional_sha256(
        header.get("graph_digest"),
        field_name="graph_digest",
    )
    if declared_digest is None:
        raise EvidenceGraphExportError(
            "Campo 'graph_digest' obrigatório ausente no documento .og.",
            code=EvidenceGraphRejectionCode.INVALID_DIGEST,
        )

    graph = EvidenceGraphF04.from_mapping(
        {
            "dependency_root_digest": header.get("dependency_root_digest"),
            "edges": raw_edges,
            "graph_id": header.get("graph_id"),
            "metadata": metadata,
            "nodes": raw_nodes,
            "schema_version": header.get("schema_version"),
        }
    )
    return graph, declared_digest


# ---------------------------------------------------------------------------
# 3. Formato `.graphml` — XML determinístico fail-closed anti-XXE
# ---------------------------------------------------------------------------

_GRAPHML_KEYS: tuple[tuple[str, str, str, str], ...] = (
    ("g_schema_version", "graph", "schema_version", "string"),
    ("g_graph_digest", "graph", "graph_digest", "string"),
    ("g_dependency_root_digest", "graph", "dependency_root_digest", "string"),
    ("g_metadata", "graph", "metadata_json", "string"),
    ("n_kind", "node", "kind", "string"),
    ("n_label", "node", "label", "string"),
    ("n_digest_sha256", "node", "digest_sha256", "string"),
    ("n_epistemic_state", "node", "epistemic_state", "string"),
    ("n_attributes", "node", "attributes_json", "string"),
    ("e_relation", "edge", "relation", "string"),
    ("e_attributes", "edge", "attributes_json", "string"),
)


def _xml_data_line(indent: str, key: str, value: str) -> str:
    return f"{indent}<data key={xml_quoteattr(key)}>{xml_escape(value)}</data>"


class GraphMLExporter:
    """Exportador determinístico `.graphml` com ordenação canônica por ID."""

    @property
    def format(self) -> EvidenceGraphFormat:
        return EvidenceGraphFormat.GRAPHML

    def export(self, graph: EvidenceGraphF04) -> EvidenceGraphExportArtifact:
        """Exporta o Evidence Graph F0.4 em XML GraphML determinístico byte-a-byte."""
        canonical = graph.canonicalized()
        digest = canonical.canonical_digest()

        lines: list[str] = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            f"<graphml xmlns={xml_quoteattr(GRAPHML_NAMESPACE)}>",
        ]
        for key_id, scope, attr_name, attr_type in _GRAPHML_KEYS:
            lines.append(
                f"  <key id={xml_quoteattr(key_id)} for={xml_quoteattr(scope)} "
                f"attr.name={xml_quoteattr(attr_name)} attr.type={xml_quoteattr(attr_type)}/>"
            )

        lines.append(f'  <graph id={xml_quoteattr(canonical.graph_id)} edgedefault="directed">')
        lines.append(_xml_data_line("    ", "g_schema_version", canonical.schema_version))
        lines.append(_xml_data_line("    ", "g_graph_digest", digest))
        if canonical.dependency_root_digest is not None:
            lines.append(
                _xml_data_line(
                    "    ",
                    "g_dependency_root_digest",
                    canonical.dependency_root_digest,
                )
            )
        lines.append(
            _xml_data_line("    ", "g_metadata", _dumps_canonical_json(dict(canonical.metadata)))
        )

        for node in canonical.nodes:
            lines.append(f"    <node id={xml_quoteattr(node.node_id)}>")
            lines.append(_xml_data_line("      ", "n_kind", node.kind))
            lines.append(_xml_data_line("      ", "n_label", node.label))
            if node.digest_sha256 is not None:
                lines.append(_xml_data_line("      ", "n_digest_sha256", node.digest_sha256))
            if node.epistemic_state is not None:
                lines.append(_xml_data_line("      ", "n_epistemic_state", node.epistemic_state))
            lines.append(
                _xml_data_line(
                    "      ",
                    "n_attributes",
                    _dumps_canonical_json(dict(node.attributes)),
                )
            )
            lines.append("    </node>")

        for edge in canonical.edges:
            lines.append(
                f"    <edge id={xml_quoteattr(edge.edge_id)} "
                f"source={xml_quoteattr(edge.source_id)} "
                f"target={xml_quoteattr(edge.target_id)}>"
            )
            lines.append(_xml_data_line("      ", "e_relation", edge.relation))
            lines.append(
                _xml_data_line(
                    "      ",
                    "e_attributes",
                    _dumps_canonical_json(dict(edge.attributes)),
                )
            )
            lines.append("    </edge>")

        lines.extend(["  </graph>", "</graphml>"])
        payload = "\n".join(lines) + "\n"
        return _build_export_artifact(self.format, canonical, payload)


def _strip_xml_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def _parse_graphml_xml_fail_closed(payload: str) -> ET.Element:
    """Executa parse XML estrito rejeitando explicitamente `<!DOCTYPE` e `<!ENTITY` (anti-XXE)."""
    if "\x00" in payload:
        raise EvidenceGraphExportError(
            "Byte NUL proibido em payload .graphml.",
            code=EvidenceGraphRejectionCode.MALFORMED_XML,
        )
    if _XXE_ENTITY_RE.search(payload):
        raise EvidenceGraphExportError(
            "Declaração <!ENTITY proibida em .graphml (proteção fail-closed anti-XXE).",
            code=EvidenceGraphRejectionCode.XXE_ENTITY_FORBIDDEN,
        )
    if _XXE_DOCTYPE_RE.search(payload):
        raise EvidenceGraphExportError(
            "Declaração <!DOCTYPE proibida em .graphml (proteção fail-closed anti-XXE).",
            code=EvidenceGraphRejectionCode.XXE_DOCTYPE_FORBIDDEN,
        )

    expat = xml_expat.ParserCreate()

    def _forbid_doctype(*_args: Any) -> None:
        raise EvidenceGraphExportError(
            "Declaração DOCTYPE interceptada no parser XML (anti-XXE).",
            code=EvidenceGraphRejectionCode.XXE_DOCTYPE_FORBIDDEN,
        )

    def _forbid_entity(*_args: Any) -> None:
        raise EvidenceGraphExportError(
            "Declaração ENTITY interceptada no parser XML (anti-XXE).",
            code=EvidenceGraphRejectionCode.XXE_ENTITY_FORBIDDEN,
        )

    def _forbid_external_entity(*_args: Any) -> int:
        raise EvidenceGraphExportError(
            "Referência externa de entidade bloqueada no parser XML (anti-XXE).",
            code=EvidenceGraphRejectionCode.XXE_ENTITY_FORBIDDEN,
        )

    expat.StartDoctypeDeclHandler = _forbid_doctype
    expat.EntityDeclHandler = _forbid_entity
    expat.UnparsedEntityDeclHandler = _forbid_entity
    expat.ExternalEntityRefHandler = _forbid_external_entity

    try:
        expat.Parse(payload.encode("utf-8"), True)
        return ET.fromstring(payload)
    except EvidenceGraphExportError:
        raise
    except (xml_expat.ExpatError, ET.ParseError) as exc:
        raise EvidenceGraphExportError(
            f"XML .graphml malformado: {exc}.",
            code=EvidenceGraphRejectionCode.MALFORMED_XML,
        ) from exc


class GraphMLValidator:
    """Validador fail-closed `.graphml` com defesa anti-XXE e checagem referencial."""

    @property
    def format(self) -> EvidenceGraphFormat:
        return EvidenceGraphFormat.GRAPHML

    def validate(
        self,
        payload: str,
        *,
        expected_graph_digest: str | None = None,
    ) -> EvidenceGraphValidationResult:
        """Valida XML `.graphml`, bloqueia XXE e verifica integridade referencial e digest."""
        bounds_err = _check_payload_bounds(payload, self.format)
        if bounds_err is not None:
            return bounds_err

        try:
            root = _parse_graphml_xml_fail_closed(payload)
            if _strip_xml_ns(root.tag) != "graphml":
                raise EvidenceGraphExportError(
                    f"Elemento raiz .graphml inválido: {root.tag!r}.",
                    code=EvidenceGraphRejectionCode.INVALID_GRAPHML_SCHEMA,
                )

            graph_elems = [child for child in root if _strip_xml_ns(child.tag) == "graph"]
            if len(graph_elems) != 1:
                raise EvidenceGraphExportError(
                    "Documento .graphml deve conter exatamente um elemento <graph>.",
                    code=EvidenceGraphRejectionCode.INVALID_GRAPHML_SCHEMA,
                )
            graph_el = graph_elems[0]
            graph_id = _require_identifier(
                graph_el.attrib.get("id", ""),
                field_name="graph.id",
                code=EvidenceGraphRejectionCode.EMPTY_GRAPH_ID,
            )

            graph_data: dict[str, str] = {}
            raw_nodes: list[dict[str, Any]] = []
            raw_edges: list[dict[str, Any]] = []
            seen_node_ids: set[str] = set()
            seen_edge_ids: set[str] = set()

            for child in graph_el:
                tag = _strip_xml_ns(child.tag)
                if tag == "data":
                    key = child.attrib.get("key", "")
                    if key:
                        graph_data[key] = child.text or ""
                elif tag == "node":
                    node_id = _require_identifier(
                        child.attrib.get("id", ""),
                        field_name="node.id",
                        code=EvidenceGraphRejectionCode.INVALID_NODE_ID,
                    )
                    if node_id in seen_node_ids:
                        raise EvidenceGraphExportError(
                            f"node id duplicado em .graphml: '{node_id}'.",
                            code=EvidenceGraphRejectionCode.DUPLICATE_NODE_ID,
                        )
                    seen_node_ids.add(node_id)
                    node_data: dict[str, str] = {}
                    for d in child:
                        if _strip_xml_ns(d.tag) == "data":
                            dkey = d.attrib.get("key", "")
                            if dkey:
                                node_data[dkey] = d.text or ""
                    attrs_obj = _loads_strict_json(
                        node_data.get("n_attributes", "{}"),
                        error_code=EvidenceGraphRejectionCode.INVALID_GRAPHML_SCHEMA,
                    )
                    raw_nodes.append(
                        {
                            "attributes": attrs_obj,
                            "digest_sha256": node_data.get("n_digest_sha256") or None,
                            "epistemic_state": node_data.get("n_epistemic_state") or None,
                            "kind": node_data.get("n_kind", ""),
                            "label": node_data.get("n_label", ""),
                            "node_id": node_id,
                        }
                    )
                elif tag == "edge":
                    edge_id = _require_identifier(
                        child.attrib.get("id", ""),
                        field_name="edge.id",
                        code=EvidenceGraphRejectionCode.INVALID_EDGE_ID,
                    )
                    source_id = _require_identifier(
                        child.attrib.get("source", ""),
                        field_name="edge.source",
                        code=EvidenceGraphRejectionCode.INVALID_NODE_ID,
                    )
                    target_id = _require_identifier(
                        child.attrib.get("target", ""),
                        field_name="edge.target",
                        code=EvidenceGraphRejectionCode.INVALID_NODE_ID,
                    )
                    if edge_id in seen_edge_ids:
                        raise EvidenceGraphExportError(
                            f"edge id duplicado em .graphml: '{edge_id}'.",
                            code=EvidenceGraphRejectionCode.DUPLICATE_EDGE_ID,
                        )
                    seen_edge_ids.add(edge_id)
                    if source_id not in seen_node_ids or target_id not in seen_node_ids:
                        raise EvidenceGraphExportError(
                            f"Integridade referencial violada em aresta .graphml '{edge_id}': "
                            f"source='{source_id}', target='{target_id}'.",
                            code=EvidenceGraphRejectionCode.BROKEN_EDGE_REFERENCE,
                        )
                    edge_data: dict[str, str] = {}
                    for d in child:
                        if _strip_xml_ns(d.tag) == "data":
                            dkey = d.attrib.get("key", "")
                            if dkey:
                                edge_data[dkey] = d.text or ""
                    attrs_obj = _loads_strict_json(
                        edge_data.get("e_attributes", "{}"),
                        error_code=EvidenceGraphRejectionCode.INVALID_GRAPHML_SCHEMA,
                    )
                    raw_edges.append(
                        {
                            "attributes": attrs_obj,
                            "edge_id": edge_id,
                            "relation": edge_data.get("e_relation", ""),
                            "source_id": source_id,
                            "target_id": target_id,
                        }
                    )
                else:
                    raise EvidenceGraphExportError(
                        f"Elemento inesperado em <graph> .graphml: {child.tag!r}.",
                        code=EvidenceGraphRejectionCode.INVALID_GRAPHML_SCHEMA,
                    )

            metadata_obj = _loads_strict_json(
                graph_data.get("g_metadata", "{}"),
                error_code=EvidenceGraphRejectionCode.INVALID_GRAPHML_SCHEMA,
            )
            graph = EvidenceGraphF04.from_mapping(
                {
                    "dependency_root_digest": graph_data.get("g_dependency_root_digest") or None,
                    "edges": raw_edges,
                    "graph_id": graph_id,
                    "metadata": metadata_obj,
                    "nodes": raw_nodes,
                    "schema_version": graph_data.get("g_schema_version", ""),
                }
            )
            declared_digest = _validate_optional_sha256(
                graph_data.get("g_graph_digest"),
                field_name="g_graph_digest",
            )
            if declared_digest is None:
                raise EvidenceGraphExportError(
                    "Digest 'g_graph_digest' obrigatório ausente no documento .graphml.",
                    code=EvidenceGraphRejectionCode.INVALID_DIGEST,
                )
            recomputed_digest = graph.canonical_digest()
            if not hmac.compare_digest(declared_digest, recomputed_digest):
                return EvidenceGraphValidationResult(
                    valid=False,
                    format=self.format,
                    rejection_code=EvidenceGraphRejectionCode.DIGEST_MISMATCH,
                    message="Digest declarado em .graphml diverge do digest canônico recalculado.",
                    graph_id=graph.graph_id,
                    graph_digest=recomputed_digest,
                    node_count=len(graph.nodes),
                    edge_count=len(graph.edges),
                )
            expected_err = _check_expected_digest(
                recomputed_digest,
                expected_graph_digest,
                self.format,
            )
            if expected_err is not None:
                return expected_err
            return EvidenceGraphValidationResult(
                valid=True,
                format=self.format,
                message="Documento .graphml válido (anti-XXE, integridade referencial e digest OK).",
                graph_id=graph.graph_id,
                graph_digest=recomputed_digest,
                node_count=len(graph.nodes),
                edge_count=len(graph.edges),
                parsed_graph=graph,
            )
        except EvidenceGraphExportError as exc:
            return EvidenceGraphValidationResult(
                valid=False,
                format=self.format,
                rejection_code=exc.code,
                message=exc.details,
            )


# ---------------------------------------------------------------------------
# 4. Formato `.dot` — Graphviz determinístico com escape seguro
# ---------------------------------------------------------------------------


def _escape_dot_string(value: str) -> str:
    """Escapa string estritamente para literal entre aspas duplas em Graphviz DOT."""
    if "\x00" in value:
        raise EvidenceGraphExportError(
            "Byte NUL proibido em string Graphviz DOT.",
            code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
        )
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _format_dot_attr_key(key: str) -> str:
    """Formata chave de atributo DOT usando identificador seguro ou string escapada."""
    if _DOT_IDENT_RE.match(key):
        return key
    return _escape_dot_string(key)


def _format_dot_attr_list(attrs: dict[str, str]) -> str:
    parts = [f"{_format_dot_attr_key(k)}={_escape_dot_string(attrs[k])}" for k in sorted(attrs)]
    return "[" + ", ".join(parts) + "]"


class DotGraphExporter:
    """Exportador determinístico `.dot` (Graphviz) com escape estrito."""

    @property
    def format(self) -> EvidenceGraphFormat:
        return EvidenceGraphFormat.DOT

    def export(self, graph: EvidenceGraphF04) -> EvidenceGraphExportArtifact:
        """Exporta o Evidence Graph F0.4 em formato Graphviz DOT determinístico byte-a-byte."""
        canonical = graph.canonicalized()
        digest = canonical.canonical_digest()

        graph_attrs: dict[str, str] = {
            "arkhe_digest": digest,
            "arkhe_schema": canonical.schema_version,
        }
        if canonical.dependency_root_digest is not None:
            graph_attrs["dependency_root_digest"] = canonical.dependency_root_digest
        for key, value in canonical.metadata:
            graph_attrs[f"meta_{key}"] = value

        lines: list[str] = [
            f"digraph {_escape_dot_string(canonical.graph_id)} {{",
            f"  graph {_format_dot_attr_list(graph_attrs)};",
        ]

        for node in canonical.nodes:
            node_attrs: dict[str, str] = {
                "kind": node.kind,
                "label": node.label,
            }
            if node.digest_sha256 is not None:
                node_attrs["digest_sha256"] = node.digest_sha256
            if node.epistemic_state is not None:
                node_attrs["epistemic_state"] = node.epistemic_state
            for key, value in node.attributes:
                node_attrs[f"attr_{key}"] = value
            lines.append(
                f"  {_escape_dot_string(node.node_id)} {_format_dot_attr_list(node_attrs)};"
            )

        for edge in canonical.edges:
            edge_attrs: dict[str, str] = {
                "edge_id": edge.edge_id,
                "relation": edge.relation,
            }
            for key, value in edge.attributes:
                edge_attrs[f"attr_{key}"] = value
            lines.append(
                f"  {_escape_dot_string(edge.source_id)} -> {_escape_dot_string(edge.target_id)} "
                f"{_format_dot_attr_list(edge_attrs)};"
            )

        lines.append("}")
        payload = "\n".join(lines) + "\n"
        return _build_export_artifact(self.format, canonical, payload)


def _read_dot_quoted(text: str, start: int) -> tuple[str, int]:
    """Lê string entre aspas duplas em DOT validando sequências de escape."""
    if start >= len(text) or text[start] != '"':
        raise EvidenceGraphExportError(
            "Esperado literal DOT entre aspas duplas.",
            code=EvidenceGraphRejectionCode.MALFORMED_DOT,
        )
    idx = start + 1
    chars: list[str] = []
    while idx < len(text):
        ch = text[idx]
        if ch == "\x00":
            raise EvidenceGraphExportError(
                "Byte NUL proibido em literal DOT.",
                code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
            )
        if ch == "\\":
            if idx + 1 >= len(text):
                raise EvidenceGraphExportError(
                    "Escape truncado em literal DOT.",
                    code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
                )
            nxt = text[idx + 1]
            if nxt == "\\":
                chars.append("\\")
            elif nxt == '"':
                chars.append('"')
            elif nxt == "n":
                chars.append("\n")
            elif nxt == "r":
                chars.append("\r")
            elif nxt == "t":
                chars.append("\t")
            else:
                raise EvidenceGraphExportError(
                    f"Sequência de escape DOT não permitida: '\\{nxt}'.",
                    code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
                )
            idx += 2
            continue
        if ch == '"':
            return "".join(chars), idx + 1
        if ch in ("\n", "\r"):
            raise EvidenceGraphExportError(
                "Quebra de linha não escapada em literal DOT.",
                code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
            )
        chars.append(ch)
        idx += 1
    raise EvidenceGraphExportError(
        "Literal DOT sem fechamento de aspas duplas.",
        code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
    )


def _parse_dot_attr_block(text: str, start: int) -> tuple[dict[str, str], int]:
    """Analisa bloco de atributos `[k="v", ...]` em modo estrito."""
    idx = start
    while idx < len(text) and text[idx] == " ":
        idx += 1
    if idx >= len(text) or text[idx] != "[":
        raise EvidenceGraphExportError(
            "Esperado bloco de atributos DOT '['.",
            code=EvidenceGraphRejectionCode.MALFORMED_DOT,
        )
    idx += 1
    attrs: dict[str, str] = {}
    while idx < len(text):
        while idx < len(text) and text[idx] == " ":
            idx += 1
        if idx < len(text) and text[idx] == "]":
            return attrs, idx + 1
        if idx < len(text) and text[idx] == '"':
            key, idx = _read_dot_quoted(text, idx)
        else:
            key_start = idx
            while idx < len(text) and (text[idx].isalnum() or text[idx] == "_"):
                idx += 1
            key = text[key_start:idx]
            if not key or not _DOT_IDENT_RE.match(key):
                raise EvidenceGraphExportError(
                    f"Chave de atributo DOT inválida na posição {key_start}.",
                    code=EvidenceGraphRejectionCode.MALFORMED_DOT,
                )
        while idx < len(text) and text[idx] == " ":
            idx += 1
        if idx >= len(text) or text[idx] != "=":
            raise EvidenceGraphExportError(
                f"Esperado '=' após chave de atributo DOT '{key}'.",
                code=EvidenceGraphRejectionCode.MALFORMED_DOT,
            )
        idx += 1
        while idx < len(text) and text[idx] == " ":
            idx += 1
        if idx < len(text) and text[idx] == "<":
            raise EvidenceGraphExportError(
                "Rótulo HTML-like '<...>' não escapado proibido em DOT.",
                code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
            )
        val, idx = _read_dot_quoted(text, idx)
        if key in attrs:
            raise EvidenceGraphExportError(
                f"Atributo DOT duplicado: '{key}'.",
                code=EvidenceGraphRejectionCode.MALFORMED_DOT,
            )
        attrs[key] = val
        while idx < len(text) and text[idx] == " ":
            idx += 1
        if idx < len(text) and text[idx] == ",":
            idx += 1
            continue
        if idx < len(text) and text[idx] == "]":
            return attrs, idx + 1
        raise EvidenceGraphExportError(
            "Delimitador inválido em lista de atributos DOT.",
            code=EvidenceGraphRejectionCode.MALFORMED_DOT,
        )
    raise EvidenceGraphExportError(
        "Bloco de atributos DOT não fechado com ']'.",
        code=EvidenceGraphRejectionCode.MALFORMED_DOT,
    )


class DotGraphValidator:
    """Validador fail-closed `.dot` verificando escape seguro, estrutura e integridade."""

    @property
    def format(self) -> EvidenceGraphFormat:
        return EvidenceGraphFormat.DOT

    def validate(
        self,
        payload: str,
        *,
        expected_graph_digest: str | None = None,
    ) -> EvidenceGraphValidationResult:
        """Valida payload Graphviz `.dot` contra injeção de sintaxe e referências quebradas."""
        bounds_err = _check_payload_bounds(payload, self.format)
        if bounds_err is not None:
            return bounds_err
        if "\x00" in payload:
            return EvidenceGraphValidationResult(
                valid=False,
                format=self.format,
                rejection_code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
                message="Byte NUL proibido em payload .dot.",
            )

        try:
            lines = [line.strip() for line in payload.splitlines() if line.strip()]
            if len(lines) < 3:
                raise EvidenceGraphExportError(
                    "Documento .dot incompleto.",
                    code=EvidenceGraphRejectionCode.MALFORMED_DOT,
                )
            header = lines[0]
            if not header.startswith("digraph "):
                raise EvidenceGraphExportError(
                    "Documento .dot deve iniciar com 'digraph \"<graph_id>\" {'.",
                    code=EvidenceGraphRejectionCode.MALFORMED_DOT,
                )
            graph_id, after_id = _read_dot_quoted(header, len("digraph "))
            if header[after_id:].strip() != "{":
                raise EvidenceGraphExportError(
                    "Cabeçalho .dot malformado após identificador do grafo.",
                    code=EvidenceGraphRejectionCode.MALFORMED_DOT,
                )
            graph_id = _require_identifier(
                graph_id,
                field_name="graph_id",
                code=EvidenceGraphRejectionCode.EMPTY_GRAPH_ID,
            )
            if lines[-1] != "}":
                raise EvidenceGraphExportError(
                    "Documento .dot deve terminar com '}'.",
                    code=EvidenceGraphRejectionCode.MALFORMED_DOT,
                )

            graph_attrs: dict[str, str] | None = None
            node_ids: set[str] = set()
            edge_ids: set[str] = set()
            edge_endpoints: list[tuple[str, str, str]] = []

            for stmt in lines[1:-1]:
                if stmt.startswith("graph "):
                    if graph_attrs is not None:
                        raise EvidenceGraphExportError(
                            "Declaração 'graph [...]' duplicada em .dot.",
                            code=EvidenceGraphRejectionCode.MALFORMED_DOT,
                        )
                    attrs, end_idx = _parse_dot_attr_block(stmt, len("graph "))
                    if stmt[end_idx:].strip() != ";":
                        raise EvidenceGraphExportError(
                            "Instrução 'graph' em .dot possui sufixo não permitido.",
                            code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
                        )
                    graph_attrs = attrs
                elif stmt.startswith('"'):
                    first_id, idx = _read_dot_quoted(stmt, 0)
                    rest = stmt[idx:].lstrip(" ")
                    if rest.startswith("->"):
                        arrow_pos = stmt.find("->", idx)
                        after_arrow = arrow_pos + 2
                        while after_arrow < len(stmt) and stmt[after_arrow] == " ":
                            after_arrow += 1
                        second_id, idx2 = _read_dot_quoted(stmt, after_arrow)
                        attrs, end_idx = _parse_dot_attr_block(stmt, idx2)
                        if stmt[end_idx:].strip() != ";":
                            raise EvidenceGraphExportError(
                                "Instrução de aresta em .dot possui sufixo não permitido.",
                                code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
                            )
                        edge_id = _require_identifier(
                            attrs.get("edge_id", ""),
                            field_name="edge_id",
                            code=EvidenceGraphRejectionCode.INVALID_EDGE_ID,
                        )
                        if edge_id in edge_ids:
                            raise EvidenceGraphExportError(
                                f"edge_id duplicado em .dot: '{edge_id}'.",
                                code=EvidenceGraphRejectionCode.DUPLICATE_EDGE_ID,
                            )
                        edge_ids.add(edge_id)
                        edge_endpoints.append((edge_id, first_id, second_id))
                    else:
                        attrs, end_idx = _parse_dot_attr_block(stmt, idx)
                        if stmt[end_idx:].strip() != ";":
                            raise EvidenceGraphExportError(
                                "Instrução de nó em .dot possui sufixo não permitido.",
                                code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
                            )
                        nid = _require_identifier(
                            first_id,
                            field_name="node_id",
                            code=EvidenceGraphRejectionCode.INVALID_NODE_ID,
                        )
                        if nid in node_ids:
                            raise EvidenceGraphExportError(
                                f"node_id duplicado em .dot: '{nid}'.",
                                code=EvidenceGraphRejectionCode.DUPLICATE_NODE_ID,
                            )
                        node_ids.add(nid)
                else:
                    raise EvidenceGraphExportError(
                        f"Instrução não permitida em .dot: {stmt!r}.",
                        code=EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE,
                    )

            if graph_attrs is None:
                raise EvidenceGraphExportError(
                    "Declaração obrigatória 'graph [...]' ausente em .dot.",
                    code=EvidenceGraphRejectionCode.MALFORMED_DOT,
                )
            if graph_attrs.get("arkhe_schema") != EVIDENCE_GRAPH_F04_SCHEMA_VERSION:
                raise EvidenceGraphExportError(
                    f"arkhe_schema inválido em .dot: {graph_attrs.get('arkhe_schema')!r}.",
                    code=EvidenceGraphRejectionCode.INVALID_SCHEMA_VERSION,
                )
            declared_digest = _validate_optional_sha256(
                graph_attrs.get("arkhe_digest"),
                field_name="arkhe_digest",
            )
            if declared_digest is None:
                raise EvidenceGraphExportError(
                    "Atributo obrigatório 'arkhe_digest' ausente em .dot.",
                    code=EvidenceGraphRejectionCode.INVALID_DIGEST,
                )

            for edge_id, src, dst in edge_endpoints:
                if src not in node_ids or dst not in node_ids:
                    raise EvidenceGraphExportError(
                        f"Integridade referencial violada na aresta .dot '{edge_id}': "
                        f"source='{src}', target='{dst}'.",
                        code=EvidenceGraphRejectionCode.BROKEN_EDGE_REFERENCE,
                    )

            expected_err = _check_expected_digest(
                declared_digest,
                expected_graph_digest,
                self.format,
            )
            if expected_err is not None:
                return expected_err

            return EvidenceGraphValidationResult(
                valid=True,
                format=self.format,
                message="Documento .dot válido com escape seguro e integridade referencial.",
                graph_id=graph_id,
                graph_digest=declared_digest,
                node_count=len(node_ids),
                edge_count=len(edge_ids),
            )
        except EvidenceGraphExportError as exc:
            return EvidenceGraphValidationResult(
                valid=False,
                format=self.format,
                rejection_code=exc.code,
                message=exc.details,
            )


# ---------------------------------------------------------------------------
# 5. Registro canônico e funções de fachada
# ---------------------------------------------------------------------------

_EXPORTERS: dict[EvidenceGraphFormat, EvidenceGraphExporter] = {
    EvidenceGraphFormat.OG: ObjectGraphMarkdownExporter(),
    EvidenceGraphFormat.GRAPHML: GraphMLExporter(),
    EvidenceGraphFormat.DOT: DotGraphExporter(),
    EvidenceGraphFormat.GAI: GaiEvidenceExporter(),
}

_VALIDATORS: dict[EvidenceGraphFormat, EvidenceGraphValidator] = {
    EvidenceGraphFormat.OG: ObjectGraphMarkdownValidator(),
    EvidenceGraphFormat.GRAPHML: GraphMLValidator(),
    EvidenceGraphFormat.DOT: DotGraphValidator(),
    EvidenceGraphFormat.GAI: GaiEvidenceValidator(),
}


def get_evidence_graph_exporter(fmt: EvidenceGraphFormat | str) -> EvidenceGraphExporter:
    """Retorna o exportador determinístico canônico para o formato solicitado."""
    resolved = EvidenceGraphFormat.coerce(fmt)
    return _EXPORTERS[resolved]


def get_evidence_graph_validator(fmt: EvidenceGraphFormat | str) -> EvidenceGraphValidator:
    """Retorna o validador fail-closed canônico para o formato solicitado."""
    resolved = EvidenceGraphFormat.coerce(fmt)
    return _VALIDATORS[resolved]


def export_evidence_graph(
    graph: EvidenceGraphF04,
    fmt: EvidenceGraphFormat | str,
) -> EvidenceGraphExportArtifact:
    """Exporta um `EvidenceGraphF04` no formato especificado."""
    return get_evidence_graph_exporter(fmt).export(graph)


def validate_evidence_graph_export(
    payload: str,
    fmt: EvidenceGraphFormat | str,
    *,
    expected_graph_digest: str | None = None,
) -> EvidenceGraphValidationResult:
    """Valida um artefato exportado do Evidence Graph F0.4 em modo fail-closed."""
    try:
        validator = get_evidence_graph_validator(fmt)
    except EvidenceGraphExportError as exc:
        return EvidenceGraphValidationResult(
            valid=False,
            format=EvidenceGraphFormat.GAI,
            rejection_code=exc.code,
            message=exc.details,
        )
    return validator.validate(payload, expected_graph_digest=expected_graph_digest)


def export_all_evidence_graph_formats(
    graph: EvidenceGraphF04,
) -> dict[EvidenceGraphFormat, EvidenceGraphExportArtifact]:
    """Exporta um `EvidenceGraphF04` para todos os quatro formatos canônicos."""
    return {fmt: exporter.export(graph) for fmt, exporter in _EXPORTERS.items()}
