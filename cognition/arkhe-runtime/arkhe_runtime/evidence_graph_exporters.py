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
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

EVIDENCE_GRAPH_F04_SCHEMA_VERSION = "arkhe.f0_4.evidence-graph.v1"
EVIDENCE_GRAPH_EXPORTERS_SCHEMA_VERSION = "arkhe.f0_4.evidence-graph-exporters.v1"
EVIDENCE_GRAPH_DIGEST_DOMAIN = "ARKHE:F0.4:EVIDENCE-GRAPH:v1"

GAI_FORMAT_VERSION = "arkhe.gai.v1"
OG_FORMAT_VERSION = "arkhe.og.v1"
GRAPHML_NAMESPACE = "http://graphml.graphdrawing.org/xmlns"
MAX_EXPORT_PAYLOAD_BYTES = 16 * 1024 * 1024

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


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


def _require_identifier(
    value: object,
    *,
    field_name: str,
    code: EvidenceGraphRejectionCode,
) -> str:
    """Exige identificador textual não vazio e livre de caracteres de controle."""
    if not isinstance(value, str):
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' deve ser string.",
            code=code,
        )
    stripped = value.strip()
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
    """Exige string não vazia sem byte NUL."""
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise EvidenceGraphExportError(
            f"Campo '{field_name}' deve ser string não vazia sem byte NUL.",
            code=code,
        )
    return value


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
        if "\x00" in v:
            raise EvidenceGraphExportError(
                f"Valor em '{field_name}[{key}]' contém byte NUL proibido.",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        if key in seen:
            raise EvidenceGraphExportError(
                f"Chave duplicada '{key}' em '{field_name}'.",
                code=EvidenceGraphRejectionCode.METADATA_TYPE_INVALID,
            )
        seen[key] = v
    return tuple(sorted(seen.items(), key=lambda pair: pair[0]))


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
        """Retorna o digest SHA-256 canônico com separador de domínio do Evidence Graph F0.4."""
        canonical_json = json.dumps(
            self.to_canonical_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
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
