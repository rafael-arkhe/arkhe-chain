"""Contratos e codecs determinísticos do Evidence Graph F0.4 (`.gai`, `.og`, `.graphml`, `.dot`).

Define o modelo canônico imutável `EvidenceGraph` (com integridade referencial,
normalização UTF-8 NFC + JSON canônico JCS e digest SHA-256 separado por domínio)
e a interface fail-closed para serialização e desserialização nos formatos:

- `.gai` (Graph Archive Interchange): envelope JSON canônico com verificação de digest;
- `.og` (Ordered Graph): formato compacto orientado a linhas com ordenação estrita;
- `.graphml` (GraphML 1.0): XML determinístico com proteção anti-XXE / anti-DTD fail-closed;
- `.dot` (Graphviz DOT): exportação com escape seguro contra injeção de sintaxe e rótulos HTML.

Módulo estritamente stdlib-only (sem dependências externas de runtime).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import re
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Protocol, runtime_checkable

EVIDENCE_GRAPH_SCHEMA_VERSION = "arkhe.evidence_graph.f0_4.v1"
EVIDENCE_GRAPH_DIGEST_DOMAIN = "ARKHE:EVIDENCE_GRAPH:F0_4:v1"

MAX_CODEC_BYTES = 4 * 1024 * 1024  # 4 MiB
MAX_XML_DEPTH = 32
MAX_GRAPH_NODES = 100_000
MAX_GRAPH_EDGES = 250_000
MAX_IDENTIFIER_LENGTH = 256
MAX_ATTRIBUTE_KEY_LENGTH = 128

REASON_INVALID_MODEL = "invalid_model"
REASON_INVALID_SCHEMA_VERSION = "invalid_schema_version"
REASON_DUPLICATE_NODE_ID = "duplicate_node_id"
REASON_DUPLICATE_EDGE_ID = "duplicate_edge_id"
REASON_DANGLING_EDGE_ENDPOINT = "dangling_edge_endpoint"
REASON_NON_FINITE_VALUE = "non_finite_value"
REASON_CONTROL_CHAR_FORBIDDEN = "control_char_forbidden"
REASON_INVALID_DIGEST_FORMAT = "invalid_digest_format"
REASON_DIGEST_MISMATCH = "digest_mismatch"
REASON_PAYLOAD_TOO_LARGE = "payload_too_large"
REASON_INVALID_UTF8 = "invalid_utf8"
REASON_UNSUPPORTED_FORMAT = "unsupported_format"
REASON_NOT_IMPLEMENTED = "codec_not_implemented"
REASON_MALFORMED_GAI = "malformed_gai"
REASON_DUPLICATE_JSON_KEY = "duplicate_json_key"
REASON_MALFORMED_OG = "malformed_og"
REASON_UNORDERED_OG = "unordered_og"
REASON_DTD_FORBIDDEN = "dtd_forbidden"
REASON_XXE_ENTITY_FORBIDDEN = "xxe_entity_forbidden"
REASON_XXE_EXTERNAL_REF_FORBIDDEN = "xxe_external_ref_forbidden"
REASON_XML_PI_FORBIDDEN = "xml_pi_forbidden"
REASON_XML_DEPTH_EXCEEDED = "xml_depth_exceeded"
REASON_MALFORMED_GRAPHML = "malformed_graphml"
REASON_DOT_HTML_LABEL_FORBIDDEN = "dot_html_label_forbidden"
REASON_DOT_INJECTION_FORBIDDEN = "dot_injection_forbidden"
REASON_MALFORMED_DOT = "malformed_dot"

ScalarAttribute = str | int | float | bool

_HEX64_RE = re.compile(r"^(?:0x)?[0-9a-f]{64}$")


class EvidenceGraphFormat(str, Enum):
    """Formatos canônicos suportados pelo Evidence Graph F0.4."""

    GAI = "gai"
    OG = "og"
    GRAPHML = "graphml"
    DOT = "dot"


class EvidenceGraphCodecError(ValueError):
    """Erro fail-closed emitido na validação, codificação ou decodificação do Evidence Graph."""

    def __init__(self, message: str, *, reason: str = REASON_INVALID_MODEL) -> None:
        super().__init__(message)
        self.reason = reason


def _normalize_nfc_text(
    value: Any,
    *,
    field_name: str,
    allow_empty: bool = False,
    max_length: int | None = None,
    allow_whitespace_controls: bool = True,
) -> str:
    """Valida e normaliza texto UTF-8 em forma canônica NFC, bloqueando NUL e controles inválidos."""
    if not isinstance(value, str):
        raise EvidenceGraphCodecError(
            f"Campo '{field_name}' deve ser string, recebido {type(value).__name__}.",
            reason=REASON_INVALID_MODEL,
        )
    normalized = unicodedata.normalize("NFC", value)
    if not allow_empty and not normalized.strip():
        raise EvidenceGraphCodecError(
            f"Campo '{field_name}' não pode ser vazio.",
            reason=REASON_INVALID_MODEL,
        )
    if max_length is not None and len(normalized) > max_length:
        raise EvidenceGraphCodecError(
            f"Campo '{field_name}' excede o limite de {max_length} caracteres.",
            reason=REASON_INVALID_MODEL,
        )
    for ch in normalized:
        code = ord(ch)
        if code == 0 or code == 0x7F:
            raise EvidenceGraphCodecError(
                f"Campo '{field_name}' contém caractere de controle proibido (0x{code:02x}).",
                reason=REASON_CONTROL_CHAR_FORBIDDEN,
            )
        if code < 0x20:
            if allow_whitespace_controls and ch in ("\n", "\r", "\t"):
                continue
            raise EvidenceGraphCodecError(
                f"Campo '{field_name}' contém caractere de controle proibido (0x{code:02x}).",
                reason=REASON_CONTROL_CHAR_FORBIDDEN,
            )
    return normalized


def _normalize_digest_optional(value: str | None, *, field_name: str) -> str | None:
    """Valida digest hexadecimal opcional de 64 caracteres (com ou sem prefixo `0x`)."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise EvidenceGraphCodecError(
            f"Campo '{field_name}' deve ser string hexadecimal ou None.",
            reason=REASON_INVALID_DIGEST_FORMAT,
        )
    cleaned = unicodedata.normalize("NFC", value).strip().lower()
    if not _HEX64_RE.fullmatch(cleaned):
        raise EvidenceGraphCodecError(
            f"Campo '{field_name}' não é um digest hexadecimal de 64 dígitos válido.",
            reason=REASON_INVALID_DIGEST_FORMAT,
        )
    return cleaned


def _normalize_scalar(value: Any, *, field_name: str) -> ScalarAttribute:
    """Normaliza valor escalar determinístico (`-0.0 -> 0.0`, rejeita `NaN`/`Inf`)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise EvidenceGraphCodecError(
                f"Campo '{field_name}' contém valor ponto flutuante não finito: {value!r}.",
                reason=REASON_NON_FINITE_VALUE,
            )
        return 0.0 if value == 0.0 else value
    if isinstance(value, str):
        return _normalize_nfc_text(
            value,
            field_name=field_name,
            allow_empty=True,
            allow_whitespace_controls=True,
        )
    raise EvidenceGraphCodecError(
        f"Campo '{field_name}' deve ser escalar (str|int|float|bool), recebido {type(value).__name__}.",
        reason=REASON_INVALID_MODEL,
    )


def _normalize_attributes(
    attrs: Mapping[str, ScalarAttribute] | Sequence[tuple[str, ScalarAttribute]],
    *,
    owner: str,
) -> tuple[tuple[str, ScalarAttribute], ...]:
    """Normaliza pares chave-valor ordenados lexicograficamente e sem chaves duplicadas."""
    items: list[tuple[str, ScalarAttribute]] = []
    seen: set[str] = set()
    raw_pairs = attrs.items() if isinstance(attrs, Mapping) else attrs
    for pair in raw_pairs:
        if not isinstance(pair, tuple) or len(pair) != 2:
            raise EvidenceGraphCodecError(
                f"Atributo inválido em '{owner}': esperado par (chave, valor).",
                reason=REASON_INVALID_MODEL,
            )
        raw_k, raw_v = pair
        key = _normalize_nfc_text(
            raw_k,
            field_name=f"{owner}.attribute_key",
            allow_empty=False,
            max_length=MAX_ATTRIBUTE_KEY_LENGTH,
            allow_whitespace_controls=False,
        )
        if key in seen:
            raise EvidenceGraphCodecError(
                f"Chave de atributo duplicada '{key}' em '{owner}'.",
                reason=REASON_INVALID_MODEL,
            )
        seen.add(key)
        val = _normalize_scalar(raw_v, field_name=f"{owner}.attributes[{key!r}]")
        items.append((key, val))
    items.sort(key=lambda item: item[0])
    return tuple(items)


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serializa payload em JSON canônico UTF-8 determinístico (NFC + JCS)."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


@dataclass(frozen=True)
class EvidenceNode:
    """Nó imutável do Evidence Graph F0.4."""

    node_id: str
    kind: str
    label: str = ""
    epistemic_state: str = "PENDING"
    content_digest: str | None = None
    attributes: tuple[tuple[str, ScalarAttribute], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "node_id",
            _normalize_nfc_text(
                self.node_id,
                field_name="node.node_id",
                allow_empty=False,
                max_length=MAX_IDENTIFIER_LENGTH,
                allow_whitespace_controls=False,
            ),
        )
        object.__setattr__(
            self,
            "kind",
            _normalize_nfc_text(
                self.kind,
                field_name="node.kind",
                allow_empty=False,
                max_length=MAX_IDENTIFIER_LENGTH,
                allow_whitespace_controls=False,
            ),
        )
        object.__setattr__(
            self,
            "label",
            _normalize_nfc_text(
                self.label,
                field_name="node.label",
                allow_empty=True,
                allow_whitespace_controls=True,
            ),
        )
        object.__setattr__(
            self,
            "epistemic_state",
            _normalize_nfc_text(
                self.epistemic_state,
                field_name="node.epistemic_state",
                allow_empty=False,
                max_length=64,
                allow_whitespace_controls=False,
            ),
        )
        object.__setattr__(
            self,
            "content_digest",
            _normalize_digest_optional(self.content_digest, field_name="node.content_digest"),
        )
        object.__setattr__(
            self,
            "attributes",
            _normalize_attributes(self.attributes, owner=f"node:{self.node_id}"),
        )

    @classmethod
    def create(
        cls,
        *,
        node_id: str,
        kind: str,
        label: str = "",
        epistemic_state: str = "PENDING",
        content_digest: str | None = None,
        attributes: Mapping[str, ScalarAttribute] | None = None,
    ) -> EvidenceNode:
        """Constrói `EvidenceNode` a partir de dicionário de atributos."""
        attr_pairs = tuple(attributes.items()) if attributes else ()
        return cls(
            node_id=node_id,
            kind=kind,
            label=label,
            epistemic_state=epistemic_state,
            content_digest=content_digest,
            attributes=attr_pairs,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística do nó."""
        return {
            "attributes": dict(self.attributes),
            "content_digest": self.content_digest,
            "epistemic_state": self.epistemic_state,
            "kind": self.kind,
            "label": self.label,
            "node_id": self.node_id,
        }


@dataclass(frozen=True)
class EvidenceEdge:
    """Aresta imutável do Evidence Graph F0.4."""

    edge_id: str
    source: str
    target: str
    relation: str
    weight: float | None = None
    attributes: tuple[tuple[str, ScalarAttribute], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "edge_id",
            _normalize_nfc_text(
                self.edge_id,
                field_name="edge.edge_id",
                allow_empty=False,
                max_length=MAX_IDENTIFIER_LENGTH,
                allow_whitespace_controls=False,
            ),
        )
        object.__setattr__(
            self,
            "source",
            _normalize_nfc_text(
                self.source,
                field_name="edge.source",
                allow_empty=False,
                max_length=MAX_IDENTIFIER_LENGTH,
                allow_whitespace_controls=False,
            ),
        )
        object.__setattr__(
            self,
            "target",
            _normalize_nfc_text(
                self.target,
                field_name="edge.target",
                allow_empty=False,
                max_length=MAX_IDENTIFIER_LENGTH,
                allow_whitespace_controls=False,
            ),
        )
        object.__setattr__(
            self,
            "relation",
            _normalize_nfc_text(
                self.relation,
                field_name="edge.relation",
                allow_empty=False,
                max_length=MAX_IDENTIFIER_LENGTH,
                allow_whitespace_controls=False,
            ),
        )
        if self.weight is not None:
            if isinstance(self.weight, bool) or not isinstance(self.weight, (int, float)):
                raise EvidenceGraphCodecError(
                    f"Campo 'edge.weight' deve ser numérico ou None: {self.weight!r}.",
                    reason=REASON_INVALID_MODEL,
                )
            fval = float(self.weight)
            if not math.isfinite(fval):
                raise EvidenceGraphCodecError(
                    f"Campo 'edge.weight' deve ser finito: {self.weight!r}.",
                    reason=REASON_NON_FINITE_VALUE,
                )
            object.__setattr__(self, "weight", 0.0 if fval == 0.0 else fval)
        object.__setattr__(
            self,
            "attributes",
            _normalize_attributes(self.attributes, owner=f"edge:{self.edge_id}"),
        )

    @classmethod
    def create(
        cls,
        *,
        edge_id: str,
        source: str,
        target: str,
        relation: str,
        weight: float | None = None,
        attributes: Mapping[str, ScalarAttribute] | None = None,
    ) -> EvidenceEdge:
        """Constrói `EvidenceEdge` a partir de dicionário de atributos."""
        attr_pairs = tuple(attributes.items()) if attributes else ()
        return cls(
            edge_id=edge_id,
            source=source,
            target=target,
            relation=relation,
            weight=weight,
            attributes=attr_pairs,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna representação canônica determinística da aresta."""
        return {
            "attributes": dict(self.attributes),
            "edge_id": self.edge_id,
            "relation": self.relation,
            "source": self.source,
            "target": self.target,
            "weight": self.weight,
        }


@dataclass(frozen=True)
class EvidenceGraph:
    """Grafo canônico de evidências F0.4 com ordenação determinística e integridade referencial."""

    graph_id: str
    nodes: tuple[EvidenceNode, ...] = ()
    edges: tuple[EvidenceEdge, ...] = ()
    directed: bool = True
    schema_version: str = EVIDENCE_GRAPH_SCHEMA_VERSION
    metadata: tuple[tuple[str, ScalarAttribute], ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "graph_id",
            _normalize_nfc_text(
                self.graph_id,
                field_name="graph.graph_id",
                allow_empty=False,
                max_length=MAX_IDENTIFIER_LENGTH,
                allow_whitespace_controls=False,
            ),
        )
        if not isinstance(self.directed, bool):
            raise EvidenceGraphCodecError(
                "Campo 'graph.directed' deve ser booleano explícito.",
                reason=REASON_INVALID_MODEL,
            )
        if self.schema_version != EVIDENCE_GRAPH_SCHEMA_VERSION:
            raise EvidenceGraphCodecError(
                f"Versão de schema inválida: esperado '{EVIDENCE_GRAPH_SCHEMA_VERSION}', "
                f"recebido {self.schema_version!r}.",
                reason=REASON_INVALID_SCHEMA_VERSION,
            )

        if len(self.nodes) > MAX_GRAPH_NODES:
            raise EvidenceGraphCodecError(
                f"Número de nós excede o limite máximo ({MAX_GRAPH_NODES}).",
                reason=REASON_PAYLOAD_TOO_LARGE,
            )
        if len(self.edges) > MAX_GRAPH_EDGES:
            raise EvidenceGraphCodecError(
                f"Número de arestas excede o limite máximo ({MAX_GRAPH_EDGES}).",
                reason=REASON_PAYLOAD_TOO_LARGE,
            )

        node_ids: set[str] = set()
        validated_nodes: list[EvidenceNode] = []
        for node in self.nodes:
            if not isinstance(node, EvidenceNode):
                raise EvidenceGraphCodecError(
                    f"Elemento em 'nodes' deve ser EvidenceNode, recebido {type(node).__name__}.",
                    reason=REASON_INVALID_MODEL,
                )
            if node.node_id in node_ids:
                raise EvidenceGraphCodecError(
                    f"Identificador de nó duplicado: '{node.node_id}'.",
                    reason=REASON_DUPLICATE_NODE_ID,
                )
            node_ids.add(node.node_id)
            validated_nodes.append(node)
        validated_nodes.sort(key=lambda n: n.node_id)
        object.__setattr__(self, "nodes", tuple(validated_nodes))

        edge_ids: set[str] = set()
        validated_edges: list[EvidenceEdge] = []
        for edge in self.edges:
            if not isinstance(edge, EvidenceEdge):
                raise EvidenceGraphCodecError(
                    f"Elemento em 'edges' deve ser EvidenceEdge, recebido {type(edge).__name__}.",
                    reason=REASON_INVALID_MODEL,
                )
            if edge.edge_id in edge_ids:
                raise EvidenceGraphCodecError(
                    f"Identificador de aresta duplicado: '{edge.edge_id}'.",
                    reason=REASON_DUPLICATE_EDGE_ID,
                )
            if edge.source not in node_ids or edge.target not in node_ids:
                raise EvidenceGraphCodecError(
                    f"Aresta '{edge.edge_id}' referencia nó inexistente "
                    f"(source={edge.source!r}, target={edge.target!r}).",
                    reason=REASON_DANGLING_EDGE_ENDPOINT,
                )
            edge_ids.add(edge.edge_id)
            validated_edges.append(edge)
        validated_edges.sort(key=lambda e: (e.edge_id, e.source, e.target, e.relation))
        object.__setattr__(self, "edges", tuple(validated_edges))

        object.__setattr__(
            self,
            "metadata",
            _normalize_attributes(self.metadata, owner=f"graph:{self.graph_id}"),
        )

    @classmethod
    def create(
        cls,
        *,
        graph_id: str,
        nodes: Sequence[EvidenceNode] = (),
        edges: Sequence[EvidenceEdge] = (),
        directed: bool = True,
        metadata: Mapping[str, ScalarAttribute] | None = None,
    ) -> EvidenceGraph:
        """Constrói `EvidenceGraph` canônico a partir de sequências e metadados."""
        meta_pairs = tuple(metadata.items()) if metadata else ()
        return cls(
            graph_id=graph_id,
            nodes=tuple(nodes),
            edges=tuple(edges),
            directed=directed,
            metadata=meta_pairs,
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        """Retorna dicionário canônico determinístico do Evidence Graph F0.4."""
        return {
            "directed": self.directed,
            "edges": [edge.to_canonical_dict() for edge in self.edges],
            "graph_id": self.graph_id,
            "metadata": dict(self.metadata),
            "nodes": [node.to_canonical_dict() for node in self.nodes],
            "schema_version": self.schema_version,
        }

    def canonical_digest(self) -> str:
        """Calcula o digest SHA-256 separado por domínio (`ARKHE:EVIDENCE_GRAPH:F0_4:v1`)."""
        domain_prefix = f"{EVIDENCE_GRAPH_DIGEST_DOMAIN}\x00".encode()
        return hashlib.sha256(
            domain_prefix + _canonical_json_bytes(self.to_canonical_dict())
        ).hexdigest()

    @classmethod
    def from_canonical_dict(cls, payload: Mapping[str, Any]) -> EvidenceGraph:
        """Reconstrói `EvidenceGraph` em modo fail-closed a partir de dicionário canônico."""
        if not isinstance(payload, Mapping):
            raise EvidenceGraphCodecError(
                "Payload do grafo deve ser um mapeamento.",
                reason=REASON_INVALID_MODEL,
            )
        expected_keys = {"directed", "edges", "graph_id", "metadata", "nodes", "schema_version"}
        unknown_keys = set(payload.keys()) - expected_keys
        missing_keys = expected_keys - set(payload.keys())
        if unknown_keys or missing_keys:
            raise EvidenceGraphCodecError(
                f"Chaves inválidas no grafo (ausentes={sorted(missing_keys)}, extras={sorted(unknown_keys)}).",
                reason=REASON_INVALID_MODEL,
            )

        raw_nodes = payload["nodes"]
        raw_edges = payload["edges"]
        raw_metadata = payload["metadata"]
        if not isinstance(raw_nodes, list) or not isinstance(raw_edges, list):
            raise EvidenceGraphCodecError(
                "Campos 'nodes' e 'edges' devem ser listas.",
                reason=REASON_INVALID_MODEL,
            )
        if not isinstance(raw_metadata, Mapping):
            raise EvidenceGraphCodecError(
                "Campo 'metadata' deve ser um mapeamento.",
                reason=REASON_INVALID_MODEL,
            )

        node_keys = {"attributes", "content_digest", "epistemic_state", "kind", "label", "node_id"}
        nodes: list[EvidenceNode] = []
        for idx, item in enumerate(raw_nodes):
            if not isinstance(item, Mapping):
                raise EvidenceGraphCodecError(
                    f"Nó na posição {idx} deve ser um mapeamento.",
                    reason=REASON_INVALID_MODEL,
                )
            if set(item.keys()) != node_keys:
                raise EvidenceGraphCodecError(
                    f"Chaves inválidas no nó na posição {idx}.",
                    reason=REASON_INVALID_MODEL,
                )
            raw_attrs = item["attributes"]
            if not isinstance(raw_attrs, Mapping):
                raise EvidenceGraphCodecError(
                    f"Atributos do nó na posição {idx} devem ser um mapeamento.",
                    reason=REASON_INVALID_MODEL,
                )
            nodes.append(
                EvidenceNode.create(
                    node_id=item["node_id"],
                    kind=item["kind"],
                    label=item["label"],
                    epistemic_state=item["epistemic_state"],
                    content_digest=item["content_digest"],
                    attributes=raw_attrs,
                )
            )

        edge_keys = {"attributes", "edge_id", "relation", "source", "target", "weight"}
        edges: list[EvidenceEdge] = []
        for idx, item in enumerate(raw_edges):
            if not isinstance(item, Mapping):
                raise EvidenceGraphCodecError(
                    f"Aresta na posição {idx} deve ser um mapeamento.",
                    reason=REASON_INVALID_MODEL,
                )
            if set(item.keys()) != edge_keys:
                raise EvidenceGraphCodecError(
                    f"Chaves inválidas na aresta na posição {idx}.",
                    reason=REASON_INVALID_MODEL,
                )
            raw_attrs = item["attributes"]
            if not isinstance(raw_attrs, Mapping):
                raise EvidenceGraphCodecError(
                    f"Atributos da aresta na posição {idx} devem ser um mapeamento.",
                    reason=REASON_INVALID_MODEL,
                )
            edges.append(
                EvidenceEdge.create(
                    edge_id=item["edge_id"],
                    source=item["source"],
                    target=item["target"],
                    relation=item["relation"],
                    weight=item["weight"],
                    attributes=raw_attrs,
                )
            )

        return cls(
            graph_id=payload["graph_id"],
            nodes=tuple(nodes),
            edges=tuple(edges),
            directed=payload["directed"],
            schema_version=payload["schema_version"],
            metadata=tuple(raw_metadata.items()),
        )


@runtime_checkable
class EvidenceGraphCodec(Protocol):
    """Protocolo canônico para codecs do Evidence Graph F0.4."""

    format_id: EvidenceGraphFormat
    extension: str

    def encode(self, graph: EvidenceGraph) -> str:
        """Serializa `EvidenceGraph` de forma determinística."""
        ...

    def decode(self, raw: str | bytes) -> EvidenceGraph:
        """Desserializa `EvidenceGraph` em modo fail-closed."""
        ...


_PLAIN_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _ensure_bounded_text(raw: str | bytes, *, format_label: str) -> str:
    """Valida limites de tamanho, UTF-8 estrito e ausência de byte NUL em modo fail-closed."""
    if isinstance(raw, bytes):
        if len(raw) > MAX_CODEC_BYTES:
            raise EvidenceGraphCodecError(
                f"Payload {format_label} excede o limite máximo de {MAX_CODEC_BYTES} bytes.",
                reason=REASON_PAYLOAD_TOO_LARGE,
            )
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise EvidenceGraphCodecError(
                f"Payload {format_label} não é UTF-8 válido: {exc}.",
                reason=REASON_INVALID_UTF8,
            ) from exc
    elif isinstance(raw, str):
        raw_bytes = raw.encode("utf-8")
        if len(raw_bytes) > MAX_CODEC_BYTES:
            raise EvidenceGraphCodecError(
                f"Payload {format_label} excede o limite máximo de {MAX_CODEC_BYTES} bytes.",
                reason=REASON_PAYLOAD_TOO_LARGE,
            )
        text = raw
    else:
        raise EvidenceGraphCodecError(
            f"Payload {format_label} deve ser str ou bytes, recebido {type(raw).__name__}.",
            reason=REASON_INVALID_MODEL,
        )
    if "\x00" in text:
        raise EvidenceGraphCodecError(
            f"Payload {format_label} contém byte NUL proibido.",
            reason=REASON_CONTROL_CHAR_FORBIDDEN,
        )
    return text


def _loads_strict_json(text: str, *, error_reason: str) -> Any:
    """Decodifica JSON rejeitando chaves duplicadas e constantes não finitas (`NaN`/`Infinity`)."""

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for k, v in pairs:
            if k in obj:
                raise EvidenceGraphCodecError(
                    f"Chave JSON duplicada detectada: {k!r}.",
                    reason=REASON_DUPLICATE_JSON_KEY,
                )
            obj[k] = v
        return obj

    def _reject_non_finite(token: str) -> Any:
        raise EvidenceGraphCodecError(
            f"Constante numérica JSON não finita proibida: {token!r}.",
            reason=REASON_NON_FINITE_VALUE,
        )

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except EvidenceGraphCodecError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise EvidenceGraphCodecError(
            f"JSON malformado: {exc}.",
            reason=error_reason,
        ) from exc


def _validate_plain_sha256_hex(value: Any, *, field_name: str) -> str:
    """Valida digest SHA-256 hexadecimal canônico (64 hex minúsculos, sem prefixo `0x`)."""
    if not isinstance(value, str) or not _PLAIN_HEX64_RE.fullmatch(value):
        raise EvidenceGraphCodecError(
            f"Campo '{field_name}' deve ser SHA-256 hexadecimal de 64 dígitos minúsculos.",
            reason=REASON_INVALID_DIGEST_FORMAT,
        )
    return value


def _require_evidence_graph(graph: Any) -> EvidenceGraph:
    if not isinstance(graph, EvidenceGraph):
        raise EvidenceGraphCodecError(
            f"Esperado EvidenceGraph, recebido {type(graph).__name__}.",
            reason=REASON_INVALID_MODEL,
        )
    return graph


def encode_gai(graph: EvidenceGraph) -> str:
    """Serializa `EvidenceGraph` para o formato canônico `.gai`."""
    g = _require_evidence_graph(graph)
    envelope = {
        "canonical_digest": g.canonical_digest(),
        "format": EvidenceGraphFormat.GAI.value,
        "format_version": "1",
        "graph": g.to_canonical_dict(),
        "schema_version": g.schema_version,
    }
    return _canonical_json_bytes(envelope).decode("utf-8") + "\n"


def decode_gai(raw: str | bytes) -> EvidenceGraph:
    """Desserializa payload `.gai` em modo fail-closed verificando schema e digest."""
    text = _ensure_bounded_text(raw, format_label=".gai")
    envelope = _loads_strict_json(text, error_reason=REASON_MALFORMED_GAI)
    if not isinstance(envelope, Mapping):
        raise EvidenceGraphCodecError(
            "Envelope .gai deve ser um objeto JSON.",
            reason=REASON_MALFORMED_GAI,
        )
    expected_keys = {"canonical_digest", "format", "format_version", "graph", "schema_version"}
    if set(envelope.keys()) != expected_keys:
        raise EvidenceGraphCodecError(
            "Envelope .gai possui chaves ausentes ou desconhecidas.",
            reason=REASON_MALFORMED_GAI,
        )
    if envelope["format"] != EvidenceGraphFormat.GAI.value:
        raise EvidenceGraphCodecError(
            f"Formato inválido no envelope .gai: {envelope['format']!r}.",
            reason=REASON_MALFORMED_GAI,
        )
    if envelope["format_version"] != "1":
        raise EvidenceGraphCodecError(
            f"Versão de formato .gai não suportada: {envelope['format_version']!r}.",
            reason=REASON_MALFORMED_GAI,
        )
    if envelope["schema_version"] != EVIDENCE_GRAPH_SCHEMA_VERSION:
        raise EvidenceGraphCodecError(
            f"Versão de schema .gai inválida: {envelope['schema_version']!r}.",
            reason=REASON_INVALID_SCHEMA_VERSION,
        )
    declared_digest = _validate_plain_sha256_hex(
        envelope["canonical_digest"], field_name="gai.canonical_digest"
    )
    graph = EvidenceGraph.from_canonical_dict(envelope["graph"])
    computed_digest = graph.canonical_digest()
    if not hmac.compare_digest(computed_digest, declared_digest):
        raise EvidenceGraphCodecError(
            "Digest canônico do envelope .gai diverge do grafo decodificado.",
            reason=REASON_DIGEST_MISMATCH,
        )
    return graph


def _og_token(value: Any) -> str:
    """Codifica um campo `.og` como token JSON canônico em linha única."""
    return _canonical_json_bytes(value).decode("utf-8")


def encode_og(graph: EvidenceGraph) -> str:
    """Serializa `EvidenceGraph` para o formato ordenado canônico `.og`."""
    g = _require_evidence_graph(graph)
    digest = g.canonical_digest()
    lines: list[str] = [
        f"OG1\t{g.schema_version}\t{_og_token(g.graph_id)}\t"
        f"{'true' if g.directed else 'false'}\t{digest}"
    ]
    for key, val in g.metadata:
        lines.append(f"M\t{_og_token(key)}\t{_og_token(val)}")
    for node in g.nodes:
        lines.append(
            "N\t"
            f"{_og_token(node.node_id)}\t"
            f"{_og_token(node.kind)}\t"
            f"{_og_token(node.label)}\t"
            f"{_og_token(node.epistemic_state)}\t"
            f"{_og_token(node.content_digest)}\t"
            f"{_og_token(dict(node.attributes))}"
        )
    for edge in g.edges:
        lines.append(
            "E\t"
            f"{_og_token(edge.edge_id)}\t"
            f"{_og_token(edge.source)}\t"
            f"{_og_token(edge.target)}\t"
            f"{_og_token(edge.relation)}\t"
            f"{_og_token(edge.weight)}\t"
            f"{_og_token(dict(edge.attributes))}"
        )
    lines.append(f"END\t{len(g.nodes)}\t{len(g.edges)}\t{digest}")
    return "\n".join(lines) + "\n"


def decode_og(raw: str | bytes) -> EvidenceGraph:
    """Desserializa payload `.og` em modo fail-closed verificando ordem canônica e digest."""
    text = _ensure_bounded_text(raw, format_label=".og")
    lines = text.splitlines()
    if len(lines) < 2:
        raise EvidenceGraphCodecError(
            "Payload .og deve conter ao menos cabeçalho OG1 e rodapé END.",
            reason=REASON_MALFORMED_OG,
        )

    header_parts = lines[0].split("\t")
    if len(header_parts) != 5 or header_parts[0] != "OG1":
        raise EvidenceGraphCodecError(
            "Cabeçalho .og inválido: esperado 'OG1\\t<schema>\\t<graph_id>\\t<directed>\\t<digest>'.",
            reason=REASON_MALFORMED_OG,
        )
    schema_version = header_parts[1]
    if schema_version != EVIDENCE_GRAPH_SCHEMA_VERSION:
        raise EvidenceGraphCodecError(
            f"Versão de schema .og inválida: {schema_version!r}.",
            reason=REASON_INVALID_SCHEMA_VERSION,
        )
    graph_id = _loads_strict_json(header_parts[2], error_reason=REASON_MALFORMED_OG)
    directed_token = header_parts[3]
    if directed_token not in ("true", "false"):
        raise EvidenceGraphCodecError(
            f"Flag 'directed' inválida no cabeçalho .og: {directed_token!r}.",
            reason=REASON_MALFORMED_OG,
        )
    directed = directed_token == "true"
    header_digest = _validate_plain_sha256_hex(header_parts[4], field_name="og.header_digest")

    section_rank = 0  # 0=M, 1=N, 2=E, 3=END
    metadata: list[tuple[str, ScalarAttribute]] = []
    nodes: list[EvidenceNode] = []
    edges: list[EvidenceEdge] = []
    prev_meta_key: str | None = None
    prev_node_id: str | None = None
    prev_edge_key: tuple[str, str, str, str] | None = None
    saw_end = False

    for line_no, line in enumerate(lines[1:], start=2):
        if saw_end:
            raise EvidenceGraphCodecError(
                f"Conteúdo inesperado após rodapé END na linha {line_no} do arquivo .og.",
                reason=REASON_MALFORMED_OG,
            )
        if not line:
            raise EvidenceGraphCodecError(
                f"Linha vazia proibida na linha {line_no} do arquivo .og.",
                reason=REASON_MALFORMED_OG,
            )
        parts = line.split("\t")
        tag = parts[0]

        if tag == "M":
            if section_rank > 0:
                raise EvidenceGraphCodecError(
                    f"Registro M fora de ordem na linha {line_no} do arquivo .og.",
                    reason=REASON_UNORDERED_OG,
                )
            if len(parts) != 3:
                raise EvidenceGraphCodecError(
                    f"Registro M inválido na linha {line_no} do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                )
            key = _loads_strict_json(parts[1], error_reason=REASON_MALFORMED_OG)
            val = _loads_strict_json(parts[2], error_reason=REASON_MALFORMED_OG)
            if not isinstance(key, str):
                raise EvidenceGraphCodecError(
                    f"Chave de metadado inválida na linha {line_no} do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                )
            nfc_key = unicodedata.normalize("NFC", key)
            if prev_meta_key is not None and nfc_key <= prev_meta_key:
                raise EvidenceGraphCodecError(
                    f"Metadados .og fora de ordem canônica na linha {line_no} ('{nfc_key}').",
                    reason=REASON_UNORDERED_OG,
                )
            prev_meta_key = nfc_key
            metadata.append((key, val))

        elif tag == "N":
            if section_rank > 1:
                raise EvidenceGraphCodecError(
                    f"Registro N fora de ordem na linha {line_no} do arquivo .og.",
                    reason=REASON_UNORDERED_OG,
                )
            section_rank = 1
            if len(parts) != 7:
                raise EvidenceGraphCodecError(
                    f"Registro N inválido na linha {line_no} do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                )
            node_id = _loads_strict_json(parts[1], error_reason=REASON_MALFORMED_OG)
            kind = _loads_strict_json(parts[2], error_reason=REASON_MALFORMED_OG)
            label = _loads_strict_json(parts[3], error_reason=REASON_MALFORMED_OG)
            epistemic_state = _loads_strict_json(parts[4], error_reason=REASON_MALFORMED_OG)
            content_digest = _loads_strict_json(parts[5], error_reason=REASON_MALFORMED_OG)
            raw_attrs = _loads_strict_json(parts[6], error_reason=REASON_MALFORMED_OG)
            if not isinstance(raw_attrs, Mapping):
                raise EvidenceGraphCodecError(
                    f"Atributos do nó inválidos na linha {line_no} do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                )
            node = EvidenceNode.create(
                node_id=node_id,
                kind=kind,
                label=label,
                epistemic_state=epistemic_state,
                content_digest=content_digest,
                attributes=raw_attrs,
            )
            if prev_node_id is not None and node.node_id <= prev_node_id:
                raise EvidenceGraphCodecError(
                    f"Nós .og fora de ordem canônica na linha {line_no} ('{node.node_id}').",
                    reason=REASON_UNORDERED_OG,
                )
            prev_node_id = node.node_id
            nodes.append(node)

        elif tag == "E":
            if section_rank > 2:
                raise EvidenceGraphCodecError(
                    f"Registro E fora de ordem na linha {line_no} do arquivo .og.",
                    reason=REASON_UNORDERED_OG,
                )
            section_rank = 2
            if len(parts) != 7:
                raise EvidenceGraphCodecError(
                    f"Registro E inválido na linha {line_no} do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                )
            edge_id = _loads_strict_json(parts[1], error_reason=REASON_MALFORMED_OG)
            source = _loads_strict_json(parts[2], error_reason=REASON_MALFORMED_OG)
            target = _loads_strict_json(parts[3], error_reason=REASON_MALFORMED_OG)
            relation = _loads_strict_json(parts[4], error_reason=REASON_MALFORMED_OG)
            weight = _loads_strict_json(parts[5], error_reason=REASON_MALFORMED_OG)
            raw_attrs = _loads_strict_json(parts[6], error_reason=REASON_MALFORMED_OG)
            if not isinstance(raw_attrs, Mapping):
                raise EvidenceGraphCodecError(
                    f"Atributos da aresta inválidos na linha {line_no} do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                )
            edge = EvidenceEdge.create(
                edge_id=edge_id,
                source=source,
                target=target,
                relation=relation,
                weight=weight,
                attributes=raw_attrs,
            )
            edge_key = (edge.edge_id, edge.source, edge.target, edge.relation)
            if prev_edge_key is not None and edge_key <= prev_edge_key:
                raise EvidenceGraphCodecError(
                    f"Arestas .og fora de ordem canônica na linha {line_no} ('{edge.edge_id}').",
                    reason=REASON_UNORDERED_OG,
                )
            prev_edge_key = edge_key
            edges.append(edge)

        elif tag == "END":
            section_rank = 3
            if len(parts) != 4:
                raise EvidenceGraphCodecError(
                    f"Rodapé END inválido na linha {line_no} do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                )
            try:
                declared_nodes = int(parts[1])
                declared_edges = int(parts[2])
            except ValueError as exc:
                raise EvidenceGraphCodecError(
                    f"Contagens inválidas no rodapé END na linha {line_no} do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                ) from exc
            footer_digest = _validate_plain_sha256_hex(parts[3], field_name="og.footer_digest")
            if declared_nodes != len(nodes) or declared_edges != len(edges):
                raise EvidenceGraphCodecError(
                    "Contagem de nós/arestas no rodapé END diverge do conteúdo do arquivo .og.",
                    reason=REASON_MALFORMED_OG,
                )
            if not hmac.compare_digest(header_digest, footer_digest):
                raise EvidenceGraphCodecError(
                    "Digest do rodapé END diverge do cabeçalho OG1.",
                    reason=REASON_DIGEST_MISMATCH,
                )
            saw_end = True

        else:
            raise EvidenceGraphCodecError(
                f"Tipo de registro desconhecido '{tag}' na linha {line_no} do arquivo .og.",
                reason=REASON_MALFORMED_OG,
            )

    if not saw_end:
        raise EvidenceGraphCodecError(
            "Arquivo .og truncado: rodapé END ausente.",
            reason=REASON_MALFORMED_OG,
        )

    graph = EvidenceGraph(
        graph_id=graph_id,
        nodes=tuple(nodes),
        edges=tuple(edges),
        directed=directed,
        schema_version=schema_version,
        metadata=tuple(metadata),
    )
    computed_digest = graph.canonical_digest()
    if not hmac.compare_digest(computed_digest, header_digest):
        raise EvidenceGraphCodecError(
            "Digest canônico do arquivo .og diverge do grafo decodificado.",
            reason=REASON_DIGEST_MISMATCH,
        )
    return graph


def encode_graphml(graph: EvidenceGraph) -> str:
    """Serializa `EvidenceGraph` para GraphML 1.0 determinístico."""
    raise EvidenceGraphCodecError(
        "Codec .graphml ainda não implementado.", reason=REASON_NOT_IMPLEMENTED
    )


def decode_graphml(raw: str | bytes) -> EvidenceGraph:
    """Desserializa GraphML 1.0 em modo fail-closed com proteção anti-XXE / anti-DTD."""
    raise EvidenceGraphCodecError(
        "Codec .graphml ainda não implementado.", reason=REASON_NOT_IMPLEMENTED
    )


def escape_dot_string(value: str) -> str:
    """Escapa uma string para emissão segura dentro de aspas duplas em Graphviz DOT."""
    raise EvidenceGraphCodecError(
        "Escape .dot ainda não implementado.", reason=REASON_NOT_IMPLEMENTED
    )


def encode_dot(graph: EvidenceGraph) -> str:
    """Serializa `EvidenceGraph` para Graphviz DOT com escape seguro."""
    raise EvidenceGraphCodecError(
        "Codec .dot ainda não implementado.", reason=REASON_NOT_IMPLEMENTED
    )


def decode_dot(raw: str | bytes) -> EvidenceGraph:
    """Desserializa e valida Graphviz DOT canônico do Evidence Graph em modo fail-closed."""
    raise EvidenceGraphCodecError(
        "Codec .dot ainda não implementado.", reason=REASON_NOT_IMPLEMENTED
    )


class GaiCodec:
    """Codec `.gai` (Graph Archive Interchange)."""

    format_id = EvidenceGraphFormat.GAI
    extension = ".gai"

    def encode(self, graph: EvidenceGraph) -> str:
        return encode_gai(graph)

    def decode(self, raw: str | bytes) -> EvidenceGraph:
        return decode_gai(raw)


class OgCodec:
    """Codec `.og` (Ordered Graph)."""

    format_id = EvidenceGraphFormat.OG
    extension = ".og"

    def encode(self, graph: EvidenceGraph) -> str:
        return encode_og(graph)

    def decode(self, raw: str | bytes) -> EvidenceGraph:
        return decode_og(raw)


class GraphMlCodec:
    """Codec `.graphml` (GraphML 1.0 anti-XXE)."""

    format_id = EvidenceGraphFormat.GRAPHML
    extension = ".graphml"

    def encode(self, graph: EvidenceGraph) -> str:
        return encode_graphml(graph)

    def decode(self, raw: str | bytes) -> EvidenceGraph:
        return decode_graphml(raw)


class DotCodec:
    """Codec `.dot` (Graphviz DOT com escape seguro)."""

    format_id = EvidenceGraphFormat.DOT
    extension = ".dot"

    def encode(self, graph: EvidenceGraph) -> str:
        return encode_dot(graph)

    def decode(self, raw: str | bytes) -> EvidenceGraph:
        return decode_dot(raw)


CODECS: dict[EvidenceGraphFormat, EvidenceGraphCodec] = {
    EvidenceGraphFormat.GAI: GaiCodec(),
    EvidenceGraphFormat.OG: OgCodec(),
    EvidenceGraphFormat.GRAPHML: GraphMlCodec(),
    EvidenceGraphFormat.DOT: DotCodec(),
}


def get_codec(fmt: EvidenceGraphFormat | str) -> EvidenceGraphCodec:
    """Resolve o codec correspondente ao formato solicitado em modo fail-closed."""
    if isinstance(fmt, EvidenceGraphFormat):
        resolved = fmt
    elif isinstance(fmt, str):
        cleaned = fmt.strip().lower().lstrip(".")
        try:
            resolved = EvidenceGraphFormat(cleaned)
        except ValueError as exc:
            raise EvidenceGraphCodecError(
                f"Formato de Evidence Graph não suportado: {fmt!r}.",
                reason=REASON_UNSUPPORTED_FORMAT,
            ) from exc
    else:
        raise EvidenceGraphCodecError(
            f"Formato inválido: {type(fmt).__name__}.",
            reason=REASON_UNSUPPORTED_FORMAT,
        )
    return CODECS[resolved]


def detect_format_from_filename(filename: str) -> EvidenceGraphFormat:
    """Detecta o formato canônico a partir da extensão do nome de arquivo (fail-closed)."""
    if not isinstance(filename, str) or "." not in filename:
        raise EvidenceGraphCodecError(
            f"Nome de arquivo sem extensão reconhecida: {filename!r}.",
            reason=REASON_UNSUPPORTED_FORMAT,
        )
    ext = filename.rsplit(".", 1)[-1].strip().lower()
    try:
        return EvidenceGraphFormat(ext)
    except ValueError as exc:
        raise EvidenceGraphCodecError(
            f"Extensão de Evidence Graph não suportada: '.{ext}'.",
            reason=REASON_UNSUPPORTED_FORMAT,
        ) from exc


def encode_evidence_graph(graph: EvidenceGraph, fmt: EvidenceGraphFormat | str) -> str:
    """Codifica `EvidenceGraph` no formato especificado."""
    return get_codec(fmt).encode(graph)


def decode_evidence_graph(raw: str | bytes, fmt: EvidenceGraphFormat | str) -> EvidenceGraph:
    """Decodifica `EvidenceGraph` a partir do formato especificado em modo fail-closed."""
    return get_codec(fmt).decode(raw)
