"""Testes consumidores e negativos dos exportadores/validadores do Evidence Graph F0.4.

Teste consumidor obrigatório:
- `test_evidence_graph_exports_deterministic_and_fail_closed`: cobre round-trip
  `.gai`/`.og`, determinismo byte-a-byte em `.dot`/`.graphml` e rejeição fail-closed
  de payload XXE (`<!DOCTYPE` / `<!ENTITY`) em `.graphml`.
"""

from __future__ import annotations

import hashlib
import json

import pytest
from arkhe_runtime import (
    DotGraphExporter,
    DotGraphValidator,
    EvidenceGraphEdge,
    EvidenceGraphExporter,
    EvidenceGraphExportError,
    EvidenceGraphF04,
    EvidenceGraphFormat,
    EvidenceGraphNode,
    EvidenceGraphRejectionCode,
    EvidenceGraphValidator,
    GaiEvidenceExporter,
    GaiEvidenceValidator,
    GraphMLExporter,
    GraphMLValidator,
    ObjectGraphMarkdownExporter,
    ObjectGraphMarkdownValidator,
    export_all_evidence_graph_formats,
    export_evidence_graph,
    get_evidence_graph_exporter,
    get_evidence_graph_validator,
    validate_evidence_graph_export,
)


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _sample_evidence_graph(*, reversed_order: bool = False) -> EvidenceGraphF04:
    """Constrói um Evidence Graph F0.4 realista com nós/arestas em ordens distintas."""
    node_a = EvidenceGraphNode(
        node_id="art-001",
        kind="artifact",
        label='Modelo "alpha" \\ linha 1\nlinha 2',
        digest_sha256=_sha256_hex("artifact-alpha-v1"),
        epistemic_state="VERIFIED",
        attributes=(
            ("z_key", "ultimo"),
            ("a_key", "primeiro"),
        )
        if reversed_order
        else (
            ("a_key", "primeiro"),
            ("z_key", "ultimo"),
        ),
    )
    node_b = EvidenceGraphNode(
        node_id="rcp-002",
        kind="receipt",
        label="Recibo independente <F0.4> & verificação",
        digest_sha256=_sha256_hex("receipt-f04-v1"),
        epistemic_state="DERIVADO",
        attributes=(("evaluator", "isolated-tcb-1"),),
    )
    node_c = EvidenceGraphNode(
        node_id="vrd-003",
        kind="verdict",
        label="Veredito fail-closed",
        digest_sha256=None,
        epistemic_state="VERIFIED",
        attributes=(),
    )

    edge_1 = EvidenceGraphEdge(
        edge_id="edge-001",
        source_id="art-001",
        target_id="rcp-002",
        relation="verified_by",
        attributes=(("stage", "f0.4"), ("strict", "true"))
        if not reversed_order
        else (("strict", "true"), ("stage", "f0.4")),
    )
    edge_2 = EvidenceGraphEdge(
        edge_id="edge-002",
        source_id="rcp-002",
        target_id="vrd-003",
        relation="supports",
        attributes=(),
    )

    nodes = (node_c, node_a, node_b) if reversed_order else (node_a, node_b, node_c)
    edges = (edge_2, edge_1) if reversed_order else (edge_1, edge_2)
    metadata = (
        (("phase", "F0.4"), ("env", "ci-deterministic"))
        if reversed_order
        else (("env", "ci-deterministic"), ("phase", "F0.4"))
    )

    return EvidenceGraphF04(
        graph_id="eg-f04-canonical-01",
        nodes=nodes,
        edges=edges,
        dependency_root_digest=_sha256_hex("dependency-graph-root-f0-i06"),
        metadata=metadata,
    )


def test_evidence_graph_exports_deterministic_and_fail_closed() -> None:
    """Teste consumidor obrigatório: round-trip .gai/.og, determinismo .dot/.graphml e anti-XXE."""
    graph_a = _sample_evidence_graph(reversed_order=False)
    graph_b = _sample_evidence_graph(reversed_order=True)
    expected_digest = graph_a.canonical_digest()
    assert expected_digest == graph_b.canonical_digest()

    # 1. Protocolos canônicos implementados por todos os 4 formatos
    for fmt in EvidenceGraphFormat:
        exporter = get_evidence_graph_exporter(fmt)
        validator = get_evidence_graph_validator(fmt)
        assert isinstance(exporter, EvidenceGraphExporter)
        assert isinstance(validator, EvidenceGraphValidator)
        assert exporter.format is fmt
        assert validator.format is fmt

    # 2. Round-trip completo em `.gai`
    gai_a = export_evidence_graph(graph_a, EvidenceGraphFormat.GAI)
    gai_b = export_evidence_graph(graph_b, ".gai")
    assert gai_a.payload.encode("utf-8") == gai_b.payload.encode("utf-8")
    assert gai_a.payload_sha256 == gai_b.payload_sha256
    gai_result = validate_evidence_graph_export(
        gai_a.payload,
        EvidenceGraphFormat.GAI,
        expected_graph_digest=expected_digest,
    )
    assert gai_result.valid is True
    assert gai_result.rejection_code is None
    assert gai_result.parsed_graph == graph_a.canonicalized()
    assert gai_result.graph_digest == expected_digest

    # 3. Round-trip completo em `.og` (ObjectGraph sobre Markdown)
    og_a = export_evidence_graph(graph_a, EvidenceGraphFormat.OG)
    og_b = export_evidence_graph(graph_b, ".og")
    assert og_a.payload.encode("utf-8") == og_b.payload.encode("utf-8")
    assert og_a.payload_sha256 == og_b.payload_sha256
    og_result = validate_evidence_graph_export(
        og_a.payload,
        EvidenceGraphFormat.OG,
        expected_graph_digest=expected_digest,
    )
    assert og_result.valid is True
    assert og_result.rejection_code is None
    assert og_result.parsed_graph == graph_a.canonicalized()
    assert og_result.graph_digest == expected_digest

    # 4. Determinismo byte-a-byte em `.dot` (Graphviz com escape seguro)
    dot_a = export_evidence_graph(graph_a, EvidenceGraphFormat.DOT)
    dot_b = export_evidence_graph(graph_b, ".dot")
    assert dot_a.payload.encode("utf-8") == dot_b.payload.encode("utf-8")
    assert dot_a.payload_sha256 == dot_b.payload_sha256
    dot_result = validate_evidence_graph_export(
        dot_a.payload,
        EvidenceGraphFormat.DOT,
        expected_graph_digest=expected_digest,
    )
    assert dot_result.valid is True
    assert dot_result.node_count == 3
    assert dot_result.edge_count == 2

    # 5. Determinismo byte-a-byte em `.graphml`
    xml_a = export_evidence_graph(graph_a, EvidenceGraphFormat.GRAPHML)
    xml_b = export_evidence_graph(graph_b, ".graphml")
    assert xml_a.payload.encode("utf-8") == xml_b.payload.encode("utf-8")
    assert xml_a.payload_sha256 == xml_b.payload_sha256
    xml_result = validate_evidence_graph_export(
        xml_a.payload,
        EvidenceGraphFormat.GRAPHML,
        expected_graph_digest=expected_digest,
    )
    assert xml_result.valid is True
    assert xml_result.parsed_graph == graph_a.canonicalized()

    # 6. Rejeição fail-closed de payload XXE (`<!DOCTYPE` e `<!ENTITY`) em `.graphml`
    xxe_entity_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE graphml [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">'
        '<graph id="evil" edgedefault="directed">'
        '<node id="n1"><data key="n_label">&xxe;</data></node>'
        "</graph></graphml>\n"
    )
    xxe_entity_res = validate_evidence_graph_export(xxe_entity_payload, EvidenceGraphFormat.GRAPHML)
    assert xxe_entity_res.valid is False
    assert xxe_entity_res.rejection_code is EvidenceGraphRejectionCode.XXE_ENTITY_FORBIDDEN

    xxe_doctype_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE graphml SYSTEM "http://127.0.0.1/evil.dtd">\n'
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">'
        '<graph id="evil" edgedefault="directed"/></graphml>\n'
    )
    xxe_doctype_res = validate_evidence_graph_export(
        xxe_doctype_payload,
        EvidenceGraphFormat.GRAPHML,
    )
    assert xxe_doctype_res.valid is False
    assert xxe_doctype_res.rejection_code is EvidenceGraphRejectionCode.XXE_DOCTYPE_FORBIDDEN


def test_referential_integrity_rejected_across_all_formats() -> None:
    """Rejeita arestas com referências inexistentes no grafo e nos 4 validadores."""
    broken_graph = EvidenceGraphF04(
        graph_id="broken-ref",
        nodes=(EvidenceGraphNode(node_id="n1", kind="claim", label="Nó 1"),),
        edges=(
            EvidenceGraphEdge(
                edge_id="e1",
                source_id="n1",
                target_id="missing-node",
                relation="supports",
            ),
        ),
    )
    with pytest.raises(EvidenceGraphExportError) as exc_info:
        broken_graph.canonicalized()
    assert exc_info.value.code is EvidenceGraphRejectionCode.BROKEN_EDGE_REFERENCE

    valid_graph = _sample_evidence_graph()
    exports = export_all_evidence_graph_formats(valid_graph)

    # `.gai` com aresta apontando para nó ausente
    gai_data = json.loads(exports[EvidenceGraphFormat.GAI].payload)
    gai_data["graph"]["edges"][0]["target_id"] = "ghost-node"
    gai_res = GaiEvidenceValidator().validate(json.dumps(gai_data))
    assert gai_res.valid is False
    assert gai_res.rejection_code is EvidenceGraphRejectionCode.BROKEN_EDGE_REFERENCE

    # `.og` com aresta apontando para nó ausente
    og_broken = exports[EvidenceGraphFormat.OG].payload.replace(
        '- target_id: "rcp-002"',
        '- target_id: "ghost-node"',
    )
    og_res = ObjectGraphMarkdownValidator().validate(og_broken)
    assert og_res.valid is False
    assert og_res.rejection_code is EvidenceGraphRejectionCode.BROKEN_EDGE_REFERENCE

    # `.graphml` com aresta apontando para nó ausente
    xml_broken = exports[EvidenceGraphFormat.GRAPHML].payload.replace(
        'target="rcp-002"',
        'target="ghost-node"',
    )
    xml_res = GraphMLValidator().validate(xml_broken)
    assert xml_res.valid is False
    assert xml_res.rejection_code is EvidenceGraphRejectionCode.BROKEN_EDGE_REFERENCE

    # `.dot` com aresta apontando para nó ausente
    dot_broken = exports[EvidenceGraphFormat.DOT].payload.replace(
        '"art-001" -> "rcp-002"',
        '"art-001" -> "ghost-node"',
    )
    dot_res = DotGraphValidator().validate(dot_broken)
    assert dot_res.valid is False
    assert dot_res.rejection_code is EvidenceGraphRejectionCode.BROKEN_EDGE_REFERENCE


def test_dot_strict_escape_blocks_injection_and_html_labels() -> None:
    """Garante que escape em `.dot` neutraliza injeções e validador bloqueia sintaxe insegura."""
    adversarial_graph = EvidenceGraphF04(
        graph_id='graph "inject"]; evil -> pwned; //',
        nodes=(
            EvidenceGraphNode(
                node_id='n1"]; injected -> bad; //',
                kind="claim",
                label='rótulo "perigoso"\n<script>alert(1)</script>\\fim',
            ),
        ),
    )
    artifact = DotGraphExporter().export(adversarial_graph)
    res = DotGraphValidator().validate(
        artifact.payload, expected_graph_digest=artifact.graph_digest
    )
    assert res.valid is True
    assert res.node_count == 1
    assert res.edge_count == 0

    # Validador rejeita injeção bruta de segunda instrução na mesma linha
    injected_dot = (
        'digraph "g1" {\n'
        f'  graph [arkhe_digest="{artifact.graph_digest}", '
        'arkhe_schema="arkhe.f0_4.evidence-graph.v1"];\n'
        '  "n1" [kind="claim", label="ok"]; "evil" -> "pwned" [edge_id="e1", relation="r"];\n'
        "}\n"
    )
    inj_res = DotGraphValidator().validate(injected_dot)
    assert inj_res.valid is False
    assert inj_res.rejection_code is EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE

    # Validador rejeita rótulo HTML-like não escapado `<...>`
    html_dot = (
        'digraph "g1" {\n'
        f'  graph [arkhe_digest="{artifact.graph_digest}", '
        'arkhe_schema="arkhe.f0_4.evidence-graph.v1"];\n'
        '  "n1" [kind="claim", label=<<b>unsafe</b>>];\n'
        "}\n"
    )
    html_res = DotGraphValidator().validate(html_dot)
    assert html_res.valid is False
    assert html_res.rejection_code is EvidenceGraphRejectionCode.UNSAFE_DOT_ESCAPE


def test_digest_tampering_and_duplicate_json_keys_rejected_fail_closed() -> None:
    """Detecta adulteração de conteúdo/digest em `.gai`/`.og`/`.graphml` e chaves JSON duplicadas."""
    graph = _sample_evidence_graph()
    gai_artifact = GaiEvidenceExporter().export(graph)
    og_artifact = ObjectGraphMarkdownExporter().export(graph)
    xml_artifact = GraphMLExporter().export(graph)

    # Adulteração de rótulo sem atualizar digest -> DIGEST_MISMATCH
    tampered_gai = gai_artifact.payload.replace("Veredito fail-closed", "Veredito adulterado")
    assert (
        GaiEvidenceValidator().validate(tampered_gai).rejection_code
        is EvidenceGraphRejectionCode.DIGEST_MISMATCH
    )

    tampered_og = og_artifact.payload.replace("Veredito fail-closed", "Veredito adulterado")
    assert (
        ObjectGraphMarkdownValidator().validate(tampered_og).rejection_code
        is EvidenceGraphRejectionCode.DIGEST_MISMATCH
    )

    tampered_xml = xml_artifact.payload.replace("Veredito fail-closed", "Veredito adulterado")
    assert (
        GraphMLValidator().validate(tampered_xml).rejection_code
        is EvidenceGraphRejectionCode.DIGEST_MISMATCH
    )

    # Chaves JSON duplicadas em `.gai`
    dup_key_gai = (
        '{"format":"arkhe.gai.v1","format":"arkhe.gai.v1",'
        '"schema_version":"arkhe.f0_4.evidence-graph.v1"}\n'
    )
    dup_res = GaiEvidenceValidator().validate(dup_key_gai)
    assert dup_res.valid is False
    assert dup_res.rejection_code is EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD

    # Formato desconhecido e payload vazio
    unsupported = validate_evidence_graph_export("{}", "yaml")
    assert unsupported.valid is False
    assert unsupported.rejection_code is EvidenceGraphRejectionCode.UNSUPPORTED_FORMAT

    empty_res = validate_evidence_graph_export("   ", EvidenceGraphFormat.OG)
    assert empty_res.valid is False
    assert empty_res.rejection_code is EvidenceGraphRejectionCode.EMPTY_PAYLOAD
