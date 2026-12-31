"""Testes consumidores e negativos dos exportadores/validadores do Evidence Graph F0.4.

Teste consumidor obrigatório:
- `test_evidence_graph_exports_deterministic_and_fail_closed`: cobre round-trip
  `.gai`/`.og`, determinismo byte-a-byte em `.dot`/`.graphml` e rejeição fail-closed
  de payload XXE (`<!DOCTYPE` / `<!ENTITY`) em `.graphml`.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata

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
from arkhe_runtime.evidence_graph_exporters import _dumps_canonical_json, _loads_strict_json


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


def test_canonical_digest_parity_between_nfc_and_nfd_labels() -> None:
    """Exige paridade exata de digest e payload canônico entre strings NFC e NFD."""
    nfc_text = unicodedata.normalize("NFC", "extração_café")
    nfd_text = unicodedata.normalize("NFD", "extração_café")
    assert nfc_text != nfd_text

    graph_nfc = EvidenceGraphF04(
        graph_id=f"eg-{nfc_text}",
        nodes=(
            EvidenceGraphNode(
                node_id=f"node-{nfc_text}",
                kind="artifact",
                label=nfc_text,
                attributes=((nfc_text, nfc_text),),
            ),
        ),
        metadata=((nfc_text, nfc_text),),
    )
    graph_nfd = EvidenceGraphF04(
        graph_id=f"eg-{nfd_text}",
        nodes=(
            EvidenceGraphNode(
                node_id=f"node-{nfd_text}",
                kind="artifact",
                label=nfd_text,
                attributes=((nfd_text, nfd_text),),
            ),
        ),
        metadata=((nfd_text, nfd_text),),
    )

    assert graph_nfc.canonical_digest() == graph_nfd.canonical_digest()
    gai_nfc = GaiEvidenceExporter().export(graph_nfc)
    gai_nfd = GaiEvidenceExporter().export(graph_nfd)
    assert gai_nfc.payload == gai_nfd.payload
    assert gai_nfc.payload_sha256 == gai_nfd.payload_sha256

    # Ordenação JCS (RFC 8785) por unidades de código UTF-16-BE: U+1F600 precede U+FF00
    jcs_ordered = _dumps_canonical_json({"\uff00": 1, "\U0001f600": 2, "zero": -0.0})
    assert jcs_ordered == '{"zero":0,"\U0001f600":2,"\uff00":1}'


def test_post_nfc_metadata_and_json_key_collision_fails_closed() -> None:
    """Rejeita colisões de chaves pós-NFC em metadados, atributos e payload JSON `.gai`."""
    nfc_key = unicodedata.normalize("NFC", "café")
    nfd_key = unicodedata.normalize("NFD", "café")
    assert nfc_key != nfd_key

    colliding_graph = EvidenceGraphF04(
        graph_id="eg-nfc-collision",
        nodes=(EvidenceGraphNode(node_id="n1", kind="claim", label="Nó 1"),),
        metadata=((nfc_key, "1"), (nfd_key, "2")),
    )
    with pytest.raises(EvidenceGraphExportError) as exc_info:
        GaiEvidenceExporter().export(colliding_graph)
    assert exc_info.value.code is EvidenceGraphRejectionCode.METADATA_TYPE_INVALID

    # Colisão pós-NFC em objeto JSON do envelope `.gai`
    base_graph = EvidenceGraphF04(
        graph_id="eg-gai-nfc-collision",
        nodes=(EvidenceGraphNode(node_id="n1", kind="claim", label="Nó 1"),),
    )
    gai_payload = GaiEvidenceExporter().export(base_graph).payload
    colliding_gai = gai_payload.replace(
        '"metadata":{}',
        f'"metadata":{{"{nfc_key}":"1","{nfd_key}":"2"}}',
    )
    res = GaiEvidenceValidator().validate(colliding_gai)
    assert res.valid is False
    assert res.rejection_code is EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD

    # Normalização NFC de chaves e valores string já na fronteira de `_loads_strict_json`
    nfd_val = unicodedata.normalize("NFD", "extração_café")
    nfc_val = unicodedata.normalize("NFC", "extração_café")
    assert nfd_val != nfc_val
    decoded_nfc = _loads_strict_json(
        f'{{"{nfd_key}": "{nfd_val}", "nested": ["{nfd_val}", {{"k": "{nfd_val}"}}]}}',
        error_code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
    )
    assert decoded_nfc == {
        nfc_key: nfc_val,
        "nested": [nfc_val, {"k": nfc_val}],
    }


def test_gai_validator_and_from_mapping_reject_unknown_fields() -> None:
    """Semântica fechada (F0.2): rejeita campos desconhecidos no envelope `.gai` e em `from_mapping()`."""
    graph = _sample_evidence_graph()
    gai_artifact = GaiEvidenceExporter().export(graph)
    base_envelope = json.loads(gai_artifact.payload)

    # 1. Campo extra no envelope `.gai`
    env_extra = dict(base_envelope)
    env_extra["unexpected_envelope_field"] = "boom"
    env_res = GaiEvidenceValidator().validate(json.dumps(env_extra))
    assert env_res.valid is False
    assert env_res.rejection_code == "REJECTED_UNEXPECTED_FIELD"

    # 2. Campo extra no grafo via `.gai` e `EvidenceGraphF04.from_mapping()`
    graph_extra = dict(base_envelope["graph"])
    graph_extra["unexpected_graph_field"] = "boom"
    with pytest.raises(EvidenceGraphExportError) as graph_exc:
        EvidenceGraphF04.from_mapping(graph_extra)
    assert graph_exc.value.code == "REJECTED_UNEXPECTED_FIELD"

    env_graph_extra = dict(base_envelope)
    env_graph_extra["graph"] = graph_extra
    env_graph_res = GaiEvidenceValidator().validate(json.dumps(env_graph_extra))
    assert env_graph_res.valid is False
    assert env_graph_res.rejection_code == "REJECTED_UNEXPECTED_FIELD"

    # 3. Campo extra no nó via `EvidenceGraphNode.from_mapping()` e `.gai`
    node_extra = dict(base_envelope["graph"]["nodes"][0])
    node_extra["unexpected_node_field"] = "boom"
    with pytest.raises(EvidenceGraphExportError) as node_exc:
        EvidenceGraphNode.from_mapping(node_extra)
    assert node_exc.value.code == "REJECTED_UNEXPECTED_FIELD"

    # 4. Campo extra na aresta via `EvidenceGraphEdge.from_mapping()`
    edge_extra = dict(base_envelope["graph"]["edges"][0])
    edge_extra["unexpected_edge_field"] = "boom"
    with pytest.raises(EvidenceGraphExportError) as edge_exc:
        EvidenceGraphEdge.from_mapping(edge_extra)
    assert edge_exc.value.code == "REJECTED_UNEXPECTED_FIELD"


def test_canonical_json_rejects_nan_infinity_and_lone_surrogates() -> None:
    """Rejeita fail-closed NaN, Infinity, -Infinity e lone surrogates UTF-8 com EvidenceGraphExportError."""
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(EvidenceGraphExportError):
            _dumps_canonical_json({"metric": bad_float})

    with pytest.raises(EvidenceGraphExportError) as surrogate_json_exc:
        _dumps_canonical_json({"label": "\ud800"})
    assert "invalid_utf8_surrogate" in str(surrogate_json_exc.value)

    surrogate_node = EvidenceGraphNode(
        node_id="n1",
        kind="claim",
        label="texto-\ud800-invalido",
    )
    with pytest.raises(EvidenceGraphExportError) as surrogate_node_exc:
        surrogate_node.canonicalized()
    assert "invalid_utf8_surrogate" in str(surrogate_node_exc.value)

    # Validador `.gai` também deve falhar fechado (sem vazar UnicodeEncodeError) para surrogate isolado
    surrogate_res = GaiEvidenceValidator().validate('{"format":"\ud800"}')
    assert surrogate_res.valid is False
    assert surrogate_res.rejection_code is not None

    # Fronteira `_loads_strict_json`: rejeita overflow IEEE-754 (`1e309`/`-1e309`) e surrogates (`\ud800`)
    for overflow_payload in ('{"x": 1e309}', '{"x": -1e309}'):
        with pytest.raises(EvidenceGraphExportError) as overflow_exc:
            _loads_strict_json(
                overflow_payload,
                error_code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
            )
        assert overflow_exc.value.code is EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD
        overflow_res = GaiEvidenceValidator().validate(overflow_payload)
        assert overflow_res.valid is False
        assert overflow_res.rejection_code is EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD

    for surrogate_payload in ('{"x": "\ud800"}', '{"x": "\\ud800"}'):
        with pytest.raises(EvidenceGraphExportError) as strict_surrogate_exc:
            _loads_strict_json(
                surrogate_payload,
                error_code=EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD,
            )
        assert strict_surrogate_exc.value.code is EvidenceGraphRejectionCode.MALFORMED_GAI_PAYLOAD
        assert "invalid_utf8_surrogate" in str(strict_surrogate_exc.value)


def test_evidence_graph_exporters_strict_sha256_rejects_newline_and_whitespace() -> None:
    """Fail-closed: `_validate_optional_sha256` rejeita `\\n` e espaços nas bordas sem `.strip()` silencioso."""
    import arkhe_runtime.evidence_graph_exporters as exporters_mod

    assert not hasattr(exporters_mod, "_SHA256_HEX_RE")

    valid_hex = "a" * 64
    assert (
        exporters_mod._validate_optional_sha256(valid_hex, field_name="digest_sha256") == valid_hex
    )
    assert (
        exporters_mod._validate_optional_sha256(valid_hex.upper(), field_name="digest_sha256")
        == valid_hex
    )
    assert exporters_mod._validate_optional_sha256(None, field_name="digest_sha256") is None

    for bad_hex in (
        f"{valid_hex}\n",
        f"\n{valid_hex}",
        f" {valid_hex}",
        f"{valid_hex} ",
        f" {valid_hex} ",
        f" {valid_hex}\n",
        f"{valid_hex[:32]} {valid_hex[32:]}",
        f"0x{valid_hex}",
    ):
        with pytest.raises(EvidenceGraphExportError) as exc_info:
            exporters_mod._validate_optional_sha256(bad_hex, field_name="digest_sha256")
        assert exc_info.value.code is EvidenceGraphRejectionCode.INVALID_DIGEST

        bad_node = EvidenceGraphNode(
            node_id="node-bad-digest",
            kind="artifact",
            label="Nó com digest malformado",
            digest_sha256=bad_hex,
        )
        with pytest.raises(EvidenceGraphExportError) as node_exc:
            bad_node.canonicalized()
        assert node_exc.value.code is EvidenceGraphRejectionCode.INVALID_DIGEST
