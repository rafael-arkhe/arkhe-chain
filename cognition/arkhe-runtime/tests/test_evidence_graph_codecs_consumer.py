"""Testes consumidores e fail-closed para codecs do Evidence Graph F0.4 (`.gai`, `.og`, `.graphml`, `.dot`)."""

from __future__ import annotations

import ast
import json
import unicodedata
from pathlib import Path

import pytest
from arkhe_runtime.evidence_graph_codecs import (
    EVIDENCE_GRAPH_SCHEMA_VERSION,
    REASON_CONTROL_CHAR_FORBIDDEN,
    REASON_DANGLING_EDGE_ENDPOINT,
    REASON_DIGEST_MISMATCH,
    REASON_DOT_HTML_LABEL_FORBIDDEN,
    REASON_DOT_INJECTION_FORBIDDEN,
    REASON_DTD_FORBIDDEN,
    REASON_DUPLICATE_EDGE_ID,
    REASON_DUPLICATE_JSON_KEY,
    REASON_DUPLICATE_NODE_ID,
    REASON_INVALID_SCHEMA_VERSION,
    REASON_INVALID_UTF8,
    REASON_MALFORMED_DOT,
    REASON_MALFORMED_GAI,
    REASON_MALFORMED_OG,
    REASON_NON_FINITE_VALUE,
    REASON_UNORDERED_OG,
    REASON_UNSUPPORTED_FORMAT,
    REASON_XML_DEPTH_EXCEEDED,
    REASON_XML_PI_FORBIDDEN,
    EvidenceEdge,
    EvidenceGraph,
    EvidenceGraphCodecError,
    EvidenceGraphFormat,
    EvidenceNode,
    decode_dot,
    decode_evidence_graph,
    decode_gai,
    decode_graphml,
    decode_og,
    detect_format_from_filename,
    encode_dot,
    encode_evidence_graph,
    encode_gai,
    encode_graphml,
    encode_og,
    escape_dot_string,
)

DIGEST_A = "a" * 64
DIGEST_B = "0x" + ("b" * 64)


def _sample_evidence_graph() -> EvidenceGraph:
    """Constrói um Evidence Graph F0.4 rico com Unicode, atributos tipados e ordem não trivial."""
    node_b = EvidenceNode.create(
        node_id="node-b-claim",
        kind="claim",
        label="Veredito epistêmico\ncom acentuação (ação)",
        epistemic_state="LEMMA",
        content_digest=DIGEST_B,
        attributes={
            "verified": True,
            "confidence": 0.975,
            "seed_count": 5,
            "note": 'linha1\tvalor "citado" \\ barra',
        },
    )
    node_a = EvidenceNode.create(
        node_id="node-a-receipt",
        kind="receipt",
        label="Recibo AFiR #1",
        epistemic_state="PROOF",
        content_digest=DIGEST_A,
        attributes={"mmr_leaf": 42, "zero_norm": -0.0},
    )
    edge_1 = EvidenceEdge.create(
        edge_id="edge-001",
        source="node-a-receipt",
        target="node-b-claim",
        relation="supports",
        weight=1.0,
        attributes={"strict": True, "layer": "L2"},
    )
    return EvidenceGraph.create(
        graph_id="evgraph-f0-4-audit-01",
        nodes=(node_b, node_a),
        edges=(edge_1,),
        directed=True,
        metadata={"stage": "F0.4", "deterministic": True, "revision": 1},
    )


def test_gai_og_roundtrip_consumer() -> None:
    """Teste consumidor: round-trip determinístico e equivalência cruzada `.gai` <-> `.og`."""
    graph = _sample_evidence_graph()
    expected_digest = graph.canonical_digest()

    assert detect_format_from_filename("snapshot.gai") is EvidenceGraphFormat.GAI
    assert detect_format_from_filename("snapshot.og") is EvidenceGraphFormat.OG

    # Round-trip .gai (byte-a-byte determinístico)
    gai_payload = encode_evidence_graph(graph, EvidenceGraphFormat.GAI)
    gai_decoded = decode_evidence_graph(gai_payload, "gai")
    assert gai_decoded == graph
    assert gai_decoded.canonical_digest() == expected_digest
    assert encode_gai(gai_decoded) == gai_payload
    assert decode_gai(gai_payload.encode("utf-8")) == graph

    # Round-trip .og (byte-a-byte determinístico)
    og_payload = encode_evidence_graph(graph, EvidenceGraphFormat.OG)
    og_decoded = decode_evidence_graph(og_payload, ".og")
    assert og_decoded == graph
    assert og_decoded.canonical_digest() == expected_digest
    assert encode_og(og_decoded) == og_payload
    assert decode_og(og_payload.encode("utf-8")) == graph

    # Equivalência cruzada entre .gai e .og e invariância de ordem de entrada
    reordered = EvidenceGraph.create(
        graph_id="evgraph-f0-4-audit-01",
        nodes=tuple(reversed(graph.nodes)),
        edges=graph.edges,
        directed=True,
        metadata={"revision": 1, "deterministic": True, "stage": "F0.4"},
    )
    assert encode_gai(reordered) == gai_payload
    assert encode_og(reordered) == og_payload
    assert decode_og(encode_og(gai_decoded)) == decode_gai(encode_gai(og_decoded))

    # Normalização NFC: NFD e NFC produzem o mesmo digest e a mesma serialização
    nfd_label = unicodedata.normalize("NFD", "Verificação")
    nfc_label = unicodedata.normalize("NFC", "Verificação")
    g_nfd = EvidenceGraph.create(
        graph_id="nfc-check",
        nodes=(EvidenceNode.create(node_id="n1", kind="claim", label=nfd_label),),
    )
    g_nfc = EvidenceGraph.create(
        graph_id="nfc-check",
        nodes=(EvidenceNode.create(node_id="n1", kind="claim", label=nfc_label),),
    )
    assert g_nfd.canonical_digest() == g_nfc.canonical_digest()
    assert encode_gai(g_nfd) == encode_gai(g_nfc)
    assert encode_og(g_nfd) == encode_og(g_nfc)


def test_evidence_graph_model_fail_closed_invariants() -> None:
    """Valida invariantes estruturais fail-closed do Evidence Graph F0.4."""
    n1 = EvidenceNode.create(node_id="n1", kind="receipt")

    with pytest.raises(EvidenceGraphCodecError) as exc_dup_node:
        EvidenceGraph.create(graph_id="g1", nodes=(n1, n1))
    assert exc_dup_node.value.reason == REASON_DUPLICATE_NODE_ID

    e1 = EvidenceEdge.create(edge_id="e1", source="n1", target="n1", relation="self")
    with pytest.raises(EvidenceGraphCodecError) as exc_dup_edge:
        EvidenceGraph.create(graph_id="g1", nodes=(n1,), edges=(e1, e1))
    assert exc_dup_edge.value.reason == REASON_DUPLICATE_EDGE_ID

    dangling = EvidenceEdge.create(edge_id="e2", source="n1", target="missing", relation="supports")
    with pytest.raises(EvidenceGraphCodecError) as exc_dangling:
        EvidenceGraph.create(graph_id="g1", nodes=(n1,), edges=(dangling,))
    assert exc_dangling.value.reason == REASON_DANGLING_EDGE_ENDPOINT

    with pytest.raises(EvidenceGraphCodecError) as exc_nan:
        EvidenceNode.create(node_id="n1", kind="receipt", attributes={"score": float("nan")})
    assert exc_nan.value.reason == REASON_NON_FINITE_VALUE

    with pytest.raises(EvidenceGraphCodecError) as exc_ctrl:
        EvidenceNode.create(node_id="n1\x00evil", kind="receipt")
    assert exc_ctrl.value.reason == REASON_CONTROL_CHAR_FORBIDDEN

    with pytest.raises(EvidenceGraphCodecError) as exc_ext:
        detect_format_from_filename("graph.yaml")
    assert exc_ext.value.reason == REASON_UNSUPPORTED_FORMAT


def test_gai_codec_fail_closed_on_tampering_and_malformed_input() -> None:
    """`.gai` rejeita adulteração de digest, chave duplicada, schema incorreto e JSON inválido."""
    graph = _sample_evidence_graph()
    raw = encode_gai(graph)

    # Adulteração de 1 caractere no rótulo sem recalcular digest
    tampered = raw.replace("Recibo AFiR #1", "Recibo AFiR #2")
    with pytest.raises(EvidenceGraphCodecError) as exc_digest:
        decode_gai(tampered)
    assert exc_digest.value.reason == REASON_DIGEST_MISMATCH

    # Chave JSON duplicada
    dup_json = '{"format":"gai","format":"gai","format_version":"1"}'
    with pytest.raises(EvidenceGraphCodecError) as exc_dup:
        decode_gai(dup_json)
    assert exc_dup.value.reason == REASON_DUPLICATE_JSON_KEY

    # Versão de schema inválida
    env = json.loads(raw)
    env["schema_version"] = "arkhe.evidence_graph.legacy.v0"
    with pytest.raises(EvidenceGraphCodecError) as exc_schema:
        decode_gai(json.dumps(env))
    assert exc_schema.value.reason == REASON_INVALID_SCHEMA_VERSION

    # Envelope com chave extra
    env_extra = json.loads(raw)
    env_extra["schema_version"] = EVIDENCE_GRAPH_SCHEMA_VERSION
    env_extra["unexpected"] = True
    with pytest.raises(EvidenceGraphCodecError) as exc_extra:
        decode_gai(json.dumps(env_extra))
    assert exc_extra.value.reason == REASON_MALFORMED_GAI


def test_og_codec_fail_closed_on_tampering_and_ordering_violations() -> None:
    """`.og` rejeita linhas fora de ordem, digest adulterado, truncamento e lixo após END."""
    graph = _sample_evidence_graph()
    raw = encode_og(graph)
    lines = raw.splitlines()

    # Trocar ordem dos dois nós (viola ordenação canônica)
    n_indices = [i for i, line in enumerate(lines) if line.startswith("N\t")]
    assert len(n_indices) == 2
    swapped = list(lines)
    swapped[n_indices[0]], swapped[n_indices[1]] = swapped[n_indices[1]], swapped[n_indices[0]]
    with pytest.raises(EvidenceGraphCodecError) as exc_order:
        decode_og("\n".join(swapped) + "\n")
    assert exc_order.value.reason == REASON_UNORDERED_OG

    # Adulteração de digest no rodapé END
    bad_footer = list(lines)
    parts = bad_footer[-1].split("\t")
    parts[-1] = "0" * 64
    bad_footer[-1] = "\t".join(parts)
    with pytest.raises(EvidenceGraphCodecError) as exc_digest:
        decode_og("\n".join(bad_footer) + "\n")
    assert exc_digest.value.reason == REASON_DIGEST_MISMATCH

    # Truncamento (sem END)
    with pytest.raises(EvidenceGraphCodecError) as exc_trunc:
        decode_og("\n".join(lines[:-1]) + "\n")
    assert exc_trunc.value.reason == REASON_MALFORMED_OG

    # Conteúdo extra após END
    with pytest.raises(EvidenceGraphCodecError) as exc_extra:
        decode_og(raw + 'N\t"extra"\n')
    assert exc_extra.value.reason == REASON_MALFORMED_OG


def test_graphml_dot_fail_closed_consumer() -> None:
    """Teste consumidor: round-trip `.graphml`/`.dot` e rejeição fail-closed anti-XXE e anti-injeção DOT."""
    # Grafo com cargas hostis em rótulos/IDs para provar escape seguro sem perda de fidelidade
    hostile_label = 'n1"]; evil -> pwned [label="<b>xss</b>\r\n\\"'
    hostile_node = EvidenceNode.create(
        node_id='digraph" [color=red];',
        kind="claim",
        label=hostile_label,
        epistemic_state="CONJECTURE",
        content_digest=DIGEST_A,
        attributes={
            "html_payload": "<script>alert(1)</script>",
            "quotes": 'a\\"b',
            "flag": False,
        },
    )
    anchor_node = EvidenceNode.create(
        node_id="subgraph",
        kind="anchor",
        label="Âncora & <verificação>",
        epistemic_state="LEMMA",
    )
    edge = EvidenceEdge.create(
        edge_id="e-hostile-1",
        source='digraph" [color=red];',
        target="subgraph",
        relation="refutes",
        weight=0.5,
        attributes={"escaped": '"; } digraph evil {'},
    )
    graph = EvidenceGraph.create(
        graph_id='audit" }; digraph pwn {',
        nodes=(hostile_node, anchor_node),
        edges=(edge,),
        directed=True,
        metadata={"origin": "F0.4<xml>&\"'"},
    )

    assert detect_format_from_filename("export.graphml") is EvidenceGraphFormat.GRAPHML
    assert detect_format_from_filename("export.dot") is EvidenceGraphFormat.DOT

    # 1. Round-trip determinístico .graphml e equivalência com .gai / .og
    graphml_payload = encode_evidence_graph(graph, EvidenceGraphFormat.GRAPHML)
    assert "<!DOCTYPE" not in graphml_payload
    assert "<!ENTITY" not in graphml_payload
    graphml_decoded = decode_evidence_graph(graphml_payload, ".graphml")
    assert graphml_decoded == graph
    assert graphml_decoded.canonical_digest() == graph.canonical_digest()
    assert encode_graphml(graphml_decoded) == graphml_payload

    # 2. Round-trip determinístico .dot com escape seguro
    dot_payload = encode_evidence_graph(graph, EvidenceGraphFormat.DOT)
    # Verifica que escape_dot_string protege contrabarra + aspas + quebra de linha
    assert escape_dot_string('a\\"b\nc') == '"a\\\\\\"b\\nc"'
    dot_decoded = decode_evidence_graph(dot_payload, "dot")
    assert dot_decoded == graph
    assert dot_decoded.canonical_digest() == graph.canonical_digest()
    assert encode_dot(dot_decoded) == dot_payload
    # Equivalência completa entre os 4 codecs (.gai, .og, .graphml, .dot)
    assert (
        decode_gai(encode_gai(graph))
        == graphml_decoded
        == dot_decoded
        == decode_og(encode_og(graph))
    )

    # 3. Anti-XXE / Anti-DTD / Anti-Billion-Laughs fail-closed em .graphml
    xxe_file_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE graphml [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">'
        '<graph id="&xxe;" edgedefault="directed"/></graphml>'
    )
    with pytest.raises(EvidenceGraphCodecError) as exc_xxe:
        decode_graphml(xxe_file_payload)
    assert exc_xxe.value.reason == REASON_DTD_FORBIDDEN

    billion_laughs_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        "<!DOCTYPE lolz ["
        '<!ENTITY lol "lol">'
        '<!ENTITY lol2 "&lol;&lol;&lol;&lol;">'
        "]>\n"
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">'
        '<graph id="&lol2;" edgedefault="directed"/></graphml>'
    )
    with pytest.raises(EvidenceGraphCodecError) as exc_bomb:
        decode_graphml(billion_laughs_payload)
    assert exc_bomb.value.reason == REASON_DTD_FORBIDDEN

    xml_pi_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<?xml-stylesheet type="text/xsl" href="http://evil.invalid/x.xsl"?>\n'
        '<graphml xmlns="http://graphml.graphdrawing.org/xmlns"/>'
    )
    with pytest.raises(EvidenceGraphCodecError) as exc_pi:
        decode_graphml(xml_pi_payload)
    assert exc_pi.value.reason == REASON_XML_PI_FORBIDDEN

    deep_xml = '<?xml version="1.0" encoding="UTF-8"?>' + ("<a>" * 40) + ("</a>" * 40)
    with pytest.raises(EvidenceGraphCodecError) as exc_depth:
        decode_graphml(deep_xml)
    assert exc_depth.value.reason == REASON_XML_DEPTH_EXCEEDED

    # Adulteração de digest em .graphml
    tampered_graphml = graphml_payload.replace("refutes", "supports")
    with pytest.raises(EvidenceGraphCodecError) as exc_gml_digest:
        decode_graphml(tampered_graphml)
    assert exc_gml_digest.value.reason == REASON_DIGEST_MISMATCH

    # 4. Fail-closed em .dot contra rótulos HTML-like, injeção de subgraph/grafo extra e operador inválido
    dot_html_label = 'digraph "g1" { "n1" [label=<<b>injected</b>>, arkhe_kind="claim"]; }\n'
    with pytest.raises(EvidenceGraphCodecError) as exc_html:
        decode_dot(dot_html_label)
    assert exc_html.value.reason == REASON_DOT_HTML_LABEL_FORBIDDEN

    dot_subgraph_injection = 'digraph "g1" { subgraph cluster_evil { "a" -> "b"; } }\n'
    with pytest.raises(EvidenceGraphCodecError) as exc_sub:
        decode_dot(dot_subgraph_injection)
    assert exc_sub.value.reason == REASON_DOT_INJECTION_FORBIDDEN

    dot_trailing_graph = dot_payload + 'digraph "evil" {}\n'
    with pytest.raises(EvidenceGraphCodecError) as exc_trailing:
        decode_dot(dot_trailing_graph)
    assert exc_trailing.value.reason == REASON_DOT_INJECTION_FORBIDDEN

    dot_wrong_op = dot_payload.replace(" -> ", " -- ")
    with pytest.raises(EvidenceGraphCodecError) as exc_op:
        decode_dot(dot_wrong_op)
    assert exc_op.value.reason == REASON_MALFORMED_DOT

    dot_tampered = dot_payload.replace('label="refutes"', 'label="supports"')
    with pytest.raises(EvidenceGraphCodecError) as exc_dot_digest:
        decode_dot(dot_tampered)
    assert exc_dot_digest.value.reason == REASON_DIGEST_MISMATCH


def test_undirected_graph_roundtrip_across_all_four_codecs() -> None:
    """Valida round-trip determinístico de grafo não-direcionado nos 4 formatos."""
    n1 = EvidenceNode.create(node_id="alpha", kind="artifact", label="A")
    n2 = EvidenceNode.create(node_id="beta", kind="artifact", label="B")
    e1 = EvidenceEdge.create(
        edge_id="link-1", source="alpha", target="beta", relation="co_attested"
    )
    undirected = EvidenceGraph.create(
        graph_id="undirected-f04",
        nodes=(n1, n2),
        edges=(e1,),
        directed=False,
    )

    dot_text = encode_dot(undirected)
    assert dot_text.startswith('graph "undirected-f04" {')
    assert '"alpha" -- "beta"' in dot_text

    gml_text = encode_graphml(undirected)
    assert 'edgedefault="undirected"' in gml_text

    for fmt in EvidenceGraphFormat:
        encoded = encode_evidence_graph(undirected, fmt)
        decoded = decode_evidence_graph(encoded, fmt)
        assert decoded == undirected
        assert decoded.directed is False
        assert decoded.canonical_digest() == undirected.canonical_digest()


def test_codecs_reject_lone_surrogate_and_overflow_with_typed_error() -> None:
    """`decode_gai`, `decode_og` e `decode_graphml` rejeitam `\\ud800` e `1e309` com `EvidenceGraphCodecError`."""
    graph = _sample_evidence_graph()

    # 1. `.gai` — lone surrogate (\ud800) e overflow IEEE-754 (1e309)
    raw_gai = encode_gai(graph)
    with pytest.raises(EvidenceGraphCodecError) as exc_gai_surrogate:
        decode_gai(raw_gai.replace("Recibo AFiR #1", "\\ud800"))
    assert exc_gai_surrogate.value.reason == REASON_INVALID_UTF8

    with pytest.raises(EvidenceGraphCodecError) as exc_gai_overflow:
        decode_gai('{"overflow": 1e309}')
    assert exc_gai_overflow.value.reason == REASON_NON_FINITE_VALUE

    # 2. `.og` — lone surrogate (\ud800) e overflow IEEE-754 (1e309)
    raw_og = encode_og(graph)
    with pytest.raises(EvidenceGraphCodecError) as exc_og_surrogate:
        decode_og(raw_og.replace("Recibo AFiR #1", "\\ud800"))
    assert exc_og_surrogate.value.reason == REASON_INVALID_UTF8

    with pytest.raises(EvidenceGraphCodecError) as exc_og_overflow:
        decode_og(raw_og.replace('"evgraph-f0-4-audit-01"', "1e309", 1))
    assert exc_og_overflow.value.reason == REASON_NON_FINITE_VALUE

    # 3. `.graphml` — lone surrogate (\ud800) e overflow IEEE-754 (1e309)
    raw_gml = encode_graphml(graph)
    assert "F0.4" in raw_gml
    assert "0.975" in raw_gml

    with pytest.raises(EvidenceGraphCodecError) as exc_gml_surrogate:
        decode_graphml(raw_gml.replace("F0.4", "\\ud800"))
    assert exc_gml_surrogate.value.reason == REASON_INVALID_UTF8

    with pytest.raises(EvidenceGraphCodecError) as exc_gml_overflow:
        decode_graphml(raw_gml.replace("0.975", "1e309"))
    assert exc_gml_overflow.value.reason == REASON_NON_FINITE_VALUE


def test_gai_codec_strict_json_f01_negative_guards() -> None:
    """Valida que `decode_gai` herda as rejeições F0.1 de `strict_json_loads`."""
    # Colisão de chaves após normalização NFC (NFC vs NFD via escape \uXXXX)
    nfc_collision = '{"\\u00e9": 1, "e\\u0301": 2}'
    with pytest.raises(EvidenceGraphCodecError) as exc_nfc:
        decode_gai(nfc_collision)
    assert exc_nfc.value.reason == REASON_DUPLICATE_JSON_KEY

    # Overflow IEEE-754 (1e309) e constantes não finitas (NaN / Infinity / -Infinity)
    for bad_num in ("1e309", "-1e309", "NaN", "Infinity", "-Infinity"):
        with pytest.raises(EvidenceGraphCodecError) as exc_num:
            decode_gai(f'{{"format": "gai", "val": {bad_num}}}')
        assert exc_num.value.reason == REASON_NON_FINITE_VALUE

    # Surrogate UTF-16 isolado via escape JSON (\ud800)
    with pytest.raises(EvidenceGraphCodecError) as exc_surrogate:
        decode_gai('{"format": "\\ud800"}')
    assert exc_surrogate.value.reason == REASON_INVALID_UTF8

    # JSON sintaticamente malformado
    with pytest.raises(EvidenceGraphCodecError) as exc_syntax:
        decode_gai('{"format": ')
    assert exc_syntax.value.reason == REASON_MALFORMED_GAI


def test_usf_and_codec_modules_delegate_json_parsing_to_f01_strict_json_loads() -> None:
    """Guarda AST anti-regressão: proíbe `json.loads`/`json.load` direto nos 3 módulos de codec/USF."""
    runtime_dir = Path(__file__).resolve().parent.parent / "arkhe_runtime"
    target_modules = (
        runtime_dir / "evidence_graph_codecs.py",
        runtime_dir / "universal_systems_foundry_mvp_contracts.py",
        runtime_dir / "universal_systems_foundry_store.py",
    )

    forbidden_json_funcs = {"loads", "load"}
    violations: list[str] = []
    missing_f01_import: list[str] = []
    missing_strict_call: list[str] = []

    for module_path in target_modules:
        assert module_path.is_file(), f"Módulo esperado ausente: {module_path}"
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))

        json_module_aliases: set[str] = set()
        direct_loader_aliases: set[str] = set()
        imports_strict_from_f01 = False
        calls_strict_json_loads = False

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_module_aliases.add(alias.asname or "json")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "json":
                    for alias in node.names:
                        if alias.name in forbidden_json_funcs:
                            direct_loader_aliases.add(alias.asname or alias.name)
                elif node.module in {"arkhe_runtime.f01_jcs_core", "f01_jcs_core"}:
                    for alias in node.names:
                        if alias.name == "strict_json_loads":
                            imports_strict_from_f01 = True

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if (
                isinstance(func, ast.Attribute)
                and func.attr in forbidden_json_funcs
                and isinstance(func.value, ast.Name)
                and func.value.id in json_module_aliases
            ):
                violations.append(
                    f"{module_path.name}:{node.lineno}: chamada direta proibida a "
                    f"{func.value.id}.{func.attr}(...)"
                )
            elif isinstance(func, ast.Name) and func.id in direct_loader_aliases:
                violations.append(
                    f"{module_path.name}:{node.lineno}: chamada direta proibida a "
                    f"{func.id}(...) importada de json"
                )
            elif (
                isinstance(func, ast.Name)
                and func.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[0], ast.Name)
                and node.args[0].id in json_module_aliases
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value in forbidden_json_funcs
            ):
                violations.append(
                    f"{module_path.name}:{node.lineno}: acesso dinâmico proibido "
                    f"getattr({node.args[0].id}, {node.args[1].value!r})"
                )
            elif isinstance(func, ast.Name) and func.id == "strict_json_loads":
                calls_strict_json_loads = True
            elif isinstance(func, ast.Attribute) and func.attr == "strict_json_loads":
                calls_strict_json_loads = True

        if not imports_strict_from_f01:
            missing_f01_import.append(module_path.name)
        if not calls_strict_json_loads:
            missing_strict_call.append(module_path.name)

    assert not violations, (
        "Módulos de codec/contrato USF não podem invocar `json.loads` ou `json.load` diretamente; "
        f"delegue a `f01_jcs_core.strict_json_loads`. Violações AST: {violations}"
    )
    assert not missing_f01_import, (
        "Módulos de codec/contrato USF devem importar `strict_json_loads` de `f01_jcs_core`: "
        f"ausente em {missing_f01_import}"
    )
    assert not missing_strict_call, (
        "Módulos de codec/contrato USF devem invocar `strict_json_loads`: "
        f"ausente em {missing_strict_call}"
    )
