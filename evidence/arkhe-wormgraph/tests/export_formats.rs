//! Testes consumidores e de integração para exportação e validação determinística
//! dos 4 formatos integrados ao Evidence Graph (`WormGraph`, F0.4):
//! `.og`, `.graphml`, `.dot` e `.gai`.

use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceReader},
    Digest32,
};
use arkhe_wormgraph::{
    export::{
        DotFormat, EvidenceGraphRoundTrip, EvidenceGraphValidator, GaiFormat, GraphExportError,
        GraphExportFormat, GraphMlFormat, OgFormat,
    },
    WormGraph, KIND_EVAL_RESULT, KIND_PREREG_MANIFEST,
};

async fn build_sample_wormgraph() -> (WormGraph, Digest32, Digest32, Digest32) {
    let graph = WormGraph::new();

    // Nó 1: manifesto de pré-registro (raiz causal)
    let prereg = WormGraph::build_canonical_envelope(
        KIND_PREREG_MANIFEST,
        Digest32::blake3(b"test:subject\0", b"prereg"),
        Digest32::blake3(b"test:payload\0", b"prereg-body"),
        Some(Digest32::blake3(b"test:policy\0", b"policy-v1")),
        vec![],
    );
    let prereg_id = graph.append_verified(prereg).await.unwrap();

    // Nó 2: recibo com caracteres adversariais em `kind` para testar escape seguro
    // em Markdown (.og), XML (.graphml), Graphviz (.dot) e JSON (.gai).
    let adversarial_kind = "Action<Gate>&\"Quote\"`Tick`\\Slash]; evil -> pwn [label=\"x";
    let step = WormGraph::build_canonical_envelope(
        adversarial_kind,
        Digest32::blake3(b"test:subject\0", b"step-1"),
        Digest32::blake3(b"test:payload\0", b"step-1-body"),
        None,
        vec![prereg_id],
    );
    let step_id = graph.append_verified(step).await.unwrap();

    // Nó 3: resultado de avaliação com múltiplos pais causais (DAG não-trivial).
    let eval = WormGraph::build_canonical_envelope(
        KIND_EVAL_RESULT,
        Digest32::blake3(b"test:subject\0", b"eval-1"),
        Digest32::blake3(b"test:payload\0", b"eval-1-body"),
        Some(Digest32::blake3(b"test:policy\0", b"policy-v1")),
        vec![step_id, prereg_id],
    );
    let eval_id = graph.append_verified(eval).await.unwrap();

    (graph, prereg_id, step_id, eval_id)
}

#[tokio::test]
async fn consumer_all_four_formats_export_deterministically_and_validate_end_to_end() {
    // Grafo vazio falha fechado.
    let empty = WormGraph::new();
    assert!(matches!(
        empty.export_graph(GraphExportFormat::Og).await,
        Err(GraphExportError::EmptyGraph)
    ));

    let (graph, _prereg_id, _step_id, _eval_id) = build_sample_wormgraph().await;
    let expected_root = graph.mmr_root().await;

    for format in [
        GraphExportFormat::Og,
        GraphExportFormat::GraphMl,
        GraphExportFormat::Dot,
        GraphExportFormat::Gai,
    ] {
        let first = graph
            .export_graph(format)
            .await
            .expect("primeira exportação");
        let second = graph
            .export_graph(format)
            .await
            .expect("segunda exportação");

        assert_eq!(
            first.content, second.content,
            "exportação {format} deve ser byte-a-byte determinística"
        );
        assert_eq!(first.content_digest, second.content_digest);
        assert_eq!(first.schema_version, format.schema_version());
        assert_eq!(first.mmr_root, expected_root);
        assert_eq!(first.node_count, 3);
        assert_eq!(first.edge_count, 3);

        let report = WormGraph::validate_graph_export(format, &first.content)
            .expect("artefato exportado deve passar na validação fail-closed");
        assert_eq!(report.format, format);
        assert_eq!(report.schema_version, format.schema_version());
        assert_eq!(report.content_digest, first.content_digest);
        assert_eq!(report.mmr_root, expected_root);
        assert_eq!(report.node_count, 3);
        assert_eq!(report.edge_count, 3);
        assert!(report.verified_referential_integrity);
    }
}

#[tokio::test]
async fn consumer_og_rejects_broken_frontmatter_dangling_references_and_tampering() {
    let (graph, _prereg_id, _step_id, _eval_id) = build_sample_wormgraph().await;
    let artifact = graph
        .export_graph(GraphExportFormat::Og)
        .await
        .expect("export .og");

    assert!(artifact.content.starts_with("---\nschema: arkhe-og-v1\n"));
    assert!(artifact.content.contains("## Objects\n\n"));
    assert!(artifact.content.contains("## References\n\n"));

    // 1. Frontmatter ausente falha fechado.
    assert!(matches!(
        OgFormat.validate("# sem frontmatter\n"),
        Err(GraphExportError::MalformedFormat {
            format: GraphExportFormat::Og,
            ..
        })
    ));

    // 2. Campo desconhecido no frontmatter falha fechado.
    let unknown_field = artifact.content.replacen(
        "schema: arkhe-og-v1\n",
        "schema: arkhe-og-v1\ninjected: true\n",
        1,
    );
    assert!(matches!(
        OgFormat.validate(&unknown_field),
        Err(GraphExportError::MalformedFormat {
            format: GraphExportFormat::Og,
            ..
        })
    ));

    // 3. Versão de schema incompatível falha fechado.
    let bad_schema = artifact
        .content
        .replacen("schema: arkhe-og-v1", "schema: arkhe-og-v999", 1);
    assert!(matches!(
        OgFormat.validate(&bad_schema),
        Err(GraphExportError::SchemaVersionMismatch {
            format: GraphExportFormat::Og,
            ..
        })
    ));

    // 4. Referência [[object:...]] órfã em ## References falha fechado.
    let orphan_hash = Digest32([0xee; 32]).to_hex();
    let dangling_ref = format!(
        "{}- [[object:{orphan_hash}]] --(causal_parent)--> [[object:{orphan_hash}]]\n",
        artifact
            .content
            .replacen("edge_count: 3", "edge_count: 4", 1)
    );
    assert!(OgFormat.validate(&dangling_ref).is_err());

    // 5. Adulteração de `kind` quebra recomputação do record_hash canônico.
    let tampered_kind = artifact
        .content
        .replacen(KIND_EVAL_RESULT, "eval-tampered", 1);
    assert!(matches!(
        OgFormat.validate(&tampered_kind),
        Err(GraphExportError::EnvelopeDigestMismatch { .. })
    ));

    // 6. Adulteração de `graph_digest` falha fechado.
    let tampered_digest = artifact.content.replacen(
        "graph_digest: ",
        &format!("graph_digest: {}\n# ", "f".repeat(64)),
        1,
    );
    assert!(OgFormat.validate(&tampered_digest).is_err());
}

#[tokio::test]
async fn consumer_graphml_rejects_xxe_external_entities_and_referential_tampering_fail_closed() {
    let (graph, _prereg_id, _step_id, _eval_id) = build_sample_wormgraph().await;
    let artifact = graph
        .export_graph(GraphExportFormat::GraphMl)
        .await
        .expect("export .graphml");

    // 1. Vetor clássico de XXE com DOCTYPE + ENTITY SYSTEM file://
    let xxe_doctype = artifact.content.replacen(
        "<graphml",
        "<!DOCTYPE graphml [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>\n<graphml",
        1,
    );
    assert!(matches!(
        GraphMlFormat.validate(&xxe_doctype),
        Err(GraphExportError::UnsafeXmlConstruct { .. })
    ));

    // 2. Vetor Billion Laughs / entidade customizada &lol;
    let custom_entity = artifact
        .content
        .replacen(KIND_PREREG_MANIFEST, "prereg-&lol;", 1);
    assert!(matches!(
        GraphMlFormat.validate(&custom_entity),
        Err(GraphExportError::UnsafeXmlConstruct { .. })
    ));

    // 3. Vetor de entidade numérica (smuggling de caracteres)
    let numeric_entity = artifact
        .content
        .replacen(KIND_PREREG_MANIFEST, "prereg-&#x3c;", 1);
    assert!(matches!(
        GraphMlFormat.validate(&numeric_entity),
        Err(GraphExportError::UnsafeXmlConstruct { .. })
    ));

    // 4. Vetor CDATA proibido
    let cdata = artifact
        .content
        .replacen(KIND_PREREG_MANIFEST, "<![CDATA[prereg-manifest]]>", 1);
    assert!(matches!(
        GraphMlFormat.validate(&cdata),
        Err(GraphExportError::UnsafeXmlConstruct { .. })
    ));

    // 5. Vetor de esquema externo (https:// ou http:// não-canônico)
    let external_http = artifact.content.replacen(
        "http://graphml.graphdrawing.org/xmlns",
        "http://evil.invalid/graphml.dtd",
        1,
    );
    assert!(matches!(
        GraphMlFormat.validate(&external_http),
        Err(GraphExportError::UnsafeXmlConstruct { .. })
    ));

    // 6. Vetor de processing instruction adicional
    let extra_pi = artifact.content.replacen(
        "<graphml",
        "<?xml-stylesheet type=\"text/xsl\" href=\"evil.xsl\"?>\n<graphml",
        1,
    );
    assert!(matches!(
        GraphMlFormat.validate(&extra_pi),
        Err(GraphExportError::UnsafeXmlConstruct { .. })
    ));

    // 7. Aresta apontando para nó inexistente (integridade referencial)
    let missing_id = Digest32([0xab; 32]).to_hex();
    let dangling_edge = artifact.content.replacen(
        "  </graph>",
        &format!(
            "    <edge id=\"e_99\" source=\"n_{missing_id}\" target=\"n_{missing_id}\">\n      <data key=\"d_relation\">causal_parent</data>\n    </edge>\n  </graph>"
        ),
        1,
    );
    assert!(GraphMlFormat.validate(&dangling_edge).is_err());

    // 8. Adulteração de payload de nó quebra verificação do record_hash
    let tampered = artifact
        .content
        .replacen(KIND_EVAL_RESULT, "eval-forged", 1);
    assert!(matches!(
        GraphMlFormat.validate(&tampered),
        Err(GraphExportError::EnvelopeDigestMismatch { .. })
    ));
}

#[tokio::test]
async fn consumer_dot_escapes_adversarial_labels_and_rejects_injection_fail_closed() {
    let (graph, _prereg_id, _step_id, _eval_id) = build_sample_wormgraph().await;
    let artifact = graph
        .export_graph(GraphExportFormat::Dot)
        .await
        .expect("export .dot");

    // Confirma que aspas e barra invertida do kind adversarial foram escapadas de forma segura.
    assert!(artifact.content.contains("\\\"Quote\\\""));
    assert!(artifact.content.contains("\\\\Slash"));

    // 1. Injeção de declaração extra de nó/aresta maliciosa falha fechado.
    let injected_stmt =
        artifact
            .content
            .replacen("}\n", "  \"evil\" -> \"pwn\" [label=\"injected\"];\n}\n", 1);
    assert!(matches!(
        DotFormat.validate(&injected_stmt),
        Err(GraphExportError::UnsafeDotInput { .. })
    ));

    // 2. Rótulo HTML-like `<...>` falha fechado.
    let html_label =
        artifact
            .content
            .replacen("relation=\"causal_parent\"", "relation=<<b>causal</b>>", 1);
    assert!(matches!(
        DotFormat.validate(&html_label),
        Err(GraphExportError::UnsafeDotInput { .. })
    ));

    // 3. Caractere de controle / NUL falha fechado.
    let with_nul = format!("{}\0", artifact.content);
    assert!(matches!(
        DotFormat.validate(&with_nul),
        Err(GraphExportError::UnsafeDotInput { .. })
    ));

    // 4. Adulteração de `kind` quebra integridade criptográfica do envelope.
    let tampered_kind = artifact.content.replacen(
        &format!("kind=\"{KIND_EVAL_RESULT}\""),
        "kind=\"eval-tampered\"",
        1,
    );
    assert!(matches!(
        DotFormat.validate(&tampered_kind),
        Err(GraphExportError::EnvelopeDigestMismatch { .. })
    ));

    // 5. Adulteração somente de `label` quebra determinismo canônico.
    let tampered_label = artifact.content.replacen(
        &format!("label=\"{KIND_EVAL_RESULT}"),
        "label=\"eval-tampered",
        1,
    );
    assert!(matches!(
        DotFormat.validate(&tampered_label),
        Err(GraphExportError::IntegrityDigestMismatch {
            format: GraphExportFormat::Dot,
            ..
        })
    ));
}

#[tokio::test]
async fn consumer_gai_roundtrip_reconstructs_wormgraph_with_exact_mmr_root_and_rejects_tampering() {
    let (original_graph, prereg_id, step_id, eval_id) = build_sample_wormgraph().await;
    let original_snapshot = original_graph
        .export_snapshot()
        .await
        .expect("snapshot original");

    let gai_artifact = original_graph
        .export_graph(GraphExportFormat::Gai)
        .await
        .expect("export .gai");

    // 1. Round-trip para EvidenceGraphSnapshot preserva todos os nós, arestas e MMR.
    let decoded_snapshot = GaiFormat
        .decode_snapshot(&gai_artifact.content)
        .expect("decode_snapshot .gai");
    assert_eq!(decoded_snapshot, original_snapshot);

    // 2. Round-trip completo para novo WormGraph preserva exatamente mmr_root, mmr_leaf_count e envelopes.
    let rebuilt_graph = GaiFormat
        .import_into_wormgraph(&gai_artifact.content)
        .await
        .expect("import_into_wormgraph .gai");
    assert_eq!(
        rebuilt_graph.mmr_root().await,
        original_graph.mmr_root().await
    );
    assert_eq!(
        rebuilt_graph.mmr_len().await,
        original_graph.mmr_len().await
    );
    for id in [prereg_id, step_id, eval_id] {
        assert_eq!(
            rebuilt_graph.get(id).await.unwrap(),
            original_graph.get(id).await.unwrap()
        );
    }

    // 3. Re-exportar o WormGraph reconstruído em todos os 4 formatos produz saída byte-a-byte idêntica.
    for format in [
        GraphExportFormat::Og,
        GraphExportFormat::GraphMl,
        GraphExportFormat::Dot,
        GraphExportFormat::Gai,
    ] {
        let a = original_graph.export_graph(format).await.unwrap();
        let b = rebuilt_graph.export_graph(format).await.unwrap();
        assert_eq!(a.content, b.content);
        assert_eq!(a.content_digest, b.content_digest);
    }

    // 4. Campo desconhecido no JSON .gai é rejeitado por #[serde(deny_unknown_fields)].
    let unknown_field =
        gai_artifact
            .content
            .replacen("\"schema\":", "\"unexpected\": 1,\n  \"schema\":", 1);
    assert!(matches!(
        GaiFormat.validate(&unknown_field),
        Err(GraphExportError::MalformedFormat {
            format: GraphExportFormat::Gai,
            ..
        })
    ));

    // 5. Adulteração de `integrity_digest` falha fechado.
    let mut doc: serde_json::Value = serde_json::from_str(&gai_artifact.content).unwrap();
    doc["integrity_digest"] = serde_json::Value::String("a".repeat(64));
    let bad_digest = serde_json::to_string_pretty(&doc).unwrap();
    assert!(matches!(
        GaiFormat.validate(&bad_digest),
        Err(GraphExportError::IntegrityDigestMismatch {
            format: GraphExportFormat::Gai,
            ..
        })
    ));

    // 6. Violação de integridade referencial: evidência órfã / nó apontando para evidência ausente.
    let mut doc_missing_ev: arkhe_wormgraph::export::GaiDocument =
        serde_json::from_str(&gai_artifact.content).unwrap();
    doc_missing_ev.evidences.pop();
    // Mesmo que o atacante tente recomputar nada ou envie payload inconsistente, deve falhar fechado.
    let broken_ev_json = serde_json::to_string_pretty(&doc_missing_ev).unwrap();
    assert!(GaiFormat.validate(&broken_ev_json).is_err());

    // 7. Violação de integridade referencial: aresta órfã adicionada sem correspondente em causal_parents.
    let mut doc_extra_edge: arkhe_wormgraph::export::GaiDocument =
        serde_json::from_str(&gai_artifact.content).unwrap();
    doc_extra_edge.edges.push(arkhe_wormgraph::export::GaiEdge {
        from: eval_id.to_hex(),
        to: prereg_id.to_hex(),
        relation: "causal_parent".to_string(),
    });
    let broken_edge_json = serde_json::to_string_pretty(&doc_extra_edge).unwrap();
    assert!(GaiFormat.validate(&broken_edge_json).is_err());
}
