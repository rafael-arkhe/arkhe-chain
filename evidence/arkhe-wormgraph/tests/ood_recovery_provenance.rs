use arkhe_core::{evidence::EvidenceCommitter, Digest32};
use arkhe_wormgraph::{
    episodic::{
        BoundedEpisodeWindowConfig, EpisodicReceiptIndex, EpisodicReceiptMetadata,
        OnChainAnchorRef, OodRecoveryEdge, OodRecoveryProvenanceReader, OodRecoveryQuery,
        OOD_FAULT_ENVELOPE_KIND, OOD_RECOVERY_DECISION_ENVELOPE_KIND,
        OOD_VERIFIED_STATE_ENVELOPE_KIND,
    },
    WormGraph,
};
use std::sync::Arc;

fn digest_for(tag: &[u8], idx: u64) -> Digest32 {
    Digest32::blake3(tag, &idx.to_le_bytes())
}

async fn anchor_envelope_onchain(graph: &WormGraph, record_hash: Digest32, tx_seq: u64) {
    let mmr_root = graph.mmr_root().await;
    let mmr_leaf_count = graph.mmr_len().await as u64;
    let proof = graph
        .generate_inclusion_proof(record_hash)
        .await
        .expect("gerar prova de inclusão MMR para envelope admitido");
    graph
        .mark_onchain_anchored(
            record_hash,
            OnChainAnchorRef {
                mmr_leaf_count,
                mmr_root,
                action_gate_receipt_hash: Some(digest_for(b"ood:action_gate\0", tx_seq)),
                evm_tx_hash: format!("0x{:064x}", tx_seq),
                evm_block_number: Some(5_000 + tx_seq),
                inclusion_proof: Some(proof),
            },
        )
        .await
        .expect("ancorar envelope verificado on-chain");
}

#[tokio::test]
async fn links_ood_fault_to_verified_autonomous_recovery() {
    let graph = Arc::new(WormGraph::new());
    let config = BoundedEpisodeWindowConfig::new(16, 64 * 1024, 8)
        .expect("configuração válida da BoundedEpisodeWindow");
    let index = EpisodicReceiptIndex::with_window_config(Arc::clone(&graph), config)
        .expect("índice episódico com janela limitada");

    // 1. Cadeia causal completa e válida:
    //    OodFault -> OodRecoveryDecision -> OodVerifiedState
    let ood_fault_env = WormGraph::build_canonical_envelope(
        OOD_FAULT_ENVELOPE_KIND,
        digest_for(b"ood:fault:subject\0", 1),
        digest_for(b"ood:fault:payload\0", 1),
        Some(digest_for(b"ood:policy\0", 1)),
        vec![],
    );
    let ood_fault_hash = graph
        .append_verified(ood_fault_env)
        .await
        .expect("admitir nó de anomalia OOD");

    let recovery_decision_env = WormGraph::build_canonical_envelope(
        OOD_RECOVERY_DECISION_ENVELOPE_KIND,
        digest_for(b"ood:decision:subject\0", 1),
        digest_for(b"ood:decision:payload\0", 1),
        Some(digest_for(b"ood:policy\0", 1)),
        vec![ood_fault_hash],
    );
    let recovery_decision_hash = graph
        .append_verified(recovery_decision_env)
        .await
        .expect("admitir decisão de recuperação vinculada à anomalia OOD");

    let verified_state_env = WormGraph::build_canonical_envelope(
        OOD_VERIFIED_STATE_ENVELOPE_KIND,
        digest_for(b"ood:verified:subject\0", 1),
        digest_for(b"ood:verified:payload\0", 1),
        Some(digest_for(b"ood:policy\0", 1)),
        vec![recovery_decision_hash],
    );
    let verified_state_hash = graph
        .append_verified(verified_state_env)
        .await
        .expect("admitir estado verificado vinculado à decisão de recuperação");

    let edge = OodRecoveryEdge::new(ood_fault_hash, recovery_decision_hash, verified_state_hash)
        .expect("construir aresta tipada OodRecoveryEdge");

    let recorded = index
        .record_ood_recovery_edge(
            edge,
            EpisodicReceiptMetadata {
                goal: Some("OOD_AUTONOMOUS_RECOVERY".into()),
                anchor_state: Some("VERIFIED_NOMINAL".into()),
                action: Some("RESTORE_SAFE_ENVELOPE".into()),
                outcome: Some("RECOVERED".into()),
                ..EpisodicReceiptMetadata::default()
            },
        )
        .await
        .expect("persistir OodRecoveryEdge com cadeia causal íntegra");

    assert_eq!(recorded.edge, edge);
    assert_eq!(recorded.edge_digest, edge.edge_digest());
    assert_eq!(recorded.ood_fault_kind, OOD_FAULT_ENVELOPE_KIND);
    assert_eq!(
        recorded.recovery_decision_kind,
        OOD_RECOVERY_DECISION_ENVELOPE_KIND
    );
    assert_eq!(
        recorded.verified_state_kind,
        OOD_VERIFIED_STATE_ENVELOPE_KIND
    );
    assert!(
        !recorded.is_onchain_finalized(),
        "antes da ancoragem on-chain, o registro não pode constar como finalizado"
    );
    assert_eq!(index.window_stats().await.ood_recovery_edges, 1);

    // Consulta padrão é fail-closed (`require_onchain_finality = true`): não retorna antes da ancoragem.
    let before_anchor = index
        .query_ood_recoveries(&OodRecoveryQuery {
            ood_fault_hash: Some(ood_fault_hash),
            ..Default::default()
        })
        .await
        .expect("consulta fail-closed antes da ancoragem");
    assert!(
        before_anchor.is_empty(),
        "recuperação sem finalização on-chain deve ser omitida quando require_onchain_finality=true"
    );

    // Ancora o estado verificado on-chain com prova de inclusão MMR válida.
    anchor_envelope_onchain(&graph, verified_state_hash, 1).await;

    // Consulta verificável por cada ponta da cadeia causal.
    let by_fault = index
        .query_ood_recoveries(&OodRecoveryQuery {
            ood_fault_hash: Some(ood_fault_hash),
            require_onchain_finality: true,
            limit: 8,
            ..Default::default()
        })
        .await
        .expect("consultar cadeia por ood_fault_hash");
    assert_eq!(by_fault.len(), 1);
    assert_eq!(by_fault[0].edge, edge);
    assert!(by_fault[0].is_onchain_finalized());

    let by_decision = index
        .query_ood_recoveries(&OodRecoveryQuery {
            recovery_decision_hash: Some(recovery_decision_hash),
            require_onchain_finality: true,
            limit: 8,
            ..Default::default()
        })
        .await
        .expect("consultar cadeia por recovery_decision_hash");
    assert_eq!(by_decision, by_fault);

    let verified_chain = index
        .verify_ood_recovery_chain(verified_state_hash)
        .await
        .expect("verificar cadeia por verified_state_hash")
        .expect("cadeia indexada deve estar presente e válida");
    assert_eq!(verified_chain, by_fault[0]);

    // 2. Rejeição fail-closed: nó de anomalia OOD inexistente no WormGraph.
    let missing_fault_hash = digest_for(b"ood:missing_fault\0", 99);
    let orphan_edge = OodRecoveryEdge::new(
        missing_fault_hash,
        recovery_decision_hash,
        verified_state_hash,
    )
    .expect("hashes sintaticamente distintos");
    let err = index
        .record_ood_recovery_edge(orphan_edge, EpisodicReceiptMetadata::default())
        .await
        .expect_err("deve rejeitar recuperação cujo nó de anomalia OOD não existe");
    assert!(
        err.contains("anomalia OOD inexistente"),
        "mensagem de erro inesperada: {err}"
    );

    // 3. Rejeição fail-closed: nó existente no WormGraph que NÃO é uma anomalia OOD.
    let non_ood_env = WormGraph::build_canonical_envelope(
        "WorkIntent",
        digest_for(b"non_ood:subject\0", 2),
        digest_for(b"non_ood:payload\0", 2),
        None,
        vec![],
    );
    let non_ood_hash = graph
        .append_verified(non_ood_env)
        .await
        .expect("admitir nó não-OOD");
    let decision_from_non_ood_env = WormGraph::build_canonical_envelope(
        OOD_RECOVERY_DECISION_ENVELOPE_KIND,
        digest_for(b"non_ood:decision:subject\0", 2),
        digest_for(b"non_ood:decision:payload\0", 2),
        None,
        vec![non_ood_hash],
    );
    let decision_from_non_ood_hash = graph
        .append_verified(decision_from_non_ood_env)
        .await
        .expect("admitir decisão ligada a WorkIntent");
    let verified_from_non_ood_env = WormGraph::build_canonical_envelope(
        OOD_VERIFIED_STATE_ENVELOPE_KIND,
        digest_for(b"non_ood:verified:subject\0", 2),
        digest_for(b"non_ood:verified:payload\0", 2),
        None,
        vec![decision_from_non_ood_hash],
    );
    let verified_from_non_ood_hash = graph
        .append_verified(verified_from_non_ood_env)
        .await
        .expect("admitir estado ligado a decisão não-OOD");

    let fake_fault_edge = OodRecoveryEdge::new(
        non_ood_hash,
        decision_from_non_ood_hash,
        verified_from_non_ood_hash,
    )
    .expect("hashes distintos");
    let err = index
        .record_ood_recovery_edge(fake_fault_edge, EpisodicReceiptMetadata::default())
        .await
        .expect_err("deve rejeitar recuperação vinculada a nó cujo kind != OodFault");
    assert!(
        err.contains("não é uma anomalia OOD válida"),
        "mensagem de erro inesperada: {err}"
    );

    // 4. Rejeição fail-closed: decisão de recuperação sem vínculo causal com o nó OodFault existente.
    let unlinked_decision_env = WormGraph::build_canonical_envelope(
        OOD_RECOVERY_DECISION_ENVELOPE_KIND,
        digest_for(b"unlinked:decision:subject\0", 3),
        digest_for(b"unlinked:decision:payload\0", 3),
        None,
        vec![], // Sem pai causal apontando para ood_fault_hash!
    );
    let unlinked_decision_hash = graph
        .append_verified(unlinked_decision_env)
        .await
        .expect("admitir decisão sem pai causal OOD");
    let unlinked_verified_env = WormGraph::build_canonical_envelope(
        OOD_VERIFIED_STATE_ENVELOPE_KIND,
        digest_for(b"unlinked:verified:subject\0", 3),
        digest_for(b"unlinked:verified:payload\0", 3),
        None,
        vec![unlinked_decision_hash],
    );
    let unlinked_verified_hash = graph
        .append_verified(unlinked_verified_env)
        .await
        .expect("admitir estado ligado a decisão sem anomalia OOD");

    let broken_fault_link = OodRecoveryEdge::new(
        ood_fault_hash,
        unlinked_decision_hash,
        unlinked_verified_hash,
    )
    .expect("hashes distintos");
    let err = index
        .record_ood_recovery_edge(broken_fault_link, EpisodicReceiptMetadata::default())
        .await
        .expect_err("deve rejeitar decisão de recuperação sem vínculo causal ao OodFault");
    assert!(
        err.contains("sem vínculo causal com o nó de anomalia OOD"),
        "mensagem de erro inesperada: {err}"
    );

    // 5. Rejeição fail-closed: estado verificado sem vínculo causal com a decisão de recuperação.
    let detached_verified_env = WormGraph::build_canonical_envelope(
        OOD_VERIFIED_STATE_ENVELOPE_KIND,
        digest_for(b"detached:verified:subject\0", 4),
        digest_for(b"detached:verified:payload\0", 4),
        None,
        vec![ood_fault_hash], // Pula recovery_decision_hash!
    );
    let detached_verified_hash = graph
        .append_verified(detached_verified_env)
        .await
        .expect("admitir estado sem vínculo à decisão de recuperação");

    let broken_decision_link = OodRecoveryEdge::new(
        ood_fault_hash,
        recovery_decision_hash,
        detached_verified_hash,
    )
    .expect("hashes distintos");
    let err = index
        .record_ood_recovery_edge(broken_decision_link, EpisodicReceiptMetadata::default())
        .await
        .expect_err("deve rejeitar estado verificado sem vínculo causal à decisão de recuperação");
    assert!(
        err.contains("sem vínculo causal com a decisão de recuperação"),
        "mensagem de erro inesperada: {err}"
    );

    // Nenhuma tentativa rejeitada pode poluir os índices da BoundedEpisodeWindow.
    assert_eq!(index.window_stats().await.ood_recovery_edges, 1);
    assert!(index
        .verify_ood_recovery_chain(unlinked_verified_hash)
        .await
        .expect("consulta de hash não indexado")
        .is_none());
    assert!(index
        .verify_ood_recovery_chain(detached_verified_hash)
        .await
        .expect("consulta de hash não indexado")
        .is_none());
}

fn assert_rejects_unknown_field<T>(label: &str, value: &T)
where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let clean = serde_json::to_value(value).expect("serializar fixture F0.1");
    let roundtrip: T =
        serde_json::from_value(clean.clone()).expect("desserializar fixture F0.1 válida");
    assert_eq!(
        &roundtrip, value,
        "round-trip JSON deve preservar {label} intacto"
    );

    let mut polluted = clean;
    polluted
        .as_object_mut()
        .expect("fixture F0.1 deve serializar como objeto JSON")
        .insert(
            "__unexpected_f01_field".to_string(),
            serde_json::Value::Bool(true),
        );

    let err = serde_json::from_value::<T>(polluted)
        .expect_err(&format!("{label} deve rejeitar campo desconhecido (F0.1)"));
    let msg = err.to_string();
    assert!(
        msg.contains("unknown field") || msg.contains("__unexpected_f01_field"),
        "erro inesperado ao rejeitar campo desconhecido em {label}: {msg}"
    );
}

#[test]
fn f01_episodic_receipts_reject_unknown_fields() {
    use arkhe_wormgraph::episodic::{
        AnchoredReceiptRecord, EpisodePageCursor, EpisodeWindowPage, EpisodeWindowStats,
        EpisodicEvalRecord, EpisodicReceiptQuery, EvalResultReceipt, PreregManifestReceipt,
        SignedPreregManifest, VerifiedOodRecoveryRecord,
    };
    use ed25519_dalek::SigningKey;

    let d1 = digest_for(b"f01:d1\0", 1);
    let d2 = digest_for(b"f01:d2\0", 2);
    let d3 = digest_for(b"f01:d3\0", 3);
    let d4 = digest_for(b"f01:d4\0", 4);

    assert_rejects_unknown_field(
        "PreregManifestReceipt",
        &PreregManifestReceipt {
            subject: d1,
            payload_digest: d2,
            policy_digest: Some(d3),
            causal_parents: vec![d4],
        },
    );

    assert_rejects_unknown_field(
        "EvalResultReceipt",
        &EvalResultReceipt {
            prereg_manifest_hash: d1,
            subject: d2,
            payload_digest: d3,
            policy_digest: Some(d4),
            additional_causal_parents: vec![],
        },
    );

    assert_rejects_unknown_field(
        "EpisodicReceiptQuery",
        &EpisodicReceiptQuery {
            goal: Some("OOD_RECOVERY".into()),
            anchor_state: Some("VERIFIED".into()),
            causal_parent: Some(d1),
            require_onchain_finality: true,
            limit: 16,
        },
    );

    let metadata = EpisodicReceiptMetadata {
        goal: Some("OOD_RECOVERY".into()),
        anchor_state: Some("VERIFIED".into()),
        action: Some("CONTAIN".into()),
        outcome: Some("OK".into()),
        prereg_manifest_hash: Some(d1),
    };
    assert_rejects_unknown_field("EpisodicReceiptMetadata", &metadata);

    assert_rejects_unknown_field(
        "OnChainAnchorRef",
        &OnChainAnchorRef {
            mmr_leaf_count: 1,
            mmr_root: d1,
            action_gate_receipt_hash: Some(d2),
            evm_tx_hash: format!("0x{:064x}", 1),
            evm_block_number: Some(42),
            inclusion_proof: None,
        },
    );

    let anchored_record = AnchoredReceiptRecord {
        record_hash: d1.to_hex(),
        kind: OOD_VERIFIED_STATE_ENVELOPE_KIND.into(),
        goal: Some("OOD_RECOVERY".into()),
        anchor_state: Some("VERIFIED".into()),
        action: Some("CONTAIN".into()),
        outcome: Some("OK".into()),
        prereg_manifest_hash: Some(d2.to_hex()),
        causal_parents: vec![d3.to_hex()],
        mmr_leaf_count: Some(1),
        mmr_root: Some(d4.to_hex()),
        action_gate_receipt_hash: Some(d2.to_hex()),
        evm_tx_hash: Some(format!("0x{:064x}", 2)),
        evm_block_number: Some(99),
        finalized_onchain: true,
    };
    assert_rejects_unknown_field("AnchoredReceiptRecord", &anchored_record);

    let edge = OodRecoveryEdge::new(d1, d2, d3).expect("aresta OOD válida");
    assert_rejects_unknown_field("OodRecoveryEdge", &edge);

    assert_rejects_unknown_field(
        "OodRecoveryQuery",
        &OodRecoveryQuery {
            ood_fault_hash: Some(d1),
            recovery_decision_hash: Some(d2),
            verified_state_hash: Some(d3),
            require_onchain_finality: true,
            limit: 8,
        },
    );

    assert_rejects_unknown_field(
        "VerifiedOodRecoveryRecord",
        &VerifiedOodRecoveryRecord {
            edge,
            edge_digest: edge.edge_digest(),
            ood_fault_kind: OOD_FAULT_ENVELOPE_KIND.into(),
            recovery_decision_kind: OOD_RECOVERY_DECISION_ENVELOPE_KIND.into(),
            verified_state_kind: OOD_VERIFIED_STATE_ENVELOPE_KIND.into(),
            mmr_leaf_count: Some(3),
            mmr_root: Some(d4.to_hex()),
            action_gate_receipt_hash: Some(d2.to_hex()),
            evm_tx_hash: Some(format!("0x{:064x}", 3)),
            evm_block_number: Some(100),
            finalized_onchain: true,
        },
    );

    let signing_key = SigningKey::from_bytes(&[7u8; 32]);
    assert_rejects_unknown_field(
        "SignedPreregManifest",
        &SignedPreregManifest::sign(d1, d2, Some(d3), 1_700_000_000, &signing_key),
    );

    assert_rejects_unknown_field(
        "EpisodicEvalRecord",
        &EpisodicEvalRecord {
            prereg_manifest_hash: d1,
            eval_timestamp: 1_700_000_100,
            subject: d2,
            payload_digest: d3,
            policy_digest: Some(d4),
            extra_causal_parents: vec![],
            metadata,
        },
    );

    assert_rejects_unknown_field(
        "BoundedEpisodeWindowConfig",
        &BoundedEpisodeWindowConfig::default(),
    );

    let cursor = EpisodePageCursor { before_sequence: 7 };
    assert_rejects_unknown_field("EpisodePageCursor", &cursor);

    let stats = EpisodeWindowStats {
        len: 1,
        max_entries: 16,
        estimated_memory_bytes: 512,
        max_memory_bytes: 64 * 1024,
        evicted_entries: 0,
        max_page_size: 8,
        ood_recovery_edges: 1,
    };
    assert_rejects_unknown_field("EpisodeWindowStats", &stats);

    assert_rejects_unknown_field(
        "EpisodeWindowPage",
        &EpisodeWindowPage {
            items: vec![anchored_record],
            next_cursor: Some(cursor),
            page_size: 1,
            scanned_entries: 1,
            stats,
        },
    );
}
