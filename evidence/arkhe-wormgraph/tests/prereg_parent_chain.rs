use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceReader},
    Digest32,
};
use arkhe_wormgraph::{
    episodic::{
        EpisodicReceiptIndex, EpisodicReceiptMetadata, EpisodicReceiptQuery, EpisodicReceiptReader,
        EvalResultReceipt, PreregManifestReceipt,
    },
    WormGraph, WormGraphError, KIND_EVAL_RESULT, KIND_PREREG_MANIFEST,
};
use std::sync::Arc;

fn digest(tag: &[u8], seed: u64) -> Digest32 {
    Digest32::blake3(tag, &seed.to_le_bytes())
}

#[tokio::test]
async fn rejects_eval_result_without_prior_prereg_parent() {
    let graph = Arc::new(WormGraph::new());
    let index = EpisodicReceiptIndex::new(Arc::clone(&graph));

    // 1. Inserção direta em WormGraph::append_verified sem pais causais deve falhar fechado.
    let orphan_eval = WormGraph::build_canonical_envelope(
        KIND_EVAL_RESULT,
        digest(b"prereg:subject\0", 1),
        digest(b"prereg:payload\0", 1),
        None,
        vec![],
    );
    let orphan_hash = orphan_eval.record_hash;
    let err = graph
        .append_verified(orphan_eval)
        .await
        .expect_err("KIND_EVAL_RESULT sem pais deve ser rejeitado por append_verified");
    assert_eq!(
        err,
        WormGraphError::MissingPreregManifestAncestor {
            record_hash: orphan_hash,
        }
        .to_string()
    );
    assert_eq!(graph.mmr_len().await, 0);
    assert!(graph.get(orphan_hash).await.unwrap().is_none());

    // 2. Inserção direta com pai causal que NÃO é KIND_PREREG_MANIFEST deve falhar fechado.
    let non_prereg_parent = WormGraph::build_canonical_envelope(
        "WorkIntent",
        digest(b"prereg:subject\0", 2),
        digest(b"prereg:payload\0", 2),
        None,
        vec![],
    );
    let non_prereg_parent_hash = graph
        .append_verified(non_prereg_parent)
        .await
        .expect("admitir pai não-prereg");
    assert_eq!(graph.mmr_len().await, 1);

    let eval_with_wrong_parent = WormGraph::build_canonical_envelope(
        KIND_EVAL_RESULT,
        digest(b"prereg:subject\0", 3),
        digest(b"prereg:payload\0", 3),
        None,
        vec![non_prereg_parent_hash],
    );
    let wrong_parent_eval_hash = eval_with_wrong_parent.record_hash;
    let err = graph
        .append_verified(eval_with_wrong_parent)
        .await
        .expect_err("KIND_EVAL_RESULT com pai causal não-prereg deve ser rejeitado");
    assert_eq!(
        err,
        WormGraphError::MissingPreregManifestAncestor {
            record_hash: wrong_parent_eval_hash,
        }
        .to_string()
    );
    assert_eq!(graph.mmr_len().await, 1);
    assert!(graph.get(wrong_parent_eval_hash).await.unwrap().is_none());

    // 3. Inserção direta referenciando manifesto ainda não admitido (pós-hoc) deve falhar fechado.
    let unadmitted_prereg = PreregManifestReceipt {
        subject: digest(b"prereg:subject\0", 4),
        payload_digest: digest(b"prereg:payload\0", 4),
        policy_digest: None,
        causal_parents: vec![],
    }
    .into_envelope();
    let eval_before_prereg = WormGraph::build_canonical_envelope(
        KIND_EVAL_RESULT,
        digest(b"prereg:subject\0", 5),
        digest(b"prereg:payload\0", 5),
        None,
        vec![unadmitted_prereg.record_hash],
    );
    let err = graph
        .append_verified(eval_before_prereg)
        .await
        .expect_err("KIND_EVAL_RESULT antes da admissão do pré-registro deve falhar");
    assert!(err.contains("missing causal parent"));
    assert_eq!(graph.mmr_len().await, 1);

    // 4. API episódica rejeita inserção de KIND_EVAL_RESULT sem `prereg_manifest_hash`,
    //    mesmo quando o envelope aponta para um manifesto já admitido.
    let prereg_hash = graph
        .append_verified(unadmitted_prereg)
        .await
        .expect("admitir manifesto de pré-registro");
    let mmr_len_before = graph.mmr_len().await;

    let eval_env = WormGraph::build_canonical_envelope(
        KIND_EVAL_RESULT,
        digest(b"prereg:subject\0", 6),
        digest(b"prereg:payload\0", 6),
        None,
        vec![prereg_hash],
    );
    let eval_hash = eval_env.record_hash;
    let err = index
        .append_and_index(
            eval_env,
            EpisodicReceiptMetadata {
                goal: Some("ABLATION_EVAL".into()),
                anchor_state: Some("NOMINAL".into()),
                action: Some("EVALUATE".into()),
                outcome: Some("PASS".into()),
                prereg_manifest_hash: None,
            },
        )
        .await
        .expect_err("append_and_index deve rejeitar KIND_EVAL_RESULT sem prereg_manifest_hash");
    assert!(err.contains("prereg_manifest_hash"));
    assert_eq!(graph.mmr_len().await, mmr_len_before);
    assert!(graph.get(eval_hash).await.unwrap().is_none());
}

#[tokio::test]
async fn accepts_eval_result_with_direct_and_transitive_prereg_ancestor() {
    let graph = WormGraph::new();

    let prereg_env = WormGraph::build_canonical_envelope(
        KIND_PREREG_MANIFEST,
        digest(b"chain:subject\0", 1),
        digest(b"chain:payload\0", 1),
        Some(digest(b"chain:policy\0", 1)),
        vec![],
    );
    let prereg_hash = graph
        .append_verified(prereg_env)
        .await
        .expect("admitir manifesto de pré-registro");

    // Pai direto KIND_PREREG_MANIFEST -> aceito.
    let direct_eval = WormGraph::build_canonical_envelope(
        KIND_EVAL_RESULT,
        digest(b"chain:subject\0", 2),
        digest(b"chain:payload\0", 2),
        None,
        vec![prereg_hash],
    );
    let direct_eval_hash = graph
        .append_verified(direct_eval.clone())
        .await
        .expect("KIND_EVAL_RESULT com pai direto KIND_PREREG_MANIFEST deve ser aceito");
    // Replay idempotente continua válido sem duplicar folha no MMR.
    assert_eq!(
        graph.append_verified(direct_eval).await.unwrap(),
        direct_eval_hash
    );
    assert_eq!(graph.mmr_len().await, 2);

    // Ancestral transitivo: KIND_PREREG_MANIFEST -> ExecutionReceipt -> KIND_EVAL_RESULT -> aceito.
    let intermediate_env = WormGraph::build_canonical_envelope(
        "ExecutionReceipt",
        digest(b"chain:subject\0", 3),
        digest(b"chain:payload\0", 3),
        None,
        vec![prereg_hash],
    );
    let intermediate_hash = graph
        .append_verified(intermediate_env)
        .await
        .expect("admitir recibo intermediário");

    let transitive_eval = WormGraph::build_canonical_envelope(
        KIND_EVAL_RESULT,
        digest(b"chain:subject\0", 4),
        digest(b"chain:payload\0", 4),
        None,
        vec![intermediate_hash],
    );
    let transitive_eval_hash = graph
        .append_verified(transitive_eval)
        .await
        .expect("KIND_EVAL_RESULT com ancestral transitivo KIND_PREREG_MANIFEST deve ser aceito");
    assert_eq!(graph.mmr_len().await, 4);
    assert!(
        graph
            .has_prereg_manifest_ancestor(&[intermediate_hash], prereg_hash)
            .await
    );
    assert!(graph.get(transitive_eval_hash).await.unwrap().is_some());
}

#[tokio::test]
async fn episodic_typed_contract_binds_prereg_manifest_hash_and_rejects_mismatch() {
    let graph = Arc::new(WormGraph::new());
    let index = EpisodicReceiptIndex::new(Arc::clone(&graph));

    let prereg_a = index
        .append_prereg_manifest(
            PreregManifestReceipt {
                subject: digest(b"typed:subject\0", 1),
                payload_digest: digest(b"typed:payload\0", 1),
                policy_digest: Some(digest(b"typed:policy\0", 1)),
                causal_parents: vec![],
            },
            EpisodicReceiptMetadata {
                goal: Some("ACAL_PREREG".into()),
                anchor_state: Some("FROZEN".into()),
                action: Some("REGISTER_MANIFEST".into()),
                outcome: Some("COMMITTED".into()),
                prereg_manifest_hash: None,
            },
        )
        .await
        .expect("admitir manifesto A");

    let prereg_b = index
        .append_prereg_manifest(
            PreregManifestReceipt {
                subject: digest(b"typed:subject\0", 2),
                payload_digest: digest(b"typed:payload\0", 2),
                policy_digest: None,
                causal_parents: vec![],
            },
            EpisodicReceiptMetadata {
                goal: Some("ACAL_PREREG_B".into()),
                ..Default::default()
            },
        )
        .await
        .expect("admitir manifesto B");

    // Contrato tipado EvalResultReceipt exige prereg_manifest_hash e propaga para consulta episódica.
    let eval_hash = index
        .append_eval_result(
            EvalResultReceipt {
                prereg_manifest_hash: prereg_a,
                subject: digest(b"typed:subject\0", 3),
                payload_digest: digest(b"typed:payload\0", 3),
                policy_digest: Some(digest(b"typed:policy\0", 1)),
                additional_causal_parents: vec![prereg_a], // duplicata deve ser deduplicada
            },
            EpisodicReceiptMetadata {
                goal: Some("ACAL_EVAL".into()),
                anchor_state: Some("DERIVADO".into()),
                action: Some("RUN_ABLATION".into()),
                outcome: Some("SEPARATED".into()),
                prereg_manifest_hash: None,
            },
        )
        .await
        .expect("append_eval_result válido deve ser aceito");

    let records = index
        .query_receipts(&EpisodicReceiptQuery {
            goal: Some("ACAL_EVAL".into()),
            require_onchain_finality: false,
            limit: 10,
            ..Default::default()
        })
        .await
        .expect("consultar recibos de avaliação");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].record_hash, eval_hash.to_hex());
    assert_eq!(records[0].kind, KIND_EVAL_RESULT);
    assert_eq!(
        records[0].prereg_manifest_hash.as_deref(),
        Some(prereg_a.to_hex().as_str())
    );
    assert_eq!(records[0].causal_parents, vec![prereg_a.to_hex()]);

    // Metadados com prereg_manifest_hash apontando para outro manifesto fora da cadeia causal -> rejeitado.
    let mmr_before = graph.mmr_len().await;
    let mismatched_eval = WormGraph::build_canonical_envelope(
        KIND_EVAL_RESULT,
        digest(b"typed:subject\0", 4),
        digest(b"typed:payload\0", 4),
        None,
        vec![prereg_a],
    );
    let err = index
        .append_and_index(
            mismatched_eval,
            EpisodicReceiptMetadata {
                goal: Some("ACAL_EVAL".into()),
                prereg_manifest_hash: Some(prereg_b),
                ..Default::default()
            },
        )
        .await
        .expect_err("prereg_manifest_hash fora da cadeia causal deve ser rejeitado");
    assert!(err.contains("prereg_manifest_hash"));
    assert_eq!(graph.mmr_len().await, mmr_before);

    // EvalResultReceipt apontando para um envelope que não é KIND_PREREG_MANIFEST -> rejeitado.
    let non_prereg = WormGraph::build_canonical_envelope(
        "ActionGateReceipt",
        digest(b"typed:subject\0", 5),
        digest(b"typed:payload\0", 5),
        None,
        vec![],
    );
    let non_prereg_hash = graph.append_verified(non_prereg).await.unwrap();
    let mmr_before_bad_typed = graph.mmr_len().await;
    let err = index
        .append_eval_result(
            EvalResultReceipt {
                prereg_manifest_hash: non_prereg_hash,
                subject: digest(b"typed:subject\0", 6),
                payload_digest: digest(b"typed:payload\0", 6),
                policy_digest: None,
                additional_causal_parents: vec![],
            },
            EpisodicReceiptMetadata::default(),
        )
        .await
        .expect_err("EvalResultReceipt com pai não-prereg deve ser rejeitado");
    assert!(err.contains("prereg_manifest_hash"));
    assert_eq!(graph.mmr_len().await, mmr_before_bad_typed);
}
