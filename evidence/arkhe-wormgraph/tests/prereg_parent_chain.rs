use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceReader},
    Digest32,
};
use arkhe_wormgraph::{
    episodic::{
        EpisodicEvalRecord, EpisodicPreregError, EpisodicReceiptIndex, EpisodicReceiptMetadata,
        EpisodicReceiptQuery, EpisodicReceiptReader, EvalResultReceipt, PreregManifestReceipt,
        SignedPreregManifest, EVAL_RESULT_KIND, PREREG_MANIFEST_KIND,
    },
    WormGraph, WormGraphError, KIND_EVAL_RESULT, KIND_PREREG_MANIFEST,
};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

fn digest(tag: &[u8], seed: u64) -> Digest32 {
    Digest32::blake3(tag, &seed.to_le_bytes())
}

fn digest_for(tag: &[u8], value: u64) -> Digest32 {
    Digest32::blake3(tag, &value.to_le_bytes())
}

fn test_signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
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
        .append_eval_result_receipt(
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
        .append_eval_result_receipt(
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

#[tokio::test]
async fn rejects_signed_eval_record_without_prior_signed_prereg_parent() {
    let graph = Arc::new(WormGraph::new());
    let index = EpisodicReceiptIndex::new(Arc::clone(&graph));
    let key = test_signing_key(0x31);

    let subject = digest_for(b"eval:subject\0", 1);
    let eval_payload = digest_for(b"eval:payload\0", 1);
    let metadata = EpisodicReceiptMetadata {
        goal: Some("ACAL_ABLATION_VERIFY".into()),
        anchor_state: Some("PREREG_BOUND".into()),
        action: Some("RECORD_EVAL".into()),
        outcome: Some("PASS".into()),
        prereg_manifest_hash: None,
    };

    // 1. prereg_manifest_hash zerado -> rejeitado em modo fail-closed.
    let zero_parent = EpisodicEvalRecord {
        prereg_manifest_hash: Digest32::ZERO,
        eval_timestamp: 1_700_000_200,
        subject,
        payload_digest: eval_payload,
        policy_digest: None,
        extra_causal_parents: vec![],
        metadata: metadata.clone(),
    };
    assert_eq!(
        index.append_eval_result(zero_parent).await,
        Err(EpisodicPreregError::MissingPreregManifestHash)
    );

    // 2. Nó ancestral inexistente no WormGraph -> rejeitado.
    let missing_hash = digest_for(b"prereg:missing\0", 404);
    let missing_parent = EpisodicEvalRecord {
        prereg_manifest_hash: missing_hash,
        eval_timestamp: 1_700_000_200,
        subject,
        payload_digest: eval_payload,
        policy_digest: None,
        extra_causal_parents: vec![],
        metadata: metadata.clone(),
    };
    assert_eq!(
        index.append_eval_result(missing_parent).await,
        Err(EpisodicPreregError::PreregParentNotFound {
            prereg_manifest_hash: missing_hash,
        })
    );

    // 3. Nó ancestral existe no grafo, mas não é do tipo pré-registro assinado -> rejeitado.
    let non_prereg_env = WormGraph::build_canonical_envelope(
        "WorkIntent",
        digest_for(b"work:subject\0", 1),
        digest_for(b"work:payload\0", 1),
        None,
        vec![],
    );
    let non_prereg_hash = graph
        .append_verified(non_prereg_env)
        .await
        .expect("admitir WorkIntent");
    let wrong_kind_record = EpisodicEvalRecord {
        prereg_manifest_hash: non_prereg_hash,
        eval_timestamp: 1_700_000_200,
        subject,
        payload_digest: eval_payload,
        policy_digest: None,
        extra_causal_parents: vec![],
        metadata: metadata.clone(),
    };
    assert_eq!(
        index.append_eval_result(wrong_kind_record).await,
        Err(EpisodicPreregError::ParentNotSignedPrereg {
            prereg_manifest_hash: non_prereg_hash,
            actual_kind: "WorkIntent".into(),
        })
    );

    // 4. Envelope bruto com kind = PreregManifest inserido direto no WormGraph sem assinatura
    // verificada pelo índice -> rejeitado em modo fail-closed.
    let raw_unsigned_prereg = WormGraph::build_canonical_envelope(
        PREREG_MANIFEST_KIND,
        subject,
        digest_for(b"prereg:unsigned\0", 2),
        None,
        vec![],
    );
    let raw_unsigned_hash = graph
        .append_verified(raw_unsigned_prereg)
        .await
        .expect("admitir envelope bruto");
    let unsigned_parent_record = EpisodicEvalRecord {
        prereg_manifest_hash: raw_unsigned_hash,
        eval_timestamp: 1_700_000_200,
        subject,
        payload_digest: eval_payload,
        policy_digest: None,
        extra_causal_parents: vec![],
        metadata: metadata.clone(),
    };
    assert!(matches!(
        index.append_eval_result(unsigned_parent_record).await,
        Err(EpisodicPreregError::ParentNotSignedPrereg {
            prereg_manifest_hash,
            ..
        }) if prereg_manifest_hash == raw_unsigned_hash
    ));

    // 5. Pré-registro com assinatura Ed25519 adulterada -> rejeitado na admissão.
    let mut tampered_manifest = SignedPreregManifest::sign(
        digest_for(b"prereg:manifest\0", 5),
        subject,
        None,
        1_700_000_100,
        &key,
    );
    tampered_manifest.signature[0] ^= 0xFF;
    assert!(matches!(
        index
            .append_signed_prereg_manifest(tampered_manifest, vec![])
            .await,
        Err(EpisodicPreregError::InvalidPreregSignature { .. })
    ));

    // 6. Pré-registro assinado válido com timestamp == eval_timestamp ou pós-datado (> eval_timestamp) -> rejeitado.
    let prereg_timestamp = 1_700_000_500;
    let valid_manifest = SignedPreregManifest::sign(
        digest_for(b"prereg:manifest\0", 6),
        subject,
        Some(digest_for(b"prereg:policy\0", 6)),
        prereg_timestamp,
        &key,
    );
    let prereg_hash = index
        .append_signed_prereg_manifest(valid_manifest, vec![])
        .await
        .expect("admitir pré-registro assinado válido");

    // 6a. Timestamp igual (não estritamente anterior).
    let equal_ts_record = EpisodicEvalRecord {
        prereg_manifest_hash: prereg_hash,
        eval_timestamp: prereg_timestamp,
        subject,
        payload_digest: eval_payload,
        policy_digest: None,
        extra_causal_parents: vec![],
        metadata: metadata.clone(),
    };
    assert_eq!(
        index.append_eval_result(equal_ts_record).await,
        Err(EpisodicPreregError::NonPriorPreregTimestamp {
            prereg_manifest_hash: prereg_hash,
            prereg_timestamp,
            eval_timestamp: prereg_timestamp,
        })
    );

    // 6b. Pré-registro pós-datado (prereg_timestamp > eval_timestamp).
    let postdated_eval_ts = prereg_timestamp - 10;
    let postdated_record = EpisodicEvalRecord {
        prereg_manifest_hash: prereg_hash,
        eval_timestamp: postdated_eval_ts,
        subject,
        payload_digest: eval_payload,
        policy_digest: None,
        extra_causal_parents: vec![],
        metadata: metadata.clone(),
    };
    assert_eq!(
        index.append_eval_result(postdated_record).await,
        Err(EpisodicPreregError::NonPriorPreregTimestamp {
            prereg_manifest_hash: prereg_hash,
            prereg_timestamp,
            eval_timestamp: postdated_eval_ts,
        })
    );

    // 7. Caminho de bypass por `append_and_index` ou `index_metadata` com envelope de avaliação -> bloqueado.
    let bypass_eval_env =
        WormGraph::build_canonical_envelope(EVAL_RESULT_KIND, subject, eval_payload, None, vec![]);
    let bypass_err = index
        .append_and_index(bypass_eval_env.clone(), metadata.clone())
        .await
        .expect_err(
            "append_and_index não deve aceitar resultado de avaliação sem EpisodicEvalRecord",
        );
    assert!(bypass_err.contains("EpisodicEvalRecord"));

    let raw_eval_hash = graph
        .append_verified(bypass_eval_env)
        .await
        .expect("envelope direto no grafo para testar bloqueio de index_metadata");
    let index_err = index
        .index_metadata(raw_eval_hash, metadata)
        .await
        .expect_err(
            "index_metadata não deve indexar resultado de avaliação sem validação de pré-registro",
        );
    assert!(index_err.contains("EpisodicEvalRecord"));

    // Nenhuma entrada de avaliação inválida foi indexada na janela episódica.
    assert_eq!(index.window_stats().await.len, 0);
}

#[tokio::test]
async fn accepts_eval_result_with_valid_prior_signed_prereg_parent() {
    let graph = Arc::new(WormGraph::new());
    let index = EpisodicReceiptIndex::new(Arc::clone(&graph));
    let key = test_signing_key(0x5A);

    let subject = digest_for(b"eval:valid:subject\0", 10);
    let policy = digest_for(b"eval:valid:policy\0", 10);
    let prereg_ts = 1_700_001_000;
    let eval_ts = 1_700_001_001;

    let prereg_manifest = SignedPreregManifest::sign(
        digest_for(b"prereg:valid:manifest\0", 10),
        subject,
        Some(policy),
        prereg_ts,
        &key,
    );
    let prereg_hash = index
        .append_signed_prereg_manifest(prereg_manifest.clone(), vec![])
        .await
        .expect("admitir pré-registro assinado");
    assert_eq!(
        index.get_signed_prereg_manifest(prereg_hash).await,
        Some(prereg_manifest)
    );

    let eval_record = EpisodicEvalRecord {
        prereg_manifest_hash: prereg_hash,
        eval_timestamp: eval_ts,
        subject,
        payload_digest: digest_for(b"eval:valid:payload\0", 10),
        policy_digest: Some(policy),
        extra_causal_parents: vec![],
        metadata: EpisodicReceiptMetadata {
            goal: Some("ACAL_ABLATION_VERIFY".into()),
            anchor_state: Some("PREREG_VERIFIED".into()),
            action: Some("RECORD_EVAL".into()),
            outcome: Some("CONFIRMED".into()),
            prereg_manifest_hash: None,
        },
    };

    let eval_hash = index
        .append_eval_result(eval_record)
        .await
        .expect("resultado de avaliação com pré-registro anterior válido deve ser aceito");

    let stored = graph
        .get(eval_hash)
        .await
        .expect("consultar WormGraph")
        .expect("envelope de avaliação deve existir no WormGraph");
    assert_eq!(stored.kind, EVAL_RESULT_KIND);
    assert_eq!(stored.causal_parents, vec![prereg_hash]);

    let receipts = index
        .query_receipts(&EpisodicReceiptQuery {
            goal: Some("ACAL_ABLATION_VERIFY".into()),
            anchor_state: Some("PREREG_VERIFIED".into()),
            causal_parent: Some(prereg_hash),
            require_onchain_finality: false,
            limit: 10,
        })
        .await
        .expect("consulta episódica por pai de pré-registro");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].record_hash, eval_hash.to_hex());
    assert_eq!(receipts[0].kind, EVAL_RESULT_KIND);
    assert_eq!(receipts[0].causal_parents, vec![prereg_hash.to_hex()]);
}
