use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceReader},
    Digest32,
};
use arkhe_wormgraph::{
    episodic::{
        EpisodicEvalRecord, EpisodicPreregError, EpisodicReceiptIndex, EpisodicReceiptMetadata,
        EpisodicReceiptQuery, EpisodicReceiptReader, SignedPreregManifest, EVAL_RESULT_KIND,
        PREREG_MANIFEST_KIND,
    },
    WormGraph,
};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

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
    let key = test_signing_key(0x31);

    let subject = digest_for(b"eval:subject\0", 1);
    let eval_payload = digest_for(b"eval:payload\0", 1);
    let metadata = EpisodicReceiptMetadata {
        goal: Some("ACAL_ABLATION_VERIFY".into()),
        anchor_state: Some("PREREG_BOUND".into()),
        action: Some("RECORD_EVAL".into()),
        outcome: Some("PASS".into()),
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
