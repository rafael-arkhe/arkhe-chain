use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope},
    Digest32,
};
use arkhe_wormgraph::{
    anchor::{CheckpointTrust, SignedCheckpoint, SignedCheckpointAnchor, WitnessQuorumTrust},
    postgres::PgWormGraph,
    regenerate::{
        rebuild, regenerate_anchored, RegenerationLimits, RegenerationStatus, DEFAULT_STREAM_ID,
        PROFILE_DIGEST_HEX,
    },
};
use ed25519_dalek::{Signer, SigningKey};

fn digest(value: u8) -> Digest32 {
    let mut bytes = [0u8; 32];
    bytes[31] = value;
    Digest32(bytes)
}

#[tokio::test]
#[ignore = "requires ARKHE_TEST_RUNTIME_DATABASE_URL with migrated storage roles"]
async fn postgres_source_and_anchored_checkpoint_round_trip() {
    let url = std::env::var("ARKHE_TEST_RUNTIME_DATABASE_URL")
        .expect("ARKHE_TEST_RUNTIME_DATABASE_URL must point to a migrated test database");
    let tenant = format!("tenant-regenerate-{}", std::process::id());
    let graph = PgWormGraph::connect(&url, &tenant).await.unwrap();

    let records: Vec<Digest32> = (1..=7).map(digest).collect();
    for record_hash in &records {
        graph
            .append_verified(EvidenceEnvelope {
                record_hash: *record_hash,
                kind: "regenerate-test".into(),
                subject: Digest32::ZERO,
                payload_digest: Digest32::ZERO,
                policy_digest: None,
                causal_parents: Vec::new(),
            })
            .await
            .unwrap();
    }

    let snapshot = rebuild(&records).unwrap();

    // Incremental checkpoint maintenance persists mmr_checkpoints inside each append_verified tx.
    let loaded = graph
        .load_checkpoint(DEFAULT_STREAM_ID, snapshot.leaf_count)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(loaded.root, snapshot.root);
    assert_eq!(loaded.peaks, snapshot.peaks);

    let key = SigningKey::from_bytes(&[11u8; 32]);
    let witness_key_1 = SigningKey::from_bytes(&[19u8; 32]);
    let witness_key_2 = SigningKey::from_bytes(&[20u8; 32]);
    let mut signed = SignedCheckpoint::from_binding(&loaded, [12u8; 32], 1_500, String::new());
    signed.signature_hex = hex::encode(key.sign(&signed.signing_bytes()).to_bytes());
    signed.witness_signatures = vec![
        signed.sign_witness(&witness_key_1),
        signed.sign_witness(&witness_key_2),
    ];
    let anchor = SignedCheckpointAnchor::new(
        CheckpointTrust {
            log_id: [12u8; 32],
            public_key: key.verifying_key().to_bytes(),
            tenant_id: tenant.clone(),
            stream_id: DEFAULT_STREAM_ID.into(),
            minimum_leaf_count: 1,
            maximum_leaf_count: 100,
            earliest_issued_at: 1_000,
            latest_issued_at: 2_000,
            rotated_keys: vec![],
            witness_quorum: Some(WitnessQuorumTrust {
                witness_public_keys: vec![
                    witness_key_1.verifying_key().to_bytes(),
                    witness_key_2.verifying_key().to_bytes(),
                ],
                threshold: 2,
            }),
            timestamp_trust: None,
            timestamp_authority: None,
        },
        signed,
    );
    let anchored = graph
        .load_anchored_checkpoint(DEFAULT_STREAM_ID, snapshot.leaf_count, &anchor)
        .await
        .unwrap();
    assert_eq!(anchored.binding(), &loaded);

    let report = regenerate_anchored(&graph, &anchored, &RegenerationLimits::default()).await;
    assert_eq!(report.status, RegenerationStatus::Verified);
}
