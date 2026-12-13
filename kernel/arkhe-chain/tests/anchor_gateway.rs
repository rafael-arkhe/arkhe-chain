mod common;

use arkhe_chain::{
    AnchorAttestation, AnchorChain, AnchorGatewayClient, AnchorPlan, AnchorPublisher,
    AnchorTimestampProof, AnchorTrustPolicy, AnchorWitnessSignature, ArkheNode, ChainError,
    EthereumExecutionId, ExecutionRpc, HttpExecutionRpc, GENESIS_ACCOUNT,
};
use arkhe_verify_core::anchor_attestation::ANCHOR_ATTESTATION_VERSION;
use arkhe_verify_core::rfc3161::{
    build_p256_tsa_chain_from_seeds, build_rfc3161_cms_token_from_seed,
};
use ed25519_dalek::{Signer, SigningKey};

const TS: u64 = 1_760_000_000;

fn build_signed_attestation(
    chain: AnchorChain,
    chain_id: &str,
    block_hash_hex: &str,
    block_height: u64,
    payload_digest_hex: &str,
    sign_count: usize,
) -> (AnchorAttestation, AnchorTrustPolicy) {
    let w1 = SigningKey::from_bytes(&[11u8; 32]);
    let w2 = SigningKey::from_bytes(&[22u8; 32]);
    let w3 = SigningKey::from_bytes(&[33u8; 32]);
    let (root_der, leaf_der) =
        build_p256_tsa_chain_from_seeds(&[1u8; 32], &[2u8; 32], TS - 3600, TS + 3600).unwrap();

    let mut att = AnchorAttestation {
        version: ANCHOR_ATTESTATION_VERSION,
        chain,
        chain_id: chain_id.into(),
        tx_id: format!("0x{}", "99".repeat(32)),
        finalized_block_hash: block_hash_hex.into(),
        finalized_block_height: block_height,
        state_root_or_proof_digest: "cc".repeat(32),
        payload_digest: payload_digest_hex.into(),
        timestamp_proof: AnchorTimestampProof::Rfc3161Cms {
            tsa_id: "arkhe-tsa".into(),
            token_der_hex: String::new(),
            gen_time: TS,
            message_imprint_hex: String::new(),
        },
        witness_signatures: Vec::new(),
    };
    let imprint = att.timestamp_imprint();
    let token_der = build_rfc3161_cms_token_from_seed(
        &imprint,
        7,
        TS,
        &[2u8; 32],
        &[leaf_der, root_der.clone()],
    )
    .unwrap();
    att.timestamp_proof = AnchorTimestampProof::Rfc3161Cms {
        tsa_id: "arkhe-tsa".into(),
        token_der_hex: hex::encode(&token_der),
        gen_time: TS,
        message_imprint_hex: hex::encode(imprint),
    };
    let msg = att.witness_signing_message();
    let keys = [&w1, &w2, &w3];
    for key in keys.into_iter().take(sign_count) {
        att.witness_signatures.push(AnchorWitnessSignature {
            public_key_hex: hex::encode(key.verifying_key().to_bytes()),
            signature_hex: hex::encode(key.sign(&msg).to_bytes()),
        });
    }
    let trust = AnchorTrustPolicy {
        witness_public_keys: vec![
            w1.verifying_key().to_bytes(),
            w2.verifying_key().to_bytes(),
            w3.verifying_key().to_bytes(),
        ],
        witness_threshold: 2,
        pinned_tsa_root_certs_der_hex: vec![hex::encode(root_der)],
        allow_rekor: false,
    };
    (att, trust)
}

struct MockGateway(AnchorAttestation);

impl AnchorGatewayClient for MockGateway {
    fn submit_anchor(&self, _plan: &AnchorPlan) -> Result<AnchorAttestation, ChainError> {
        Ok(self.0.clone())
    }
}

#[test]
fn anchor_publisher_sets_broadcast_true_only_after_quorum_verification() {
    let publisher = AnchorPublisher {
        evm_contract_address: "0x1111111111111111111111111111111111111111".into(),
    };
    let state_root = [0x42u8; 32];
    let root_hex = hex::encode(state_root);

    // Below-threshold attestation (1-of-3) must fail closed.
    let (weak_att, trust) = build_signed_attestation(
        AnchorChain::Bitcoin,
        "bitcoin:regtest",
        &"22".repeat(32),
        840_000,
        &root_hex,
        1,
    );
    assert_eq!(
        publisher
            .publish(&state_root, &MockGateway(weak_att), &trust)
            .unwrap_err(),
        ChainError::AnchorAttestation("unverified")
    );

    // Payload mismatch must fail closed.
    let (wrong_payload, trust) = build_signed_attestation(
        AnchorChain::Bitcoin,
        "bitcoin:regtest",
        &"22".repeat(32),
        840_000,
        &"ff".repeat(32),
        2,
    );
    assert_eq!(
        publisher
            .publish(&state_root, &MockGateway(wrong_payload), &trust)
            .unwrap_err(),
        ChainError::AnchorAttestation("payload_mismatch")
    );

    // Valid 2-of-3 attestation sets broadcast: true and attaches attestation.
    let (valid_att, trust) = build_signed_attestation(
        AnchorChain::Bitcoin,
        "bitcoin:regtest",
        &"22".repeat(32),
        840_000,
        &root_hex,
        2,
    );
    let published = publisher
        .publish(&state_root, &MockGateway(valid_att.clone()), &trust)
        .unwrap();
    assert!(published.broadcast);
    assert_eq!(published.attestation, Some(valid_att));
}

#[test]
fn ethereum_settlement_verifies_attestation_and_persists_across_snapshot_reload() {
    let path = std::env::temp_dir().join(format!(
        "arkhe-chain-ethsettle-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    ));
    let node = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    node.ingest(common::transfer(0, GENESIS_ACCOUNT, "bob", 25))
        .unwrap();
    node.propose_and_seal_block(TS).unwrap();
    let exec = EthereumExecutionId {
        number: 21_000_000,
        hash: [0xab; 32],
    };
    let cited = node.cite_ethereum_execution(1, exec).unwrap();
    assert!(!cited.settled);
    assert_eq!(cited.attestation_digest, None);

    // Below-threshold attestation must fail closed and keep settled == false.
    let (weak, trust) = build_signed_attestation(
        AnchorChain::Ethereum,
        "eip155:1",
        &format!("0x{}", hex::encode(exec.hash)),
        exec.number,
        &hex::encode(cited.commitment),
        1,
    );
    assert_eq!(
        node.settle_ethereum_execution(1, &weak, &trust)
            .unwrap_err(),
        ChainError::AnchorAttestation("unverified")
    );
    assert!(!node.ethereum_citation(1).unwrap().unwrap().settled);

    // Wrong block hash must return EthereumConflict.
    let (wrong_hash, trust) = build_signed_attestation(
        AnchorChain::Ethereum,
        "eip155:1",
        &format!("0x{}", "cd".repeat(32)),
        exec.number,
        &hex::encode(cited.commitment),
        2,
    );
    assert_eq!(
        node.settle_ethereum_execution(1, &wrong_hash, &trust)
            .unwrap_err(),
        ChainError::EthereumConflict
    );

    // Valid attestation sets settled: true and persists across reload in MAGIC_V11.
    let (valid, trust) = build_signed_attestation(
        AnchorChain::Ethereum,
        "eip155:1",
        &format!("0x{}", hex::encode(exec.hash)),
        exec.number,
        &hex::encode(cited.commitment),
        2,
    );
    let settled = node.settle_ethereum_execution(1, &valid, &trust).unwrap();
    assert!(settled.settled);
    assert!(settled.confirmed);
    assert_eq!(settled.attestation_digest, Some(valid.attestation_digest()));
    assert!(std::fs::read(&path).unwrap().starts_with(b"AKGCHN11"));
    drop(node);

    let reopened = ArkheNode::open(
        &path,
        "validator-a",
        &common::SECRET_A,
        common::validators(),
        common::accounts(),
    )
    .unwrap();
    let loaded = reopened.ethereum_citation(1).unwrap().unwrap();
    assert!(loaded.settled);
    assert!(loaded.confirmed);
    assert_eq!(loaded.attestation_digest, Some(valid.attestation_digest()));
    drop(reopened);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn http_execution_rpc_sends_bearer_token_and_maps_401_to_gateway_auth() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut sock, _)) = listener.accept() else {
                return;
            };
            let mut buf = [0u8; 4096];
            let n = std::io::Read::read(&mut sock, &mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let resp = if req.contains("Authorization: Bearer good-token") {
                let body = format!(
                    r#"{{"jsonrpc":"2.0","id":1,"result":{{"hash":"0x{}"}}}}"#,
                    "ef".repeat(32)
                );
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            } else {
                let body = r#"{"error":"unauthorized"}"#;
                format!(
                    "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
            };
            let _ = std::io::Write::write_all(&mut sock, resp.as_bytes());
        }
    });

    let endpoint = format!("http://127.0.0.1:{port}");
    assert_eq!(
        HttpExecutionRpc::new(&endpoint)
            .execution_hash(1)
            .unwrap_err(),
        ChainError::GatewayAuth
    );
    assert_eq!(
        HttpExecutionRpc::new(&endpoint)
            .with_bearer_token("good-token")
            .execution_hash(1)
            .unwrap(),
        [0xef; 32]
    );
}
