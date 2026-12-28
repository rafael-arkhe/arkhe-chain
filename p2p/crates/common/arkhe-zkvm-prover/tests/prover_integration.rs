use arkhe_afir::AFIR_V2_FIPS204_CONTEXT;
use arkhe_crypto::MlDsa65KeyPair;
use arkhe_hyperspace_sdk::payment::{PaymentChannel, SETTLEMENT_DOMAIN as SDK_SETTLEMENT_DOMAIN};
use arkhe_zkvm_prover::{
    afir_receipt_v2_signing_payload, encode_canonical_risc0_seal, guest_image_id, hash_blake3,
    hash_keccak256, sha256_bytes, verify_journal_header, AfirReceiptClaimInput, EmbeddedZkvmProver,
    GuestError, GuestProvenanceRoute, GuestRequest, InferenceClaimInput, ProverConfig, ProverError,
    SettlementBatchInput, SettlementVoucher, AFIR_INFERENCE_FIPS204_CONTEXT, AFIR_RECEIPT_VERSION,
    DEFAULT_MAX_CONCURRENT_PROOFS, INFERENCE_CLAIM_WORKLOAD_ID, PINNED_GUEST_IMAGE_ID,
    RISC0_GROTH16_SELECTOR, SETTLEMENT_DOMAIN as GUEST_SETTLEMENT_DOMAIN,
    SETTLEMENT_FIPS204_CONTEXT, SETTLEMENT_WORKLOAD_ID, ZKVM_JOURNAL_ABI_VERSION,
};
#[cfg(feature = "local-prover")]
use arkhe_zkvm_prover::{
    compute_quorum_certificate_hash, compute_validator_set_hash, compute_vote_signing_digest,
    BftQuorumInput, GuestBftVote, GuestQuorumCertificate, GuestValidatorSet,
};
#[cfg(feature = "local-prover")]
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
#[cfg(feature = "local-prover")]
use std::collections::BTreeMap;

fn build_sdk_settlement_batch() -> SettlementBatchInput {
    let sender_kp = MlDsa65KeyPair::generate();
    let chain_id = 31337u64;
    let verifying_contract = [0x42u8; 20];

    let mut channel = PaymentChannel::new_with_domain(
        "agent_alice".into(),
        sender_kp.public.clone(),
        "worker_bob".into(),
        1_000,
        chain_id,
        verifying_contract,
    );

    let s1 = channel.stream_payment(250, &sender_kp).unwrap();
    let s2 = channel.stream_payment(350, &sender_kp).unwrap();

    let to_voucher = |s: arkhe_hyperspace_sdk::payment::StreamingSettlement| SettlementVoucher {
        chain_id: s.chain_id,
        verifying_contract: s.verifying_contract,
        channel_id: *s.channel_id.as_bytes(),
        cumulative_amount: s.cumulative_amount,
        nonce: s.nonce,
        settlement_digest: *s.settlement_digest.as_bytes(),
        signature: s.signature.sig_bytes,
    };

    let sender_pubkey = sender_kp.public.key_bytes.clone();
    let expected_sender_pubkey_hash = hash_blake3(&sender_pubkey);

    SettlementBatchInput {
        chain_id,
        verifying_contract,
        channel_id: *channel.channel_id.as_bytes(),
        sender_pubkey,
        expected_sender_pubkey_hash,
        max_deposit: channel.total_deposit,
        vouchers: vec![to_voucher(s1), to_voucher(s2)],
    }
}

#[cfg(feature = "local-prover")]
fn build_bft_quorum_input() -> BftQuorumInput {
    let chain_id = "arkhe-testnet-1".to_string();
    let epoch = 1u64;
    let byzantine_nodes = 1usize;

    let mut signing_keys = BTreeMap::new();
    let mut validators = BTreeMap::new();
    for i in 1..=4u8 {
        let voter_id = format!("validator-{i}");
        let sk = SigningKey::from_bytes(&[i * 19; 32]);
        validators.insert(voter_id.clone(), sk.verifying_key().to_bytes());
        signing_keys.insert(voter_id, sk);
    }

    let validator_set_hash =
        compute_validator_set_hash(&chain_id, epoch, byzantine_nodes, &validators).unwrap();
    let validator_set = GuestValidatorSet {
        chain_id: chain_id.clone(),
        epoch,
        byzantine_nodes,
        validators,
        validator_set_hash,
    };

    let proposal_id = hash_blake3(b"governance-proposal-zk-prover");
    let round = 1u64;
    let approve = true;

    let mut votes = Vec::new();
    for voter_id in ["validator-1", "validator-2", "validator-3"] {
        let mut vote = GuestBftVote {
            chain_id: chain_id.clone(),
            epoch,
            validator_set_hash,
            voter_id: voter_id.to_string(),
            proposal_id,
            approve,
            round,
            signature: Vec::new(),
            consensus_core_signature: Vec::new(),
        };
        let digest = compute_vote_signing_digest(&vote).unwrap();
        let sig = signing_keys[voter_id].sign(&digest);
        vote.signature = sig.to_bytes().to_vec();
        votes.push(vote);
    }

    let mut cert = GuestQuorumCertificate {
        chain_id: chain_id.clone(),
        epoch,
        validator_set_hash,
        proposal_id,
        round,
        approve,
        votes,
        certificate_hash: [0u8; 32],
    };
    cert.certificate_hash = compute_quorum_certificate_hash(&cert).unwrap();

    BftQuorumInput {
        evm_chain_id: 31337,
        governance_contract: [0x11u8; 20],
        expected_validator_set_hash: validator_set_hash,
        expected_epoch: epoch,
        validator_set,
        certificate: cert,
    }
}

fn build_inference_claim_input_with_context(context: &[u8]) -> InferenceClaimInput {
    let (pk, sk) =
        arkhe_pqc_core::generate_ml_dsa_65_keypair().expect("ML-DSA-65 keygen must succeed");
    let chain_id = 31337u64;
    let contract = [0x77u8; 20];
    let root = hash_blake3(b"spice-inference-root-prover-test");
    let cid = "bafk2-llama3-weights";
    let cid_hash = hash_keccak256(cid.as_bytes());
    let pk_bytes = pk.to_bytes().to_vec();

    let receipt = AfirReceiptClaimInput {
        version: AFIR_RECEIPT_VERSION,
        session_id: "sess-prover-afir-v2".into(),
        sequence_number: 1,
        timestamp: 1_770_000_000,
        nonce: [0x44u8; 16],
        model_weights_cid: cid.into(),
        input_digest: hash_blake3(b"prompt"),
        output_digest: hash_blake3(b"completion"),
    };
    let payload =
        afir_receipt_v2_signing_payload(&receipt, &root, &pk_bytes).expect("guest signing payload");

    let sig = if context.is_empty() {
        sk.sign_deterministic_legacy_empty_context(&payload)
            .unwrap()
            .to_vec()
    } else {
        sk.sign(&payload, context).unwrap().to_vec()
    };
    let proof_digest = hash_blake3(&sig);

    InferenceClaimInput {
        chain_id,
        verifying_contract: contract,
        inference_root: root,
        model_weights_cid_hash: cid_hash,
        provenance_route: GuestProvenanceRoute::AfirDefault,
        proof_digest,
        measurement_digest: [0u8; 32],
        prover_pubkey: pk_bytes,
        signature_or_evidence: sig,
        afir_receipt: Some(receipt),
        tdx_collateral: None,
        zkml_input: None,
    }
}

fn build_inference_claim_input() -> InferenceClaimInput {
    build_inference_claim_input_with_context(AFIR_INFERENCE_FIPS204_CONTEXT)
}

#[test]
fn settlement_domain_matches_between_sdk_and_zkvm_guest() {
    assert_eq!(
        SDK_SETTLEMENT_DOMAIN, GUEST_SETTLEMENT_DOMAIN,
        "SETTLEMENT_DOMAIN diverged between arkhe-hyperspace-sdk and arkhe-zkvm-guest"
    );

    let batch = build_sdk_settlement_batch();
    let prover = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();
    let abi = prover
        .preflight(&GuestRequest::SettlementBatch(batch))
        .expect("SDK-signed ML-DSA-65 vouchers must pass guest pre-flight verification");
    assert_eq!(abi.len(), 256);
    let header = verify_journal_header(&abi, SETTLEMENT_WORKLOAD_ID).unwrap();
    assert_eq!(header.abi_version, ZKVM_JOURNAL_ABI_VERSION);
}

#[test]
fn afir_fips204_context_matches_between_arkhe_afir_and_zkvm_guest() {
    assert_eq!(
        AFIR_V2_FIPS204_CONTEXT, AFIR_INFERENCE_FIPS204_CONTEXT,
        "Contexto FIPS 204 AFiR v2 divergiu entre arkhe-afir e arkhe-zkvm-guest"
    );

    let claim = build_inference_claim_input();
    let prover = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();
    let abi = prover
        .preflight(&GuestRequest::InferenceClaim(claim))
        .expect("Reivindicação AFiR assinada com contexto canônico deve passar no preflight");
    assert_eq!(abi.len(), 320);
    let header = verify_journal_header(&abi, INFERENCE_CLAIM_WORKLOAD_ID).unwrap();
    assert_eq!(header.abi_version, ZKVM_JOURNAL_ABI_VERSION);
}

#[test]
fn test_guest_rejects_empty_fips204_context_afir_claim() {
    let prover = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();

    // Contexto vazio (&[]) deve ser rejeitado fail-closed pelo guest zkVM
    let empty_ctx_input = build_inference_claim_input_with_context(&[]);
    let err = prover
        .preflight(&GuestRequest::InferenceClaim(empty_ctx_input))
        .expect_err("assinatura AFiR com contexto FIPS 204 vazio deve falhar fail-closed");
    assert!(matches!(err, ProverError::PreflightFailed(_)));

    // Contexto de domínio cruzado (liquidação) também deve ser rejeitado fail-closed
    let settlement_ctx_input = build_inference_claim_input_with_context(SETTLEMENT_FIPS204_CONTEXT);
    let err = prover
        .preflight(&GuestRequest::InferenceClaim(settlement_ctx_input))
        .expect_err("assinatura AFiR com contexto de liquidação deve falhar fail-closed");
    assert!(matches!(err, ProverError::PreflightFailed(_)));
}

#[test]
fn risc0_guest_matches_arkhe_zk_verifier_selector_and_claim_digest() {
    // Constantes canônicas de `contracts/p2p/ArkheZkVerifier.sol` e `contracts/p2p/test/ArkheZkVerifier.t.sol`.
    const EXPECTED_SELECTOR: [u8; 4] = [0xe7, 0x1e, 0x66, 0x20];
    const GOLDEN_JOURNAL: &[u8] = b"arkhe-p2p-golden-risc0-journal-v1";
    const EXPECTED_CLAIM_DIGEST_HEX: &str =
        "c0158d78ec233b2eb3e2bee3fc3492436299a76340043dc9f7dc98089c94a419";

    assert_eq!(
        RISC0_GROTH16_SELECTOR, EXPECTED_SELECTOR,
        "RISC0_GROTH16_SELECTOR divergiu de ArkheZkVerifier.sol (0xe71e6620)"
    );

    let image_id = guest_image_id();
    assert_eq!(
        image_id, PINNED_GUEST_IMAGE_ID,
        "guest_image_id() divergiu de PINNED_GUEST_IMAGE_ID"
    );

    // Selo canônico de 260 bytes: `0xe71e6620 || proof[256]`.
    let canonical_seal = encode_canonical_risc0_seal(RISC0_GROTH16_SELECTOR, &[0x42u8; 256]);
    assert_eq!(canonical_seal.len(), 260);
    assert_eq!(&canonical_seal[..4], &EXPECTED_SELECTOR);

    // Espelha exatamente `ArkheZkVerifier.computeClaimDigest(imageId, sha256(journal))`.
    let tag_system_state = sha256_bytes(b"risc0.SystemState");
    let mut sys_zero_buf = Vec::with_capacity(32 + 32 + 4 + 2);
    sys_zero_buf.extend_from_slice(&tag_system_state);
    sys_zero_buf.extend_from_slice(&[0u8; 32]);
    sys_zero_buf.extend_from_slice(&[0u8; 4]);
    sys_zero_buf.extend_from_slice(&[0x01, 0x00]);
    let system_state_zero_digest = sha256_bytes(&sys_zero_buf);

    let tag_output = sha256_bytes(b"risc0.Output");
    let journal_digest = sha256_bytes(GOLDEN_JOURNAL);
    let mut output_buf = Vec::with_capacity(32 + 32 + 32 + 2);
    output_buf.extend_from_slice(&tag_output);
    output_buf.extend_from_slice(&journal_digest);
    output_buf.extend_from_slice(&[0u8; 32]);
    output_buf.extend_from_slice(&[0x02, 0x00]);
    let output_digest = sha256_bytes(&output_buf);

    let tag_receipt_claim = sha256_bytes(b"risc0.ReceiptClaim");
    let mut claim_buf = Vec::with_capacity(32 * 5 + 4 + 4 + 2);
    claim_buf.extend_from_slice(&tag_receipt_claim);
    claim_buf.extend_from_slice(&[0u8; 32]);
    claim_buf.extend_from_slice(&image_id);
    claim_buf.extend_from_slice(&system_state_zero_digest);
    claim_buf.extend_from_slice(&output_digest);
    claim_buf.extend_from_slice(&[0u8; 4]);
    claim_buf.extend_from_slice(&[0u8; 4]);
    claim_buf.extend_from_slice(&[0x04, 0x00]);
    let claim_digest = sha256_bytes(&claim_buf);

    assert_eq!(
        hex::encode(claim_digest),
        EXPECTED_CLAIM_DIGEST_HEX,
        "claimDigest calculado pelo guest RISC Zero divergiu de ArkheZkVerifier.sol"
    );

    // Verifica contra o arquivo Solidity real para falhar imediatamente em caso de deriva de seletor.
    let verifier_sol = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../../contracts/p2p/ArkheZkVerifier.sol"
    ))
    .expect("contracts/p2p/ArkheZkVerifier.sol deve existir no repositório");
    assert!(
        verifier_sol.contains("0xe71e6620"),
        "ArkheZkVerifier.sol deve fixar o seletor RISC Zero 3.1.0 0xe71e6620"
    );

    #[cfg(feature = "local-prover")]
    {
        let params_digest = risc0_zkvm::sha::Digestible::digest(
            &risc0_zkvm::Groth16ReceiptVerifierParameters::default(),
        );
        assert_eq!(&params_digest.as_bytes()[..4], &RISC0_GROTH16_SELECTOR);
        let claim = risc0_zkvm::ReceiptClaim::ok(
            risc0_zkvm::Digest::from_bytes(image_id),
            GOLDEN_JOURNAL.to_vec(),
        );
        assert_eq!(
            risc0_zkvm::sha::Digestible::digest(&claim).as_bytes(),
            &claim_digest
        );
    }
}

#[test]
fn default_concurrency_semaphore_caps_at_one() {
    let prover = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();
    assert_eq!(
        prover.config().max_concurrent_proofs,
        DEFAULT_MAX_CONCURRENT_PROOFS
    );
    assert_eq!(prover.available_permits(), 1);
    assert_eq!(guest_image_id(), PINNED_GUEST_IMAGE_ID);
}

#[tokio::test]
async fn preflight_rejects_forged_voucher_before_proving() {
    let mut batch = build_sdk_settlement_batch();
    batch.vouchers[0].signature[0] ^= 0xff;
    let prover = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();
    let err = prover
        .prove_settlement_batch(batch)
        .await
        .expect_err("forged voucher must fail pre-flight before invoking prover");
    assert!(matches!(err, ProverError::PreflightFailed(_)));
}

#[test]
fn preflight_rejects_forged_tee_and_zkml_inference_claims() {
    let prover = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();
    let payload = b"inert-unverified-payload".to_vec();
    let digest = hash_blake3(&payload);

    let forged_tdx = InferenceClaimInput {
        chain_id: 31_337,
        verifying_contract: [0x77u8; 20],
        inference_root: hash_blake3(b"spice-inference-root"),
        model_weights_cid_hash: hash_blake3(b"bafk2-llama3-weights"),
        provenance_route: GuestProvenanceRoute::TeeAccelerated,
        proof_digest: digest,
        measurement_digest: hash_blake3(b"tdx-mrtd"),
        prover_pubkey: b"tdx-enclave-key".to_vec(),
        signature_or_evidence: payload.clone(),
        afir_receipt: None,
        tdx_collateral: None,
        zkml_input: None,
    };
    let tdx_err = prover
        .preflight(&GuestRequest::InferenceClaim(forged_tdx))
        .expect_err("forged TDX claim with matching BLAKE3 digest must be rejected");
    assert!(matches!(
        tdx_err,
        ProverError::PreflightFailed(GuestError::InvalidTdxQuote(_))
    ));

    let forged_zkml = InferenceClaimInput {
        chain_id: 31_337,
        verifying_contract: [0x77u8; 20],
        inference_root: hash_blake3(b"spice-inference-root"),
        model_weights_cid_hash: hash_blake3(b"bafk2-llama3-weights"),
        provenance_route: GuestProvenanceRoute::ZkmlCertified,
        proof_digest: digest,
        measurement_digest: [0u8; 32],
        prover_pubkey: b"zkml-prover".to_vec(),
        signature_or_evidence: payload,
        afir_receipt: None,
        tdx_collateral: None,
        zkml_input: None,
    };
    let zkml_err = prover
        .preflight(&GuestRequest::InferenceClaim(forged_zkml))
        .expect_err("forged ZKML claim with matching BLAKE3 digest must be rejected");
    assert!(matches!(
        zkml_err,
        ProverError::PreflightFailed(GuestError::InvalidZkmlProof(_))
    ));
}

#[cfg(feature = "local-prover")]
#[tokio::test]
async fn pinned_image_id_matches_and_zkvm_executes_all_three_request_variants() {
    let computed = guest_image_id();
    assert_eq!(
        computed,
        PINNED_GUEST_IMAGE_ID,
        "compiled P2P zkVM guest ELF image_id {} diverged from PINNED_GUEST_IMAGE_ID",
        hex::encode(computed)
    );

    let prover = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();

    // 1. SettlementBatch (signed via arkhe-hyperspace-sdk)
    let settlement_abi = prover
        .execute_in_zkvm(GuestRequest::SettlementBatch(build_sdk_settlement_batch()))
        .await
        .expect("SettlementBatch guest execution in RISC Zero zkVM must succeed");
    assert_eq!(settlement_abi.len(), 256);

    // 2. BftQuorum (Ed25519 >2/3 quorum)
    let bft_abi = prover
        .execute_in_zkvm(GuestRequest::BftQuorum(build_bft_quorum_input()))
        .await
        .expect("BftQuorum guest execution in RISC Zero zkVM must succeed");
    assert_eq!(bft_abi.len(), 384);

    // 3. InferenceClaim (ML-DSA-65 AFiR)
    let inference_abi = prover
        .execute_in_zkvm(GuestRequest::InferenceClaim(build_inference_claim_input()))
        .await
        .expect("InferenceClaim guest execution in RISC Zero zkVM must succeed");
    assert_eq!(inference_abi.len(), 320);

    // 4. Verify RISC Zero 3.1.0 selector and ReceiptClaim::ok digest match ArkheZkVerifier.sol
    let params_digest = risc0_zkvm::sha::Digestible::digest(
        &risc0_zkvm::Groth16ReceiptVerifierParameters::default(),
    );
    assert_eq!(&params_digest.as_bytes()[..4], &RISC0_GROTH16_SELECTOR);

    let golden_journal = b"arkhe-p2p-golden-risc0-journal-v1".to_vec();
    let claim = risc0_zkvm::ReceiptClaim::ok(
        risc0_zkvm::Digest::from_bytes(computed),
        golden_journal.clone(),
    );
    let claim_digest = risc0_zkvm::sha::Digestible::digest(&claim);
    println!("GOLDEN_IMAGE_ID=0x{}", hex::encode(computed));
    println!(
        "GOLDEN_JOURNAL_SHA256=0x{}",
        hex::encode(arkhe_zkvm_prover::sha256_bytes(&golden_journal))
    );
    println!(
        "GOLDEN_CLAIM_DIGEST=0x{}",
        hex::encode(claim_digest.as_bytes())
    );
}

#[cfg(feature = "bonsai")]
#[tokio::test]
async fn bonsai_http_backend_completes_proving_flow() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let batch = build_sdk_settlement_batch();
    let prover_preflight = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();
    let expected_journal = prover_preflight
        .preflight(&GuestRequest::SettlementBatch(batch.clone()))
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let journal_for_server = expected_journal.clone();
    let base_for_server = base_url.clone();
    let server = tokio::spawn(async move {
        for _ in 0..7 {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 65536];
            let n = socket.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or_default();

            let (status, body) = if first_line.starts_with("GET /images/upload/") {
                ("204 No Content", String::new())
            } else if first_line.starts_with("GET /inputs/upload") {
                (
                    "200 OK",
                    serde_json::json!({
                        "url": format!("{base_for_server}/put-input"),
                        "uuid": "inp-1"
                    })
                    .to_string(),
                )
            } else if first_line.starts_with("PUT /put-input") {
                ("200 OK", String::new())
            } else if first_line.starts_with("POST /sessions/create") {
                (
                    "200 OK",
                    serde_json::json!({ "uuid": "sess-1" }).to_string(),
                )
            } else if first_line.starts_with("GET /sessions/status/sess-1") {
                (
                    "200 OK",
                    serde_json::json!({ "status": "SUCCEEDED" }).to_string(),
                )
            } else if first_line.starts_with("POST /snark/create") {
                (
                    "200 OK",
                    serde_json::json!({ "uuid": "snark-1" }).to_string(),
                )
            } else if first_line.starts_with("GET /snark/status/snark-1") {
                let word = vec![1u8; 32];
                (
                    "200 OK",
                    serde_json::json!({
                        "status": "SUCCEEDED",
                        "output": {
                            "snark": {
                                "a": [word, word],
                                "b": [[word, word], [word, word]],
                                "c": [word, word]
                            },
                            "journal": journal_for_server
                        }
                    })
                    .to_string(),
                )
            } else {
                ("404 Not Found", String::new())
            };

            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        }
    });

    let mut cfg = ProverConfig::bonsai(&base_url, "test-api-key");
    if let arkhe_zkvm_prover::ProverBackend::Bonsai {
        ref mut poll_interval_ms,
        ..
    } = cfg.backend
    {
        *poll_interval_ms = 10;
    }
    let prover = EmbeddedZkvmProver::new(cfg).unwrap();
    let proof = prover
        .prove_settlement_batch(batch)
        .await
        .expect("Bonsai mock HTTP flow must succeed");

    server.await.unwrap();

    assert_eq!(proof.public_values, expected_journal);
    assert_eq!(proof.raw_seal.len(), 256);
    assert_eq!(proof.proof_bytes.len(), 260);
    assert_eq!(&proof.proof_bytes[..4], &RISC0_GROTH16_SELECTOR);
}

#[cfg(feature = "bonsai")]
#[tokio::test]
async fn test_bonsai_client_enforces_presigned_host_allowlist_and_egress_guards() {
    use arkhe_zkvm_prover::MAX_BONSAI_RESPONSE_BYTES;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let batch = build_sdk_settlement_batch();
    let prover_preflight = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();
    let expected_journal = prover_preflight
        .preflight(&GuestRequest::SettlementBatch(batch.clone()))
        .unwrap();

    // Helper que inicia um listener armadilha para garantir 0 requisições indevidas.
    async fn spawn_trap_server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });
        (addr, hits)
    }

    // 1. presigned_host_allowlist rejeita host não listado para PUT de input e PUT de imagem ELF.
    {
        let (trap_addr, trap_hits) = spawn_trap_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let base_url = format!("http://{api_addr}");
        let presigned_url = format!("http://{trap_addr}/put-input");

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default();
                let (status, body) = if first_line.starts_with("GET /images/upload/") {
                    ("204 No Content", String::new())
                } else if first_line.starts_with("GET /inputs/upload") {
                    (
                        "200 OK",
                        serde_json::json!({ "url": presigned_url, "uuid": "inp-blocked" })
                            .to_string(),
                    )
                } else {
                    ("404 Not Found", String::new())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let cfg = ProverConfig::bonsai(&base_url, "test-api-key")
            .with_presigned_host_allowlist(["uploads.bonsai.example"]);
        let prover = EmbeddedZkvmProver::new(cfg).unwrap();
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err("PUT pré-assinado para host fora da allowlist deve falhar fail-closed");
        assert!(
            matches!(err, ProverError::BonsaiHttp(_)),
            "esperado ProverError::BonsaiHttp para host fora da allowlist, obtido: {err:?}"
        );
        server.await.unwrap();
        assert_eq!(
            trap_hits.load(Ordering::SeqCst),
            0,
            "cliente Bonsai não pode enviar PUT para host fora da presigned_host_allowlist"
        );
    }

    // 2. presigned_host_allowlist vazia (`Some(vec![])`) bloqueia PUT de imagem ELF (fail-closed).
    {
        let (trap_addr, trap_hits) = spawn_trap_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let base_url = format!("http://{api_addr}");
        let presigned_img_url = format!("http://{trap_addr}/put-elf");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = socket.read(&mut buf).await.unwrap();
            let body = serde_json::json!({ "url": presigned_img_url }).to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        });

        let cfg = ProverConfig::bonsai(&base_url, "test-api-key")
            .with_presigned_host_allowlist(Vec::<String>::new());
        let prover = EmbeddedZkvmProver::new(cfg).unwrap();
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err("presigned_host_allowlist vazia deve bloquear PUT de imagem fail-closed");
        assert!(matches!(err, ProverError::BonsaiHttp(_)));
        server.await.unwrap();
        assert_eq!(
            trap_hits.load(Ordering::SeqCst),
            0,
            "allowlist vazia não pode enviar PUT de imagem"
        );
    }

    // 3. Anti-SSRF bloqueia metadata de nuvem, IP privado, HTTP em texto claro externo, file:// e porta loopback distinta sem allowlist.
    let (trap_addr, trap_hits) = spawn_trap_server().await;
    let ssrf_targets = [
        "http://169.254.169.254/latest/meta-data/".to_string(),
        "https://10.0.0.1/upload".to_string(),
        "http://uploads.example.com/put".to_string(),
        "file:///etc/passwd".to_string(),
        format!("http://{trap_addr}/internal-admin"),
    ];
    for target in ssrf_targets {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let base_url = format!("http://{api_addr}");
        let target_bg = target.clone();

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default();
                let (status, body) = if first_line.starts_with("GET /images/upload/") {
                    ("204 No Content", String::new())
                } else {
                    (
                        "200 OK",
                        serde_json::json!({ "url": target_bg, "uuid": "inp-ssrf" }).to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let cfg = ProverConfig::bonsai(&base_url, "test-api-key");
        let prover = EmbeddedZkvmProver::new(cfg).unwrap();
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err(&format!(
                "URL pré-assinada bloqueada por anti-SSRF deveria falhar: {target}"
            ));
        assert!(
            matches!(err, ProverError::BonsaiHttp(_)),
            "esperado ProverError::BonsaiHttp para alvo SSRF {target}, obtido: {err:?}"
        );
        server.await.unwrap();
    }
    assert_eq!(
        trap_hits.load(Ordering::SeqCst),
        0,
        "anti-SSRF não pode permitir PUT em porta loopback distinta sem allowlist"
    );

    // 4. Policy::none() impede seguir redirecionamento HTTP 302 para outro destino.
    {
        let (redirect_trap_addr, redirect_hits) = spawn_trap_server().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let base_url = format!("http://{api_addr}");
        let redirect_location = format!("http://{redirect_trap_addr}/secret");

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let _ = socket.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: {redirect_location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        });

        let cfg = ProverConfig::bonsai(&base_url, "test-api-key");
        let prover = EmbeddedZkvmProver::new(cfg).unwrap();
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err("redirecionamento 302 deve ser rejeitado por Policy::none()");
        assert!(matches!(err, ProverError::BonsaiHttp(_)));
        server.await.unwrap();
        assert_eq!(
            redirect_hits.load(Ordering::SeqCst),
            0,
            "Policy::none() não pode seguir redirecionamento 302"
        );
    }

    // 5. Teto de bytes rejeita resposta JSON acima de MAX_BONSAI_RESPONSE_BYTES.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let base_url = format!("http://{api_addr}");

        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 8192];
                let n = socket.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default();
                if first_line.starts_with("GET /images/upload/") {
                    let resp =
                        "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    let _ = socket.write_all(resp.as_bytes()).await;
                } else {
                    let oversized_padding = "a".repeat(MAX_BONSAI_RESPONSE_BYTES + 128);
                    let body = format!(
                        "{{\"url\":\"http://127.0.0.1:1/put\",\"uuid\":\"{oversized_padding}\"}}"
                    );
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            }
        });

        let cfg = ProverConfig::bonsai(&base_url, "test-api-key");
        let prover = EmbeddedZkvmProver::new(cfg).unwrap();
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err("resposta JSON acima de MAX_BONSAI_RESPONSE_BYTES deve falhar fail-closed");
        assert!(matches!(err, ProverError::BonsaiHttp(_)));
        server.await.unwrap();
    }

    // 6. Caminho positivo: host explicitamente autorizado na presigned_host_allowlist completa o fluxo.
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = listener.local_addr().unwrap();
        let base_url = format!("http://{api_addr}");
        let base_for_server = base_url.clone();
        let journal_for_server = expected_journal.clone();

        let server = tokio::spawn(async move {
            for _ in 0..7 {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 65536];
                let n = socket.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default();
                let (status, body) = if first_line.starts_with("GET /images/upload/") {
                    ("204 No Content", String::new())
                } else if first_line.starts_with("GET /inputs/upload") {
                    (
                        "200 OK",
                        serde_json::json!({
                            "url": format!("{base_for_server}/put-input"),
                            "uuid": "inp-allowed"
                        })
                        .to_string(),
                    )
                } else if first_line.starts_with("PUT /put-input") {
                    ("200 OK", String::new())
                } else if first_line.starts_with("POST /sessions/create") {
                    (
                        "200 OK",
                        serde_json::json!({ "uuid": "sess-allowed" }).to_string(),
                    )
                } else if first_line.starts_with("GET /sessions/status/sess-allowed") {
                    (
                        "200 OK",
                        serde_json::json!({ "status": "SUCCEEDED" }).to_string(),
                    )
                } else if first_line.starts_with("POST /snark/create") {
                    (
                        "200 OK",
                        serde_json::json!({ "uuid": "snark-allowed" }).to_string(),
                    )
                } else if first_line.starts_with("GET /snark/status/snark-allowed") {
                    let word = vec![1u8; 32];
                    (
                        "200 OK",
                        serde_json::json!({
                            "status": "SUCCEEDED",
                            "output": {
                                "snark": {
                                    "a": [word, word],
                                    "b": [[word, word], [word, word]],
                                    "c": [word, word]
                                },
                                "journal": journal_for_server
                            }
                        })
                        .to_string(),
                    )
                } else {
                    ("404 Not Found", String::new())
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let mut cfg = ProverConfig::bonsai(&base_url, "test-api-key")
            .with_presigned_host_allowlist(["127.0.0.1"]);
        if let arkhe_zkvm_prover::ProverBackend::Bonsai {
            ref mut poll_interval_ms,
            ..
        } = cfg.backend
        {
            *poll_interval_ms = 10;
        }
        let prover = EmbeddedZkvmProver::new(cfg).unwrap();
        let proof = prover
            .prove_settlement_batch(batch)
            .await
            .expect("host explicitamente autorizado na presigned_host_allowlist deve passar");
        server.await.unwrap();
        assert_eq!(proof.public_values, expected_journal);
    }
}

#[cfg(feature = "bonsai")]
#[tokio::test]
async fn test_bonsai_client_rejects_ssrf_presigned_url_302_and_oversized_body() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let batch = build_sdk_settlement_batch();

    // 1. Endpoint api_url inválido/SSRF deve falhar fail-closed antes de qualquer conexão.
    for bad_api_url in [
        "",
        "http://api.bonsai.xyz",
        "https://169.254.169.254",
        "https://[fe80::1]",
        "https://10.0.0.1",
        "https://172.16.0.1",
        "https://192.168.1.10",
        "https://[::ffff:169.254.169.254]",
        "https://user:pass@api.bonsai.xyz",
        "ftp://api.bonsai.xyz",
    ] {
        let prover = EmbeddedZkvmProver::new(ProverConfig::bonsai(bad_api_url, "secret-key"))
            .expect("construção do provador deve suceder");
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err(&format!(
                "api_url maliciosa '{bad_api_url}' deve ser rejeitada fail-closed"
            ));
        assert!(
            matches!(err, ProverError::InvalidConfig(_)),
            "esperado InvalidConfig para '{bad_api_url}', obtido: {err:?}"
        );
    }

    // 2. HTTP 302 nunca pode encaminhar x-api-key para outro destino (Policy::none()).
    {
        let redirect_target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect_target_addr = redirect_target_listener.local_addr().unwrap();
        let leaked_hits = Arc::new(AtomicUsize::new(0));
        let leaked_hits_server = Arc::clone(&leaked_hits);

        let target_task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = redirect_target_listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let _ = socket.read(&mut buf).await;
                leaked_hits_server.fetch_add(1, Ordering::SeqCst);
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });

        let mock_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_addr = mock_listener.local_addr().unwrap();
        let mock_server = tokio::spawn(async move {
            let (mut socket, _) = mock_listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{redirect_target_addr}/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            let _ = socket.write_all(resp.as_bytes()).await;
        });

        let prover = EmbeddedZkvmProver::new(ProverConfig::bonsai(
            format!("http://{mock_addr}"),
            "top-secret-bonsai-key",
        ))
        .unwrap();
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err("redirecionamento HTTP 302 deve ser rejeitado fail-closed");
        assert!(
            matches!(err, ProverError::BonsaiHttp(_)),
            "esperado BonsaiHttp em 302, obtido: {err:?}"
        );

        mock_server.await.unwrap();
        target_task.abort();
        assert_eq!(
            leaked_hits.load(Ordering::SeqCst),
            0,
            "x-api-key não pode ser encaminhada após redirecionamento HTTP 302"
        );
    }

    // 3. URLs pré-assinadas SSRF (upload.url em images/upload e input_upload.url em inputs/upload)
    //    devem falhar fail-closed antes de qualquer PUT.
    {
        let malicious_presigned_urls = [
            "__LOOPBACK_WITH_CREDS__",
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "https://[fe80::1]/upload",
            "https://10.0.0.1/upload",
            "https://user:pass@s3.example.com/object",
            "http://example.com/upload",
        ];

        for (idx, bad_presigned) in malicious_presigned_urls.iter().enumerate() {
            // Alterna entre testar upload.url (images/upload) e input_upload.url (inputs/upload).
            let test_image_upload = idx % 2 == 0;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let put_hits = Arc::new(AtomicUsize::new(0));
            let put_hits_server = Arc::clone(&put_hits);
            let bad_url_for_server = if *bad_presigned == "__LOOPBACK_WITH_CREDS__" {
                format!("http://user:pass@{addr}/put-should-not-run")
            } else {
                (*bad_presigned).to_string()
            };

            let server = tokio::spawn(async move {
                let max_reqs = if test_image_upload { 1 } else { 2 };
                for _ in 0..max_reqs {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut buf = vec![0u8; 8192];
                    let n = socket.read(&mut buf).await.unwrap();
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or_default();

                    if first_line.starts_with("PUT ") {
                        put_hits_server.fetch_add(1, Ordering::SeqCst);
                    }

                    let (status, body) = if first_line.starts_with("GET /images/upload/") {
                        if test_image_upload {
                            (
                                "200 OK",
                                serde_json::json!({
                                    "url": bad_url_for_server,
                                    "uuid": "img-bad"
                                })
                                .to_string(),
                            )
                        } else {
                            ("204 No Content", String::new())
                        }
                    } else if first_line.starts_with("GET /inputs/upload") {
                        (
                            "200 OK",
                            serde_json::json!({
                                "url": bad_url_for_server,
                                "uuid": "inp-bad"
                            })
                            .to_string(),
                        )
                    } else {
                        ("404 Not Found", String::new())
                    };

                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = socket.write_all(resp.as_bytes()).await;
                }
            });

            let prover =
                EmbeddedZkvmProver::new(ProverConfig::bonsai(format!("http://{addr}"), "test-key"))
                    .unwrap();
            let err = prover
                .prove_settlement_batch(batch.clone())
                .await
                .expect_err(&format!(
                    "URL pré-assinada maliciosa '{bad_presigned}' deve falhar fail-closed"
                ));
            assert!(
                matches!(err, ProverError::BonsaiHttp(_)),
                "esperado BonsaiHttp para URL pré-assinada '{bad_presigned}', obtido: {err:?}"
            );

            server.await.unwrap();
            assert_eq!(
                put_hits.load(Ordering::SeqCst),
                0,
                "nenhum PUT deve ser emitido para URL pré-assinada rejeitada"
            );
        }
    }

    // 4. Resposta JSON > 4 MiB deve ser rejeitada fail-closed (com e sem Content-Length).
    for use_content_length in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1a requisição: GET /images/upload -> 204 No Content
            let (mut socket1, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = socket1.read(&mut buf).await;
            let _ = socket1
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;

            // 2a requisição: GET /inputs/upload -> corpo JSON > 4 MiB
            let (mut socket2, _) = listener.accept().await.unwrap();
            let _ = socket2.read(&mut buf).await;
            let oversized_padding = "a".repeat(4 * 1024 * 1024 + 64);
            let body =
                format!(r#"{{"url":"http://{addr}/put-input","uuid":"{oversized_padding}"}}"#);
            let header = if use_content_length {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
            } else {
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
                    .to_string()
            };
            let _ = socket2.write_all(header.as_bytes()).await;
            let _ = socket2.write_all(body.as_bytes()).await;
        });

        let prover =
            EmbeddedZkvmProver::new(ProverConfig::bonsai(format!("http://{addr}"), "test-key"))
                .unwrap();
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err("resposta Bonsai > 4 MiB deve ser rejeitada fail-closed");
        assert!(
            matches!(err, ProverError::BonsaiHttp(_)),
            "esperado BonsaiHttp para corpo > 4 MiB (content_length={use_content_length}), obtido: {err:?}"
        );

        server.await.unwrap();
    }
}

#[cfg(feature = "bonsai")]
#[tokio::test]
async fn bonsai_responses_reject_unknown_fields() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let batch = build_sdk_settlement_batch();
    let prover_preflight = EmbeddedZkvmProver::new(ProverConfig::local()).unwrap();
    let expected_journal = prover_preflight
        .preflight(&GuestRequest::SettlementBatch(batch.clone()))
        .unwrap();

    // Testa injeção de campo desconhecido em cada um dos 6 schemas Deserialize de bonsai.rs:
    // 0: UploadRes, 1: CreateSessionRes, 2: SessionStatusRes,
    // 3: SnarkStatusRes, 4: SnarkReceiptPayload, 5: Groth16SealJson.
    for stage in 0..6usize {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let base_for_server = base_url.clone();
        let journal_for_server = expected_journal.clone();

        let expected_reqs = match stage {
            0 => 2, // GET /images/upload + GET /inputs/upload (UploadRes)
            1 => 4, // + PUT /put-input + POST /sessions/create (CreateSessionRes)
            2 => 5, // + GET /sessions/status/sess-1 (SessionStatusRes)
            _ => 7, // + POST /snark/create + GET /snark/status/snark-1 (SnarkStatusRes / SnarkReceiptPayload / Groth16SealJson)
        };

        let server = tokio::spawn(async move {
            for _ in 0..expected_reqs {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = vec![0u8; 65536];
                let n = socket.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or_default();

                let (status, body) = if first_line.starts_with("GET /images/upload/") {
                    ("204 No Content", String::new())
                } else if first_line.starts_with("GET /inputs/upload") {
                    let mut obj = serde_json::json!({
                        "url": format!("{base_for_server}/put-input"),
                        "uuid": "inp-1"
                    });
                    if stage == 0 {
                        obj["unexpected_field"] = serde_json::json!("injected");
                    }
                    ("200 OK", obj.to_string())
                } else if first_line.starts_with("PUT /put-input") {
                    ("200 OK", String::new())
                } else if first_line.starts_with("POST /sessions/create") {
                    let mut obj = serde_json::json!({ "uuid": "sess-1" });
                    if stage == 1 {
                        obj["unexpected_field"] = serde_json::json!("injected");
                    }
                    ("200 OK", obj.to_string())
                } else if first_line.starts_with("GET /sessions/status/sess-1") {
                    let mut obj = serde_json::json!({ "status": "SUCCEEDED" });
                    if stage == 2 {
                        obj["unexpected_field"] = serde_json::json!("injected");
                    }
                    ("200 OK", obj.to_string())
                } else if first_line.starts_with("POST /snark/create") {
                    (
                        "200 OK",
                        serde_json::json!({ "uuid": "snark-1" }).to_string(),
                    )
                } else if first_line.starts_with("GET /snark/status/snark-1") {
                    let word = vec![1u8; 32];
                    let mut snark = serde_json::json!({
                        "a": [word, word],
                        "b": [[word, word], [word, word]],
                        "c": [word, word]
                    });
                    if stage == 5 {
                        snark["unexpected_field"] = serde_json::json!("injected");
                    }
                    let mut output = serde_json::json!({
                        "snark": snark,
                        "journal": journal_for_server
                    });
                    if stage == 4 {
                        output["unexpected_field"] = serde_json::json!("injected");
                    }
                    let mut root = serde_json::json!({
                        "status": "SUCCEEDED",
                        "output": output
                    });
                    if stage == 3 {
                        root["unexpected_field"] = serde_json::json!("injected");
                    }
                    ("200 OK", root.to_string())
                } else {
                    ("404 Not Found", String::new())
                };

                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let mut cfg = ProverConfig::bonsai(&base_url, "test-api-key");
        if let arkhe_zkvm_prover::ProverBackend::Bonsai {
            ref mut poll_interval_ms,
            ..
        } = cfg.backend
        {
            *poll_interval_ms = 10;
        }
        let prover = EmbeddedZkvmProver::new(cfg).unwrap();
        let err = prover
            .prove_settlement_batch(batch.clone())
            .await
            .expect_err(&format!(
                "resposta Bonsai com campo desconhecido no estágio {stage} deve falhar fail-closed"
            ));
        assert!(
            matches!(err, ProverError::BonsaiHttp(ref msg) if msg.contains("unknown field")),
            "esperado BonsaiHttp com 'unknown field' no estágio {stage}, obtido: {err:?}"
        );
        server.await.unwrap();
    }
}
