use arkhe_pqc_core::{generate_ml_dsa_65_keypair, MlDsa65PrivateKey};
use arkhe_zkvm_guest::{
    afir_receipt_v2_signing_payload, compute_quorum_certificate_hash, compute_validator_set_hash,
    compute_vote_signing_digest, execute_guest_request, hash_blake3, hash_keccak256,
    settlement_canonical_payload, tdx_report_data_commitment, verify_inference_claim,
    verify_mldsa65_settlement_batch, verify_openclaw_bft_quorum, zkml_public_inputs_commitment,
    AfirReceiptClaimInput, BftQuorumInput, GuestBftVote, GuestError, GuestJournalHeader,
    GuestProvenanceRoute, GuestQuorumCertificate, GuestRequest, GuestValidatorSet,
    InferenceClaimInput, InferencePublicValues, SettlementBatchInput, SettlementVoucher,
    TdxQuoteCollateralInput, ZkmlVerificationInput, AFIR_INFERENCE_FIPS204_CONTEXT,
    AFIR_RECEIPT_VERSION, BFT_QUORUM_WORKLOAD_DOMAIN, BFT_QUORUM_WORKLOAD_ID,
    INFERENCE_CLAIM_WORKLOAD_DOMAIN, INFERENCE_CLAIM_WORKLOAD_ID, SETTLEMENT_FIPS204_CONTEXT,
    SETTLEMENT_WORKLOAD_DOMAIN, SETTLEMENT_WORKLOAD_ID, TDX_DCAP_ATT_KEY_TYPE_ECDSA_P256,
    TDX_DCAP_MIN_QUOTE_LEN, TDX_DCAP_MRTD_OFFSET, TDX_DCAP_QUOTE_VERSION_4,
    TDX_DCAP_REPORT_DATA_OFFSET, TDX_DCAP_TEE_TYPE_TDX, ZKVM_JOURNAL_ABI_VERSION,
};
use ed25519_dalek::{Signer as Ed25519Signer, SigningKey};
use std::collections::BTreeMap;

fn make_mldsa65_voucher(
    sk: &MlDsa65PrivateKey,
    chain_id: u64,
    verifying_contract: [u8; 20],
    channel_id: [u8; 32],
    cumulative_amount: u64,
    nonce: u64,
) -> SettlementVoucher {
    let payload = settlement_canonical_payload(
        chain_id,
        &verifying_contract,
        &channel_id,
        cumulative_amount,
        nonce,
    );
    let settlement_digest = hash_blake3(&payload);
    let signature = sk
        .sign(&payload, SETTLEMENT_FIPS204_CONTEXT)
        .expect("ML-DSA-65 signing must succeed")
        .to_vec();

    SettlementVoucher {
        chain_id,
        verifying_contract,
        channel_id,
        cumulative_amount,
        nonce,
        settlement_digest,
        signature,
    }
}

#[test]
fn test_guest_verifies_real_mldsa65_settlement_batch_and_rejects_forgeries() {
    let (pk, sk) = generate_ml_dsa_65_keypair().expect("ML-DSA-65 keygen must succeed");
    let pk_bytes = pk.to_bytes().to_vec();
    let pk_hash = hash_blake3(&pk_bytes);

    let chain_id = 31337u64;
    let verifying_contract = [0xABu8; 20];
    let channel_id = hash_blake3(b"arkhe-channel-1");

    let v1 = make_mldsa65_voucher(&sk, chain_id, verifying_contract, channel_id, 250, 1);
    let v2 = make_mldsa65_voucher(&sk, chain_id, verifying_contract, channel_id, 600, 2);
    let v3 = make_mldsa65_voucher(&sk, chain_id, verifying_contract, channel_id, 950, 3);

    let batch = SettlementBatchInput {
        chain_id,
        verifying_contract,
        channel_id,
        sender_pubkey: pk_bytes.clone(),
        expected_sender_pubkey_hash: pk_hash,
        max_deposit: 1000,
        vouchers: vec![v1.clone(), v2.clone(), v3.clone()],
    };

    let public_values = verify_mldsa65_settlement_batch(&batch).expect("valid batch must verify");
    assert_eq!(
        public_values.header,
        GuestJournalHeader {
            workload_id: SETTLEMENT_WORKLOAD_ID,
            abi_version: ZKVM_JOURNAL_ABI_VERSION,
        }
    );
    assert_eq!(
        SETTLEMENT_WORKLOAD_ID,
        hash_blake3(SETTLEMENT_WORKLOAD_DOMAIN)
    );
    assert_eq!(public_values.chain_id, chain_id);
    assert_eq!(public_values.verifying_contract, verifying_contract);
    assert_eq!(public_values.channel_id, channel_id);
    assert_eq!(public_values.sender_pubkey_hash, pk_hash);
    assert_eq!(public_values.cumulative_amount, 950);
    assert_eq!(public_values.nonce, 3);

    // Codificação ABI deve ter exatamente 8 x 32 = 256 bytes (prefixo GuestJournalHeader + 6 palavras)
    let abi = execute_guest_request(&GuestRequest::SettlementBatch(batch.clone())).unwrap();
    assert_eq!(abi.len(), 256);
    assert_eq!(
        GuestJournalHeader::abi_decode_prefix(&abi).unwrap(),
        public_values.header
    );

    // Reject wrong sender_pubkey_hash
    let mut wrong_pk_hash = batch.clone();
    wrong_pk_hash.expected_sender_pubkey_hash = [0xFFu8; 32];
    assert_eq!(
        verify_mldsa65_settlement_batch(&wrong_pk_hash),
        Err(GuestError::InvalidSenderPubkey)
    );

    // Reject forged ML-DSA-65 signature (1-bit flip)
    let mut forged = batch.clone();
    forged.vouchers[2].signature[0] ^= 0x01;
    assert_eq!(
        verify_mldsa65_settlement_batch(&forged),
        Err(GuestError::InvalidMlDsa65Signature { nonce: 3 })
    );

    // Reject non-monotonic nonce
    let mut stale = batch.clone();
    stale.vouchers = vec![v2, v1];
    assert_eq!(
        verify_mldsa65_settlement_batch(&stale),
        Err(GuestError::NonMonotonicNonce {
            previous: 2,
            current: 1,
        })
    );

    // Reject voucher exceeding deposit
    let over_deposit_v =
        make_mldsa65_voucher(&sk, chain_id, verifying_contract, channel_id, 1500, 4);
    let mut over = batch;
    over.vouchers.push(over_deposit_v);
    assert_eq!(
        verify_mldsa65_settlement_batch(&over),
        Err(GuestError::InvalidCumulativeAmount)
    );
}

#[test]
fn test_guest_verifies_real_openclaw_bft_quorum_certificate_and_rejects_attacks() {
    let chain_id = "arkhe-testnet-1".to_string();
    let epoch = 1u64;
    let byzantine_nodes = 1usize; // 4 validators -> f=1, quorum > 2/3 => 3

    let mut signing_keys = BTreeMap::new();
    let mut validators = BTreeMap::new();
    for i in 1..=4u8 {
        let voter_id = format!("validator-{i}");
        let sk = SigningKey::from_bytes(&[i * 17; 32]);
        let vk_bytes = sk.verifying_key().to_bytes();
        validators.insert(voter_id.clone(), vk_bytes);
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

    let proposal_id = hash_blake3(b"governance-proposal-rotate-vkey");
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

    let input = BftQuorumInput {
        evm_chain_id: 31337,
        governance_contract: [0x11u8; 20],
        expected_validator_set_hash: validator_set_hash,
        expected_epoch: epoch,
        validator_set,
        certificate: cert,
    };

    let pv = verify_openclaw_bft_quorum(&input).expect("valid OpenCLAW BFT QC must verify");
    assert_eq!(
        pv.header,
        GuestJournalHeader {
            workload_id: BFT_QUORUM_WORKLOAD_ID,
            abi_version: ZKVM_JOURNAL_ABI_VERSION,
        }
    );
    assert_eq!(
        BFT_QUORUM_WORKLOAD_ID,
        hash_blake3(BFT_QUORUM_WORKLOAD_DOMAIN)
    );
    assert_eq!(pv.validator_set_hash, validator_set_hash);
    assert_eq!(pv.epoch, 1);
    assert_eq!(pv.signed_weight, 3);
    assert_eq!(pv.total_weight, 4);
    assert!(pv.approve);

    // Codificação ABI deve ter exatamente 12 x 32 = 384 bytes (prefixo GuestJournalHeader + 10 palavras)
    let abi = execute_guest_request(&GuestRequest::BftQuorum(input.clone())).unwrap();
    assert_eq!(abi.len(), 384);
    assert_eq!(
        GuestJournalHeader::abi_decode_prefix(&abi).unwrap(),
        pv.header
    );

    // Reject wrong expected_validator_set_hash
    let mut wrong_vs = input.clone();
    wrong_vs.expected_validator_set_hash = [0x99u8; 32];
    assert_eq!(
        verify_openclaw_bft_quorum(&wrong_vs),
        Err(GuestError::ValidatorSetHashMismatch)
    );

    // Reject stale epoch
    let mut stale_epoch = input.clone();
    stale_epoch.expected_epoch = 2;
    assert_eq!(
        verify_openclaw_bft_quorum(&stale_epoch),
        Err(GuestError::BftDomainMismatch)
    );

    // Reject below-quorum certificate (2/4 <= 2/3)
    let mut low_quorum = input.clone();
    low_quorum.certificate.votes.pop();
    low_quorum.certificate.certificate_hash =
        compute_quorum_certificate_hash(&low_quorum.certificate).unwrap();
    assert_eq!(
        verify_openclaw_bft_quorum(&low_quorum),
        Err(GuestError::InsufficientBftQuorum {
            signed: 2,
            total: 4,
        })
    );

    // Reject forged Ed25519 signature
    let mut forged_sig = input;
    forged_sig.certificate.votes[0].signature[0] ^= 0xFF;
    forged_sig.certificate.certificate_hash =
        compute_quorum_certificate_hash(&forged_sig.certificate).unwrap();
    assert_eq!(
        verify_openclaw_bft_quorum(&forged_sig),
        Err(GuestError::InvalidEd25519Signature {
            voter_id: "validator-1".into(),
        })
    );
}

#[test]
fn test_guest_verifies_afir_inference_claim() {
    let (pk, sk) = generate_ml_dsa_65_keypair().expect("ML-DSA-65 keygen must succeed");
    let chain_id = 31337u64;
    let contract = [0x77u8; 20];
    let root = hash_blake3(b"spice-inference-root");
    let cid = "bafk2-llama3-weights";
    let cid_hash = hash_keccak256(cid.as_bytes());
    let pk_bytes = pk.to_bytes().to_vec();

    let receipt = AfirReceiptClaimInput {
        version: AFIR_RECEIPT_VERSION,
        session_id: "sess-guest-afir-v2".into(),
        sequence_number: 1,
        timestamp: 1_770_000_000,
        nonce: [0x44u8; 16],
        model_weights_cid: cid.into(),
        input_digest: hash_blake3(b"prompt"),
        output_digest: hash_blake3(b"completion"),
    };
    let payload =
        afir_receipt_v2_signing_payload(&receipt, &root, &pk_bytes).expect("signing payload");
    let sig = sk
        .sign(&payload, AFIR_INFERENCE_FIPS204_CONTEXT)
        .unwrap()
        .to_vec();
    let proof_digest = hash_blake3(&sig);

    let afir = InferenceClaimInput {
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
    };
    let afir_pv = verify_inference_claim(&afir).expect("valid AFiR claim must verify");
    assert_eq!(
        afir_pv.header,
        GuestJournalHeader {
            workload_id: INFERENCE_CLAIM_WORKLOAD_ID,
            abi_version: ZKVM_JOURNAL_ABI_VERSION,
        }
    );
    assert_eq!(
        INFERENCE_CLAIM_WORKLOAD_ID,
        hash_blake3(INFERENCE_CLAIM_WORKLOAD_DOMAIN)
    );
    assert_eq!(afir_pv.model_weights_cid_hash, cid_hash);
    let afir_abi = afir_pv.abi_encode();
    assert_eq!(afir_abi.len(), 320);
    assert_eq!(
        GuestJournalHeader::abi_decode_prefix(&afir_abi).unwrap(),
        afir_pv.header
    );
    assert_eq!(
        InferencePublicValues::abi_decode(&afir_abi).unwrap(),
        afir_pv
    );

    // Rejeição fail-closed quando model_weights_cid_hash usa BLAKE3 em vez de Keccak-256
    let mut blake3_cid_afir = afir.clone();
    blake3_cid_afir.model_weights_cid_hash = hash_blake3(cid.as_bytes());
    assert!(matches!(
        verify_inference_claim(&blake3_cid_afir),
        Err(GuestError::InvalidInferenceClaim(_))
    ));

    // Rejeição fail-closed quando afir_receipt está ausente
    let mut missing_receipt = afir.clone();
    missing_receipt.afir_receipt = None;
    assert!(matches!(
        verify_inference_claim(&missing_receipt),
        Err(GuestError::InvalidInferenceClaim(_))
    ));

    // Rejeição fail-closed de assinatura AFiR com contexto FIPS 204 vazio (&[])
    let mut empty_ctx_afir = afir.clone();
    empty_ctx_afir.signature_or_evidence = sk
        .sign_deterministic_legacy_empty_context(&payload)
        .unwrap()
        .to_vec();
    empty_ctx_afir.proof_digest = hash_blake3(&empty_ctx_afir.signature_or_evidence);
    assert!(matches!(
        verify_inference_claim(&empty_ctx_afir),
        Err(GuestError::InvalidInferenceClaim(_))
    ));

    // Rejeição fail-closed de assinatura AFiR com contexto de liquidação (domínio cruzado)
    let mut wrong_ctx_afir = afir;
    wrong_ctx_afir.signature_or_evidence = sk
        .sign(&payload, SETTLEMENT_FIPS204_CONTEXT)
        .unwrap()
        .to_vec();
    wrong_ctx_afir.proof_digest = hash_blake3(&wrong_ctx_afir.signature_or_evidence);
    assert!(matches!(
        verify_inference_claim(&wrong_ctx_afir),
        Err(GuestError::InvalidInferenceClaim(_))
    ));
}

fn make_synthetic_tdx_v4_quote(mrtd: &[u8; 48], report_data: &[u8; 64]) -> Vec<u8> {
    let mut quote = vec![0u8; TDX_DCAP_MIN_QUOTE_LEN + 4 + 64];
    quote[0..2].copy_from_slice(&TDX_DCAP_QUOTE_VERSION_4.to_le_bytes());
    quote[2..4].copy_from_slice(&TDX_DCAP_ATT_KEY_TYPE_ECDSA_P256.to_le_bytes());
    quote[4..8].copy_from_slice(&TDX_DCAP_TEE_TYPE_TDX.to_le_bytes());
    quote[TDX_DCAP_MRTD_OFFSET..TDX_DCAP_MRTD_OFFSET + 48].copy_from_slice(mrtd);
    quote[TDX_DCAP_REPORT_DATA_OFFSET..TDX_DCAP_REPORT_DATA_OFFSET + 64]
        .copy_from_slice(report_data);
    quote[TDX_DCAP_MIN_QUOTE_LEN..TDX_DCAP_MIN_QUOTE_LEN + 4]
        .copy_from_slice(&(64u32).to_le_bytes());
    quote
}

fn make_fresh_tdx_collateral() -> TdxQuoteCollateralInput {
    TdxQuoteCollateralInput {
        pck_certificate_chain: b"pck-cert-chain-pem".to_vec(),
        tcb_info: b"{\"tcbInfo\":{}}".to_vec(),
        tcb_info_signature: vec![0x11u8; 64],
        qe_identity: b"{\"enclaveIdentity\":{}}".to_vec(),
        qe_identity_signature: vec![0x22u8; 64],
        root_ca_crl: b"root-ca-crl".to_vec(),
        pck_crl: b"pck-crl".to_vec(),
        pinned_intel_root_ca_digest: hash_blake3(b"intel-sgx-root-ca"),
        collateral_not_after_unix_secs: 2_000_000_000,
        reference_time_unix_secs: 1_900_000_000,
    }
}

#[test]
fn verify_rejects_forged_tee_and_zkml_evidence() {
    let chain_id = 31337u64;
    let contract = [0x77u8; 20];
    let root = hash_blake3(b"spice-inference-root");
    let cid_hash = hash_blake3(b"bafk2-llama3-weights");

    // 1. Forged payload with matching BLAKE3 digest MUST fail closed for both TDX and ZKML.
    let payload = b"inert-unverified-payload".to_vec();
    let digest = hash_blake3(&payload);

    let forged_tdx = InferenceClaimInput {
        chain_id,
        verifying_contract: contract,
        inference_root: root,
        model_weights_cid_hash: cid_hash,
        provenance_route: GuestProvenanceRoute::TeeAccelerated,
        proof_digest: digest,
        measurement_digest: hash_blake3(b"tdx-mrtd"),
        prover_pubkey: b"tdx-enclave-key".to_vec(),
        signature_or_evidence: payload.clone(),
        afir_receipt: None,
        tdx_collateral: None,
        zkml_input: None,
    };
    assert!(matches!(
        verify_inference_claim(&forged_tdx),
        Err(GuestError::InvalidTdxQuote(_))
    ));

    let forged_zkml = InferenceClaimInput {
        chain_id,
        verifying_contract: contract,
        inference_root: root,
        model_weights_cid_hash: cid_hash,
        provenance_route: GuestProvenanceRoute::ZkmlCertified,
        proof_digest: digest,
        measurement_digest: [0u8; 32],
        prover_pubkey: b"zkml-prover".to_vec(),
        signature_or_evidence: payload,
        afir_receipt: None,
        tdx_collateral: None,
        zkml_input: None,
    };
    assert!(matches!(
        verify_inference_claim(&forged_zkml),
        Err(GuestError::InvalidZkmlProof(_))
    ));

    // 2. TDX edge cases: zero measurement_digest, expired/unpinned collateral, truncated header,
    //    cross-chain report_data replay, and fail-closed rejection even when structurally valid.
    let mrtd = [0x42u8; 48];
    let report_data = tdx_report_data_commitment(chain_id, &contract, &root, &cid_hash);
    let valid_shape_quote = make_synthetic_tdx_v4_quote(&mrtd, &report_data);

    let base_tdx = InferenceClaimInput {
        chain_id,
        verifying_contract: contract,
        inference_root: root,
        model_weights_cid_hash: cid_hash,
        provenance_route: GuestProvenanceRoute::TeeAccelerated,
        proof_digest: hash_blake3(&valid_shape_quote),
        measurement_digest: hash_blake3(&mrtd),
        prover_pubkey: b"tdx-enclave-key".to_vec(),
        signature_or_evidence: valid_shape_quote,
        afir_receipt: None,
        tdx_collateral: Some(make_fresh_tdx_collateral()),
        zkml_input: None,
    };

    // Zero measurement_digest
    let mut zero_mrtd = base_tdx.clone();
    zero_mrtd.measurement_digest = [0u8; 32];
    assert!(matches!(
        verify_inference_claim(&zero_mrtd),
        Err(GuestError::InvalidTdxQuote(_))
    ));

    // Expired TCB collateral
    let mut expired_collateral = base_tdx.clone();
    expired_collateral
        .tdx_collateral
        .as_mut()
        .unwrap()
        .reference_time_unix_secs = 2_000_000_000;
    assert!(matches!(
        verify_inference_claim(&expired_collateral),
        Err(GuestError::InvalidTdxQuote(_))
    ));

    // Unpinned Intel Root CA
    let mut unpinned_root = base_tdx.clone();
    unpinned_root
        .tdx_collateral
        .as_mut()
        .unwrap()
        .pinned_intel_root_ca_digest = [0u8; 32];
    assert!(matches!(
        verify_inference_claim(&unpinned_root),
        Err(GuestError::InvalidTdxQuote(_))
    ));

    // Truncated DCAP header
    let truncated = b"intel-tdx-dcap-quote-v4".to_vec();
    let mut truncated_tdx = base_tdx.clone();
    truncated_tdx.proof_digest = hash_blake3(&truncated);
    truncated_tdx.signature_or_evidence = truncated;
    assert!(matches!(
        verify_inference_claim(&truncated_tdx),
        Err(GuestError::InvalidTdxQuote(_))
    ));

    // Cross-chain replay: report_data bound to a different chain_id
    let wrong_chain_rd = tdx_report_data_commitment(chain_id + 1, &contract, &root, &cid_hash);
    let wrong_chain_quote = make_synthetic_tdx_v4_quote(&mrtd, &wrong_chain_rd);
    let mut cross_chain_tdx = base_tdx.clone();
    cross_chain_tdx.proof_digest = hash_blake3(&wrong_chain_quote);
    cross_chain_tdx.signature_or_evidence = wrong_chain_quote;
    assert!(matches!(
        verify_inference_claim(&cross_chain_tdx),
        Err(GuestError::InvalidTdxQuote(_))
    ));

    // Even a structurally valid TDX v4 quote + fresh collateral MUST fail closed unconditionally
    // until full in-guest ECDSA/PCK verification passes live hardware validation.
    assert!(matches!(
        verify_inference_claim(&base_tdx),
        Err(GuestError::UnsupportedProvenanceRoute {
            route: GuestProvenanceRoute::TeeAccelerated,
            ..
        })
    ));

    // 3. ZKML edge cases: cross-chain public_inputs_commitment and fail-closed rejection.
    let vk_bytes = b"pinned-halo2-vk".to_vec();
    let zkml_proof = b"halo2-shplonk-proof".to_vec();
    let base_zkml = InferenceClaimInput {
        chain_id,
        verifying_contract: contract,
        inference_root: root,
        model_weights_cid_hash: cid_hash,
        provenance_route: GuestProvenanceRoute::ZkmlCertified,
        proof_digest: hash_blake3(&zkml_proof),
        measurement_digest: [0u8; 32],
        prover_pubkey: b"zkml-prover".to_vec(),
        signature_or_evidence: zkml_proof,
        afir_receipt: None,
        tdx_collateral: None,
        zkml_input: Some(ZkmlVerificationInput {
            proof_system: "Halo2-KZG".into(),
            verifying_key_digest: hash_blake3(&vk_bytes),
            verifying_key_bytes: vk_bytes,
            public_inputs_commitment: zkml_public_inputs_commitment(
                chain_id, &contract, &root, &cid_hash,
            ),
        }),
    };

    // Wrong verifying_contract binding
    let mut wrong_contract_zkml = base_zkml.clone();
    wrong_contract_zkml
        .zkml_input
        .as_mut()
        .unwrap()
        .public_inputs_commitment =
        zkml_public_inputs_commitment(chain_id, &[0x88u8; 20], &root, &cid_hash);
    assert!(matches!(
        verify_inference_claim(&wrong_contract_zkml),
        Err(GuestError::InvalidZkmlProof(_))
    ));

    // Even a structurally valid ZKML claim MUST fail closed unconditionally until an audited
    // in-guest SNARK/STARK verifier is enabled.
    assert!(matches!(
        verify_inference_claim(&base_zkml),
        Err(GuestError::UnsupportedProvenanceRoute {
            route: GuestProvenanceRoute::ZkmlCertified,
            ..
        })
    ));
}

#[test]
fn zkvm_guest_request_and_headers_reject_unknown_fields() {
    use arkhe_zkvm_guest::{BftQuorumPublicValues, SettlementPublicValues};
    use serde::{de::DeserializeOwned, Serialize};

    fn roundtrip_with_extra_field<T: Serialize + DeserializeOwned>(value: &T, label: &str) {
        let mut cbor_val = ciborium::Value::serialized(value).expect("serialização CBOR válida");
        // Confirma primeiro que o valor canônico sem campos extras desserializa normalmente.
        let mut valid_bytes = Vec::new();
        ciborium::into_writer(&cbor_val, &mut valid_bytes).expect("codificação CBOR válida");
        let _: T = ciborium::from_reader(valid_bytes.as_slice())
            .unwrap_or_else(|e| panic!("{label} válido deveria desserializar: {e}"));

        // Injeta um campo desconhecido no mapa CBOR raiz (ou no payload interno de variante enum).
        match &mut cbor_val {
            ciborium::Value::Map(entries) => {
                if entries.len() == 1 {
                    if let (_, ciborium::Value::Map(inner)) = &mut entries[0] {
                        inner.push((
                            ciborium::Value::Text("unexpected_extra_field".into()),
                            ciborium::Value::Bool(true),
                        ));
                    } else {
                        entries.push((
                            ciborium::Value::Text("unexpected_extra_field".into()),
                            ciborium::Value::Bool(true),
                        ));
                    }
                } else {
                    entries.push((
                        ciborium::Value::Text("unexpected_extra_field".into()),
                        ciborium::Value::Bool(true),
                    ));
                }
            }
            other => panic!("esperado mapa CBOR para {label}, obtido: {other:?}"),
        }

        let mut tampered_bytes = Vec::new();
        ciborium::into_writer(&cbor_val, &mut tampered_bytes).expect("codificação CBOR adulterada");
        let err = ciborium::from_reader::<T, _>(tampered_bytes.as_slice())
            .err()
            .unwrap_or_else(|| panic!("{label} com campo desconhecido deveria falhar fail-closed"));
        assert!(
            err.to_string().contains("unknown field"),
            "esperado erro de campo desconhecido para {label}, obtido: {err}"
        );
    }

    let header = GuestJournalHeader::new(SETTLEMENT_WORKLOAD_ID);
    roundtrip_with_extra_field(&header, "GuestJournalHeader");

    let voucher = SettlementVoucher {
        chain_id: 31337,
        verifying_contract: [0x11u8; 20],
        channel_id: [0x22u8; 32],
        cumulative_amount: 100,
        nonce: 1,
        settlement_digest: [0x33u8; 32],
        signature: vec![0x44u8; 8],
    };
    roundtrip_with_extra_field(&voucher, "SettlementVoucher");

    let settlement_input = SettlementBatchInput {
        chain_id: 31337,
        verifying_contract: [0x11u8; 20],
        channel_id: [0x22u8; 32],
        sender_pubkey: vec![0x55u8; 8],
        expected_sender_pubkey_hash: [0x66u8; 32],
        max_deposit: 1000,
        vouchers: vec![voucher],
    };
    roundtrip_with_extra_field(&settlement_input, "SettlementBatchInput");
    roundtrip_with_extra_field(
        &GuestRequest::SettlementBatch(settlement_input.clone()),
        "GuestRequest::SettlementBatch",
    );

    let settlement_pv = SettlementPublicValues {
        header,
        chain_id: 31337,
        verifying_contract: [0x11u8; 20],
        channel_id: [0x22u8; 32],
        sender_pubkey_hash: [0x66u8; 32],
        cumulative_amount: 100,
        nonce: 1,
    };
    roundtrip_with_extra_field(&settlement_pv, "SettlementPublicValues");

    let mut validators = BTreeMap::new();
    validators.insert("val-1".to_string(), [0x77u8; 32]);
    let validator_set = GuestValidatorSet {
        chain_id: "arkhe-testnet-1".into(),
        epoch: 1,
        byzantine_nodes: 0,
        validators,
        validator_set_hash: [0x88u8; 32],
    };
    roundtrip_with_extra_field(&validator_set, "GuestValidatorSet");

    let cert = GuestQuorumCertificate {
        chain_id: "arkhe-testnet-1".into(),
        epoch: 1,
        validator_set_hash: [0x88u8; 32],
        proposal_id: [0x99u8; 32],
        round: 1,
        approve: true,
        votes: Vec::new(),
        certificate_hash: [0xAAu8; 32],
    };
    roundtrip_with_extra_field(&cert, "GuestQuorumCertificate");

    let bft_input = BftQuorumInput {
        evm_chain_id: 31337,
        governance_contract: [0xBBu8; 20],
        expected_validator_set_hash: [0x88u8; 32],
        expected_epoch: 1,
        validator_set,
        certificate: cert,
    };
    roundtrip_with_extra_field(&bft_input, "BftQuorumInput");
    roundtrip_with_extra_field(
        &GuestRequest::BftQuorum(bft_input),
        "GuestRequest::BftQuorum",
    );

    let bft_pv = BftQuorumPublicValues {
        header: GuestJournalHeader::new(BFT_QUORUM_WORKLOAD_ID),
        chain_id: 31337,
        governance_contract: [0xBBu8; 20],
        validator_set_hash: [0x88u8; 32],
        epoch: 1,
        proposal_id: [0x99u8; 32],
        round: 1,
        approve: true,
        signed_weight: 3,
        total_weight: 4,
        certificate_hash: [0xAAu8; 32],
    };
    roundtrip_with_extra_field(&bft_pv, "BftQuorumPublicValues");

    let inference_pv = InferencePublicValues {
        header: GuestJournalHeader::new(INFERENCE_CLAIM_WORKLOAD_ID),
        chain_id: 31337,
        verifying_contract: [0xCCu8; 20],
        inference_root: [0xDDu8; 32],
        model_weights_cid_hash: [0xEEu8; 32],
        provenance_route: GuestProvenanceRoute::AfirDefault,
        proof_digest: [0x12u8; 32],
        measurement_digest: [0x34u8; 32],
        prover_pubkey_hash: [0x56u8; 32],
    };
    roundtrip_with_extra_field(&inference_pv, "InferencePublicValues");

    // Também rejeita variante desconhecida no envelope GuestRequest.
    let unknown_variant = ciborium::Value::Map(vec![(
        ciborium::Value::Text("UnknownVariant".into()),
        ciborium::Value::Map(vec![]),
    )]);
    let mut unknown_bytes = Vec::new();
    ciborium::into_writer(&unknown_variant, &mut unknown_bytes).unwrap();
    assert!(
        ciborium::from_reader::<GuestRequest, _>(unknown_bytes.as_slice()).is_err(),
        "variante desconhecida de GuestRequest deve falhar fail-closed"
    );
}
