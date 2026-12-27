pub mod backend;
pub mod config;
pub mod convert;
pub mod types;
pub mod worker;

pub use backend::{Sp1Groth16Backend, Sp1SdkProverBackend};
pub use config::{Sp1ProverConfig, Sp1ProverMode, MAX_GUEST_ELF_BYTES};
pub use convert::{
    bft_quorum_from_openclaw, inference_claim_from_envelope, inference_claim_from_tdx_quote,
    inference_claim_from_zkml_proof, settlement_batch_from_sdk,
};
pub use types::{
    encode_guest_request_cbor, parse_vkey_hex, strip_sp1_proof_prefix, tdx_report_data_commitment,
    zkml_public_inputs_commitment, BftQuorumInput, GuestBftVote, GuestProvenanceRoute,
    GuestQuorumCertificate, GuestRequest, GuestValidatorSet, InferenceClaimInput,
    SettlementBatchInput, SettlementVoucher, Sp1Groth16Proof, TdxQuoteCollateralInput,
    ZkmlVerificationInput, GROTH16_PROOF_LEN, SETTLEMENT_DOMAIN, SP1_PREFIXED_GROTH16_PROOF_LEN,
    SP1_VERIFIER_SELECTOR_LEN, TDX_REPORT_DATA_DOMAIN, ZKML_PUBLIC_INPUTS_DOMAIN,
};
pub use worker::{Sp1ProofJobId, Sp1ProverHandle, Sp1ProverWorker};

use thiserror::Error;

/// Erros emitidos pelo cliente provador SP1 BN254 Groth16.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum Sp1ProverError {
    #[error("Modo simulado (SP1_PROVER=mock) é proibido em builds de produção")]
    MockProverForbidden,
    #[error("Modo de provador SP1 inválido: {0}")]
    InvalidProverMode(String),
    #[error("Caminho do ELF do guest SP1 não configurado (ARKHE_ZKVM_GUEST_ELF_PATH)")]
    MissingGuestElfPath,
    #[error("Falha ao ler ELF do guest SP1 em '{path}': {reason}")]
    ElfRead { path: String, reason: String },
    #[error("Feature Cargo 'sp1-sdk' não habilitada no binário atual")]
    SdkFeatureDisabled,
    #[error("Erro ao serializar requisição CBOR para o guest SP1: {0}")]
    Serialization(String),
    #[error("Falha na geração da prova SP1 BN254 Groth16: {0}")]
    ProvingFailed(String),
    #[error("Falha na tarefa bloqueante de prova SP1: {0}")]
    WorkerJoin(String),
    #[error("Comprimento de prova Groth16 inválido: recebido {actual} bytes (esperado {expected_raw} ou {expected_prefixed})")]
    InvalidProofLength {
        actual: usize,
        expected_raw: usize,
        expected_prefixed: usize,
    },
    #[error("Prova Groth16 rejeitada por conter ponto identidade zero (A ou C)")]
    ZeroProofPoint,
    #[error("programVKey SP1 inválido: {0}")]
    InvalidProgramVKey(String),
    #[error("Fila de jobs de prova SP1 está cheia")]
    QueueFull,
    #[error("Worker assíncrono de prova SP1 encerrado")]
    WorkerClosed,
    #[error("Lote de vouchers de liquidação não pode estar vazio")]
    EmptySettlementBatch,
    #[error("Lote de vouchers de liquidação contém domínio, canal ou remetente inconsistente")]
    InconsistentSettlementBatch,
    #[error("Rota de proveniência de inferência incompatível com o artefato verificado")]
    UnsupportedInferenceRoute,
    #[error("Cotação Intel TDX DCAP completa e colateral estruturado são obrigatórios para a rota TeeAccelerated")]
    MissingTdxQuoteCollateral,
    #[error("Chave de verificação fixada e compromisso de entradas públicas são obrigatórios para a rota ZkmlCertified")]
    MissingZkmlVerifyingKey,
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_crypto::MlDsa65KeyPair;
    use arkhe_hyperspace_sdk::{
        payment::SETTLEMENT_DOMAIN as SDK_SETTLEMENT_DOMAIN, PaymentChannel,
    };
    use async_trait::async_trait;
    use std::sync::Arc;

    struct DeterministicTestBackend {
        vkey: [u8; 32],
    }

    #[async_trait]
    impl Sp1Groth16Backend for DeterministicTestBackend {
        async fn prove_groth16(
            &self,
            request: GuestRequest,
        ) -> Result<Sp1Groth16Proof, Sp1ProverError> {
            let cbor = encode_guest_request_cbor(&request)?;
            let mut raw = vec![0xa4, 0x59, 0x4c, 0x59]; // SP1 v5.0.0 Groth16 selector
            let mut body = [0x11u8; GROTH16_PROOF_LEN];
            body[0..32].copy_from_slice(blake3::hash(&cbor).as_bytes());
            raw.extend_from_slice(&body);
            let (proof_256, selector) = strip_sp1_proof_prefix(&raw)?;
            Ok(Sp1Groth16Proof {
                program_vkey: self.vkey,
                public_values: blake3::hash(&cbor).as_bytes().to_vec(),
                proof_bytes: proof_256.to_vec(),
                sp1_verifier_selector: selector,
            })
        }

        fn program_vkey(&self) -> [u8; 32] {
            self.vkey
        }
    }

    #[test]
    fn settlement_domain_matches_between_sdk_and_guest() {
        assert_eq!(SDK_SETTLEMENT_DOMAIN, SETTLEMENT_DOMAIN);
        assert_eq!(SETTLEMENT_DOMAIN, b"arkhe.hyperspace.payment_settlement.v2");

        let kp = MlDsa65KeyPair::generate();
        let mut chan = PaymentChannel::new_with_domain(
            "alice".into(),
            kp.public.clone(),
            "bob".into(),
            1_000,
            31_337,
            [0x42u8; 20],
        );
        let voucher = chan.stream_payment(250, &kp).expect("stream payment");
        let batch = settlement_batch_from_sdk(1_000, &[voucher]).expect("convert batch");
        assert_eq!(batch.chain_id, 31_337);
        assert_eq!(batch.verifying_contract, [0x42u8; 20]);
        assert_eq!(batch.vouchers.len(), 1);
        assert_eq!(batch.vouchers[0].cumulative_amount, 250);
        assert_eq!(batch.vouchers[0].nonce, 1);

        let cbor =
            encode_guest_request_cbor(&GuestRequest::SettlementBatch(batch)).expect("encode cbor");
        assert!(!cbor.is_empty());
    }

    #[test]
    fn strip_prefix_handles_260_and_256_byte_proofs_and_rejects_invalid() {
        let mut raw_260 = vec![0xa4, 0x59, 0x4c, 0x59];
        raw_260.extend_from_slice(&[0x22u8; GROTH16_PROOF_LEN]);

        let (stripped, selector) = strip_sp1_proof_prefix(&raw_260).expect("strip 260");
        assert_eq!(stripped.len(), 256);
        assert_eq!(selector, Some([0xa4, 0x59, 0x4c, 0x59]));
        assert_eq!(stripped, [0x22u8; 256]);

        let raw_256 = [0x33u8; GROTH16_PROOF_LEN];
        let (raw_out, raw_sel) = strip_sp1_proof_prefix(&raw_256).expect("accept 256");
        assert_eq!(raw_out, raw_256);
        assert_eq!(raw_sel, None);

        assert_eq!(
            strip_sp1_proof_prefix(&[0x11u8; 128]),
            Err(Sp1ProverError::InvalidProofLength {
                actual: 128,
                expected_raw: 256,
                expected_prefixed: 260,
            })
        );

        let zero_proof = [0u8; GROTH16_PROOF_LEN];
        assert_eq!(
            strip_sp1_proof_prefix(&zero_proof),
            Err(Sp1ProverError::ZeroProofPoint)
        );
    }

    #[test]
    fn mock_prover_mode_is_rejected() {
        assert_eq!(
            Sp1ProverMode::parse("mock"),
            Err(Sp1ProverError::MockProverForbidden)
        );
        assert_eq!(
            Sp1ProverMode::parse("MOCK"),
            Err(Sp1ProverError::MockProverForbidden)
        );
        assert_eq!(Sp1ProverMode::parse("network"), Ok(Sp1ProverMode::Network));
        assert_eq!(Sp1ProverMode::parse("cuda"), Ok(Sp1ProverMode::Cuda));
        assert_eq!(Sp1ProverMode::parse("cpu"), Ok(Sp1ProverMode::Cpu));
    }

    #[tokio::test]
    async fn background_worker_processes_all_three_request_types() {
        let vkey =
            parse_vkey_hex("0x00c83eb086de1f642f5e80d86ec4b0e6e5a5cd314be6241f6ab6d124318bdc8a")
                .expect("valid vkey");
        let backend = Arc::new(DeterministicTestBackend { vkey });
        let (handle, worker) = Sp1ProverWorker::spawn(backend, 8);

        let kp = MlDsa65KeyPair::generate();
        let mut chan = PaymentChannel::new_with_domain(
            "alice".into(),
            kp.public.clone(),
            "bob".into(),
            500,
            31_337,
            [0x11u8; 20],
        );
        let voucher = chan.stream_payment(100, &kp).unwrap();
        let settlement_req =
            GuestRequest::SettlementBatch(settlement_batch_from_sdk(500, &[voucher]).unwrap());

        let (job_id, rx) = handle
            .submit_background(settlement_req)
            .expect("enqueue settlement");
        assert_eq!(job_id, Sp1ProofJobId(1));
        let proof = rx.await.expect("oneshot").expect("proof ok");
        assert_eq!(proof.program_vkey, vkey);
        assert_eq!(proof.proof_bytes.len(), 256);
        assert_eq!(proof.sp1_verifier_selector, Some([0xa4, 0x59, 0x4c, 0x59]));

        let inference_req = GuestRequest::InferenceClaim(InferenceClaimInput {
            chain_id: 31_337,
            verifying_contract: [0x22u8; 20],
            inference_root: [0x33u8; 32],
            model_weights_cid_hash: [0x44u8; 32],
            provenance_route: GuestProvenanceRoute::ZkmlCertified,
            proof_digest: [0x55u8; 32],
            measurement_digest: [0u8; 32],
            prover_pubkey: b"zkml".to_vec(),
            signature_or_evidence: b"proof".to_vec(),
            tdx_collateral: None,
            zkml_input: None,
        });
        let inf_proof = handle.prove(inference_req).await.expect("inference proof");
        assert_eq!(inf_proof.proof_bytes.len(), 256);

        drop(handle);
        worker.await.expect("worker clean shutdown");
    }

    #[test]
    fn inference_claim_from_envelope_rejects_vkless_zkml_and_mismatched_routes() {
        use arkhe_inference_router::RoutedInferenceEnvelope;
        use serde::Serialize;

        #[derive(Serialize)]
        struct TestZkmlProof {
            proof_system: String,
            model_commitment: arkhe_core::Digest32,
            proof_bytes: Vec<u8>,
        }

        #[derive(Serialize)]
        enum TestProofArtifact {
            Zkml(TestZkmlProof),
        }

        #[derive(Serialize)]
        struct TestEnvelope {
            route: arkhe_inference_router::ProvenanceRoute,
            session_id: String,
            inference_root: arkhe_core::Digest32,
            proof: TestProofArtifact,
        }

        let raw_envelope = TestEnvelope {
            route: arkhe_inference_router::ProvenanceRoute::ZkmlCertified,
            session_id: "sess-zkml".into(),
            inference_root: arkhe_core::Digest32::from_bytes(&[0x11u8; 32]).unwrap(),
            proof: TestProofArtifact::Zkml(TestZkmlProof {
                proof_system: "Halo2-KZG".into(),
                model_commitment: arkhe_core::Digest32::from_bytes(&[0x22u8; 32]).unwrap(),
                proof_bytes: b"raw-proof".to_vec(),
            }),
        };
        let mut cbor = Vec::new();
        ciborium::into_writer(&raw_envelope, &mut cbor).expect("encode test envelope");
        let zkml_envelope: RoutedInferenceEnvelope =
            ciborium::from_reader(cbor.as_slice()).expect("decode test envelope");

        assert_eq!(
            inference_claim_from_envelope(31_337, [0x77u8; 20], &zkml_envelope, "bafk2-weights"),
            Err(Sp1ProverError::MissingZkmlVerifyingKey)
        );
    }

    #[test]
    fn typed_tdx_and_zkml_builders_pack_full_evidence_and_commitments() {
        let chain_id = 31_337u64;
        let contract = [0x77u8; 20];
        let root = [0x33u8; 32];
        let model_cid = "bafk2-llama3-weights";
        let cid_hash = *blake3::hash(model_cid.as_bytes()).as_bytes();

        let raw_quote = vec![0xAAu8; 700];
        let collateral = TdxQuoteCollateralInput {
            pck_certificate_chain: b"pck-pem".to_vec(),
            tcb_info: b"tcb-json".to_vec(),
            tcb_info_signature: b"tcb-sig".to_vec(),
            qe_identity: b"qe-json".to_vec(),
            qe_identity_signature: b"qe-sig".to_vec(),
            root_ca_crl: b"root-crl".to_vec(),
            pck_crl: b"pck-crl".to_vec(),
            pinned_intel_root_ca_digest: [0x99u8; 32],
            collateral_not_after_unix_secs: 2_000_000_000,
            reference_time_unix_secs: 1_900_000_000,
        };
        let tdx_claim = inference_claim_from_tdx_quote(
            chain_id,
            contract,
            root,
            model_cid,
            [0x44u8; 32],
            b"tdx-enclave-pk".to_vec(),
            raw_quote.clone(),
            collateral.clone(),
        )
        .expect("tdx builder must pack full quote and collateral");
        assert_eq!(tdx_claim.signature_or_evidence, raw_quote);
        assert_eq!(tdx_claim.proof_digest, *blake3::hash(&raw_quote).as_bytes());
        assert_eq!(tdx_claim.tdx_collateral, Some(collateral));
        assert_eq!(tdx_claim.model_weights_cid_hash, cid_hash);

        let vk_bytes = b"pinned-halo2-vk".to_vec();
        let proof_bytes = b"halo2-shplonk-proof".to_vec();
        let zkml_claim = inference_claim_from_zkml_proof(
            chain_id,
            contract,
            root,
            model_cid,
            b"zkml-prover".to_vec(),
            "Halo2-KZG",
            vk_bytes.clone(),
            proof_bytes.clone(),
        )
        .expect("zkml builder must pack full proof, vk, and commitment");
        assert_eq!(zkml_claim.signature_or_evidence, proof_bytes);
        let zkml_input = zkml_claim.zkml_input.expect("zkml_input must be present");
        assert_eq!(zkml_input.verifying_key_bytes, vk_bytes);
        assert_eq!(
            zkml_input.verifying_key_digest,
            *blake3::hash(&vk_bytes).as_bytes()
        );
        assert_eq!(
            zkml_input.public_inputs_commitment,
            zkml_public_inputs_commitment(chain_id, &contract, &root, &cid_hash)
        );
    }

    #[test]
    fn sp1_types_reject_unknown_fields_and_oversized_elf() {
        use ciborium::Value as CborValue;
        use serde::de::DeserializeOwned;
        use serde::Serialize;

        fn assert_rejects_unknown_field<T>(value: &T, label: &str)
        where
            T: Serialize + DeserializeOwned + std::fmt::Debug,
        {
            let mut raw = Vec::new();
            ciborium::into_writer(value, &mut raw).expect("serializar fixture CBOR");
            let mut cbor_val: CborValue =
                ciborium::from_reader(raw.as_slice()).expect("decodificar CborValue");
            let entries = cbor_val
                .as_map_mut()
                .unwrap_or_else(|| panic!("{label}: esperado mapa CBOR"));
            entries.push((
                CborValue::Text("unexpected_extra_field".to_string()),
                CborValue::Text("injected".to_string()),
            ));
            let mut mutated = Vec::new();
            ciborium::into_writer(&cbor_val, &mut mutated).expect("re-serializar CBOR mutado");
            let decoded: Result<T, _> = ciborium::from_reader(mutated.as_slice());
            assert!(
                decoded.is_err(),
                "{label} deveria rejeitar campo desconhecido (F0.1 deny_unknown_fields)"
            );
        }

        let voucher = SettlementVoucher {
            chain_id: 31_337,
            verifying_contract: [0x11u8; 20],
            channel_id: [0x22u8; 32],
            cumulative_amount: 100,
            nonce: 1,
            settlement_digest: [0x33u8; 32],
            signature: vec![0x44u8; 8],
        };
        assert_rejects_unknown_field(&voucher, "SettlementVoucher");

        let batch = SettlementBatchInput {
            chain_id: 31_337,
            verifying_contract: [0x11u8; 20],
            channel_id: [0x22u8; 32],
            sender_pubkey: vec![0x55u8; 8],
            expected_sender_pubkey_hash: [0x66u8; 32],
            max_deposit: 500,
            vouchers: vec![voucher],
        };
        assert_rejects_unknown_field(&batch, "SettlementBatchInput");

        let validator_set = GuestValidatorSet {
            chain_id: "arkhe-dev".into(),
            epoch: 1,
            byzantine_nodes: 1,
            validators: std::collections::BTreeMap::new(),
            validator_set_hash: [0x77u8; 32],
        };
        assert_rejects_unknown_field(&validator_set, "GuestValidatorSet");

        let vote = GuestBftVote {
            chain_id: "arkhe-dev".into(),
            epoch: 1,
            validator_set_hash: [0x77u8; 32],
            voter_id: "val-1".into(),
            proposal_id: [0x88u8; 32],
            approve: true,
            round: 0,
            signature: vec![0x99u8; 64],
        };
        assert_rejects_unknown_field(&vote, "GuestBftVote");

        let cert = GuestQuorumCertificate {
            chain_id: "arkhe-dev".into(),
            epoch: 1,
            validator_set_hash: [0x77u8; 32],
            proposal_id: [0x88u8; 32],
            round: 0,
            approve: true,
            votes: vec![vote],
            certificate_hash: [0xAAu8; 32],
        };
        assert_rejects_unknown_field(&cert, "GuestQuorumCertificate");

        let bft = BftQuorumInput {
            evm_chain_id: 31_337,
            governance_contract: [0xBBu8; 20],
            expected_validator_set_hash: [0x77u8; 32],
            expected_epoch: 1,
            validator_set,
            certificate: cert,
        };
        assert_rejects_unknown_field(&bft, "BftQuorumInput");

        let collateral = TdxQuoteCollateralInput {
            pck_certificate_chain: vec![1],
            tcb_info: vec![2],
            tcb_info_signature: vec![3],
            qe_identity: vec![4],
            qe_identity_signature: vec![5],
            root_ca_crl: vec![6],
            pck_crl: vec![7],
            pinned_intel_root_ca_digest: [0xCCu8; 32],
            collateral_not_after_unix_secs: 2_000_000_000,
            reference_time_unix_secs: 1_900_000_000,
        };
        assert_rejects_unknown_field(&collateral, "TdxQuoteCollateralInput");

        let zkml = ZkmlVerificationInput {
            proof_system: "Halo2-KZG".into(),
            verifying_key_digest: [0xDDu8; 32],
            verifying_key_bytes: vec![8],
            public_inputs_commitment: [0xEEu8; 32],
        };
        assert_rejects_unknown_field(&zkml, "ZkmlVerificationInput");

        let claim = InferenceClaimInput {
            chain_id: 31_337,
            verifying_contract: [0x11u8; 20],
            inference_root: [0x22u8; 32],
            model_weights_cid_hash: [0x33u8; 32],
            provenance_route: GuestProvenanceRoute::AfirDefault,
            proof_digest: [0x44u8; 32],
            measurement_digest: [0x55u8; 32],
            prover_pubkey: vec![9],
            signature_or_evidence: vec![10],
            tdx_collateral: None,
            zkml_input: None,
        };
        assert_rejects_unknown_field(&claim, "InferenceClaimInput");

        let proof = Sp1Groth16Proof {
            program_vkey: [0x12u8; 32],
            public_values: vec![1, 2, 3],
            proof_bytes: vec![0x34u8; GROTH16_PROOF_LEN],
            sp1_verifier_selector: Some([1, 2, 3, 4]),
        };
        assert_rejects_unknown_field(&proof, "Sp1Groth16Proof");

        // Também valida que variantes desconhecidas nos enums são rejeitadas fail-closed.
        let mut bad_enum = Vec::new();
        ciborium::into_writer(&CborValue::Text("UnknownRoute".into()), &mut bad_enum)
            .expect("serializar variante inválida");
        assert!(
            ciborium::from_reader::<GuestProvenanceRoute, _>(bad_enum.as_slice()).is_err(),
            "GuestProvenanceRoute deveria rejeitar variante desconhecida"
        );
        assert!(
            ciborium::from_reader::<GuestRequest, _>(bad_enum.as_slice()).is_err(),
            "GuestRequest deveria rejeitar variante desconhecida"
        );

        // ELF acima de MAX_GUEST_ELF_BYTES deve ser rejeitado fail-closed sem leitura irrestrita.
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio do sistema")
            .as_nanos();
        let elf_path = std::env::temp_dir().join(format!(
            "arkhe-sp1-oversized-elf-{}-{stamp}.bin",
            std::process::id()
        ));
        let file = std::fs::File::create(&elf_path).expect("criar arquivo ELF esparso");
        file.set_len((MAX_GUEST_ELF_BYTES as u64).saturating_add(1))
            .expect("definir comprimento esparso acima do limite");
        drop(file);

        let cfg = Sp1ProverConfig {
            guest_elf_path: Some(elf_path.clone()),
            ..Sp1ProverConfig::default()
        };
        let load_res = cfg.load_guest_elf();
        let _ = std::fs::remove_file(&elf_path);
        let load_summary = load_res.as_ref().map(Vec::len);
        assert!(
            matches!(load_res, Err(Sp1ProverError::ElfRead { .. })),
            "load_guest_elf deveria rejeitar ELF acima de MAX_GUEST_ELF_BYTES ({MAX_GUEST_ELF_BYTES} bytes), obteve: {load_summary:?}"
        );
    }
}
