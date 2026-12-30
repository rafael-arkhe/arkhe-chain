#![cfg(feature = "full")]

use arkhe_pqc_core::keygen_ml_dsa_65_from_seed;
use arkhe_verify_core::afir::{
    AfirError, AfirV2Receipt, AFIR_RECEIPT_VERSION, AFIR_V2_FIPS204_CONTEXT,
};
use arkhe_verify_core::mmr::Mmr;
use arkhe_verify_core::zkagent::{
    compute_afir_mmr_leaf_digest, compute_afir_receipt_id, compute_zkagent_statement_digest,
    decode_zkagent_bytes, encode_zkagent_bytes, AgentExecutionMetadata, AgentIoCommitments,
    DeterministicZkAgentVerifier, PinnedVerifyingKey, SnarkProofVerifier, SnarkScheme,
    ZkAgentError, ZkAgentPackage, ZkAgentPackager, ZkAgentTrustPolicy, ZkAgentVerifier,
    PROOF_SCHEME_BN254_GROTH16, ZKAGENT_ENVELOPE_MAX_BYTES, ZKAGENT_ENVELOPE_SCHEMA,
    ZKAGENT_FORMAT_VERSION, ZKAGENT_MAGIC,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const TEST_SNARK_VK_ID: &str = "vk-arkhe-agent-groth16-bn254-v1";

/// Fixture determinístico de verificador SNARK exclusivo para testes de integração:
/// autentica `(scheme, verifying_key_id, verifying_key_digest, public_inputs_digest)` com Ed25519
/// para garantir rejeição determinística sob qualquer adulteração de 1 bit na prova ou nas entradas.
struct DeterministicTestSnarkBackend {
    verifying_key: VerifyingKey,
    vk_digest: [u8; 32],
}

impl DeterministicTestSnarkBackend {
    fn from_seed(seed: [u8; 32]) -> (SigningKey, Self) {
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        let vk_digest = *blake3::hash(verifying_key.as_bytes()).as_bytes();
        (
            signing_key,
            Self {
                verifying_key,
                vk_digest,
            },
        )
    }

    fn proof_message(
        scheme: SnarkScheme,
        verifying_key_id: &str,
        verifying_key_digest: &[u8; 32],
        public_inputs_digest: &[u8; 32],
    ) -> Vec<u8> {
        let mut msg = Vec::new();
        msg.extend_from_slice(b"TEST:SNARK:PROOF:v1\0");
        msg.extend_from_slice(scheme.as_str().as_bytes());
        msg.push(0);
        msg.extend_from_slice(verifying_key_id.as_bytes());
        msg.push(0);
        msg.extend_from_slice(verifying_key_digest);
        msg.extend_from_slice(public_inputs_digest);
        msg
    }

    fn prove(
        signing_key: &SigningKey,
        scheme: SnarkScheme,
        verifying_key_id: &str,
        verifying_key_digest: &[u8; 32],
        public_inputs_digest: &[u8; 32],
    ) -> Vec<u8> {
        let msg = Self::proof_message(
            scheme,
            verifying_key_id,
            verifying_key_digest,
            public_inputs_digest,
        );
        signing_key.sign(&msg).to_bytes().to_vec()
    }
}

impl SnarkProofVerifier for DeterministicTestSnarkBackend {
    fn verify_snark_proof(
        &self,
        scheme: SnarkScheme,
        verifying_key_id: &str,
        verifying_key_digest: &[u8; 32],
        public_inputs_digest: &[u8; 32],
        proof_bytes: &[u8],
    ) -> Result<(), ZkAgentError> {
        if verifying_key_digest != &self.vk_digest {
            return Err(ZkAgentError::SnarkVerificationFailed {
                reason: "verifying_key_digest desconhecido pelo backend SNARK".to_string(),
            });
        }
        let sig = Signature::from_slice(proof_bytes).map_err(|err| {
            ZkAgentError::SnarkVerificationFailed {
                reason: format!("bytes da prova SNARK malformados: {err}"),
            }
        })?;
        let msg = Self::proof_message(
            scheme,
            verifying_key_id,
            verifying_key_digest,
            public_inputs_digest,
        );
        self.verifying_key
            .verify(&msg, &sig)
            .map_err(|err| ZkAgentError::SnarkVerificationFailed {
                reason: format!("prova SNARK inválida para a declaração pública: {err}"),
            })
    }
}

fn build_signed_afir_receipt(seed: u8) -> (AfirV2Receipt, Vec<u8>) {
    let (pk, sk) = keygen_ml_dsa_65_from_seed(&[seed; 32]);
    let pk_bytes = pk.to_bytes().to_vec();
    let mut receipt = AfirV2Receipt {
        version: AFIR_RECEIPT_VERSION,
        session_id: "sess-zkagent-001".to_string(),
        sequence_number: 42,
        timestamp: 1_770_000_123,
        nonce: [0xA7; 16],
        model_weights_cid: "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
            .to_string(),
        input_digest: *blake3::hash(b"prompt:executar-auditoria-zkagent").as_bytes(),
        output_digest: *blake3::hash(b"resposta:auditoria-aprovada").as_bytes(),
        inference_root: *blake3::hash(b"spice-inference-root-001").as_bytes(),
        signer_public_key: pk_bytes.clone(),
        signature: Vec::new(),
    };
    let payload = receipt
        .compute_signing_payload()
        .expect("payload AFiR v2 válido");
    receipt.signature = sk
        .sign_deterministic(&payload, AFIR_V2_FIPS204_CONTEXT)
        .expect("assinatura ML-DSA-65 AFiR v2")
        .to_vec();
    (receipt, pk_bytes)
}

fn build_valid_fixture() -> (
    ZkAgentPackage,
    ZkAgentTrustPolicy,
    DeterministicZkAgentVerifier<DeterministicTestSnarkBackend>,
) {
    let (afir_receipt, afir_pk) = build_signed_afir_receipt(0x3C);
    let (snark_sk, snark_backend) = DeterministicTestSnarkBackend::from_seed([0x5E; 32]);
    let vk_digest = snark_backend.vk_digest;

    let metadata = AgentExecutionMetadata {
        agent_id: "agent-auditor-br-01".to_string(),
        session_id: afir_receipt.session_id.clone(),
        sequence_number: afir_receipt.sequence_number,
        model_weights_cid: afir_receipt.model_weights_cid.clone(),
        executed_at_unix_secs: afir_receipt.timestamp,
        policy_digest: *blake3::hash(b"policy:arkhe-zero-trust-v1").as_bytes(),
        trace_digest: *blake3::hash(b"trace:execution-steps-v1").as_bytes(),
    };
    let io_commitments = AgentIoCommitments {
        input_digest: afir_receipt.input_digest,
        output_digest: afir_receipt.output_digest,
        state_before_digest: *blake3::hash(b"state:before").as_bytes(),
        state_after_digest: *blake3::hash(b"state:after").as_bytes(),
    };

    // Constrói árvore AKG-MMR-v2 real com folhas anteriores para gerar prova com irmãos reais.
    let mut mmr = Mmr::new();
    mmr.append(*blake3::hash(b"evento-anterior-0").as_bytes());
    mmr.append(*blake3::hash(b"evento-anterior-1").as_bytes());

    let receipt_id = compute_afir_receipt_id(&afir_receipt).expect("receipt_id");
    let leaf_digest = compute_afir_mmr_leaf_digest(&receipt_id, &afir_receipt);
    let leaf_index = mmr.append(leaf_digest);
    mmr.append(*blake3::hash(b"evento-posterior-3").as_bytes());
    let mmr_root = mmr.root();
    let mmr_proof = mmr
        .generate_proof(leaf_index as usize)
        .expect("prova de inclusão MMR real");

    let statement_digest = compute_zkagent_statement_digest(
        &metadata,
        &io_commitments,
        &receipt_id,
        &mmr_root,
        &afir_receipt.inference_root,
        SnarkScheme::Bn254Groth16,
        TEST_SNARK_VK_ID,
        &vk_digest,
    );
    let proof_bytes = DeterministicTestSnarkBackend::prove(
        &snark_sk,
        SnarkScheme::Bn254Groth16,
        TEST_SNARK_VK_ID,
        &vk_digest,
        &statement_digest,
    );

    let package = ZkAgentPackager::package_with_existing_proof(
        metadata,
        io_commitments,
        afir_receipt,
        mmr_root,
        mmr_proof,
        SnarkScheme::Bn254Groth16,
        TEST_SNARK_VK_ID.to_string(),
        vk_digest,
        proof_bytes,
    )
    .expect("empacotamento .zkagent válido");

    let policy = ZkAgentTrustPolicy {
        trusted_afir_public_keys: vec![afir_pk],
        allowed_schemes: vec![SnarkScheme::Bn254Groth16],
        trusted_verifying_keys: vec![PinnedVerifyingKey {
            verifying_key_id: TEST_SNARK_VK_ID.to_string(),
            scheme: SnarkScheme::Bn254Groth16,
            verifying_key_digest: vk_digest,
        }],
        expected_mmr_root: Some(mmr_root),
    };

    let verifier = DeterministicZkAgentVerifier::new(snark_backend);
    (package, policy, verifier)
}

/// Teste consumidor principal ("Se eu deletar isto, qual teste falha?"):
/// Verifica um pacote `.zkagent` completo vinculado a um recibo AFiR v2 ML-DSA-65 real e a uma
/// árvore `AKG-MMR-v2` real, e comprova falha imediata se o vínculo MMR ou a checagem SNARK
/// forem violados ou removidos.
#[test]
fn zkagent_end_to_end_afir_mmr_and_snark_binding_fail_closed() {
    let (package, policy, verifier) = build_valid_fixture();

    // 1. Roundtrip binário `.zkagent` com cabeçalho mágico ARKHE:ZKAGENT:v1.
    let encoded = encode_zkagent_bytes(&package).expect("codificação .zkagent");
    assert!(encoded.starts_with(ZKAGENT_MAGIC));
    let decoded = decode_zkagent_bytes(&encoded).expect("decodificação .zkagent");
    assert_eq!(decoded, package);

    let report = verifier
        .verify_bytes(&encoded, &policy)
        .expect("pacote .zkagent válido deve ser aprovado");
    assert_eq!(report.version, ZKAGENT_FORMAT_VERSION);
    assert_eq!(package.schema, ZKAGENT_ENVELOPE_SCHEMA);
    assert_eq!(report.agent_id, "agent-auditor-br-01");
    assert_eq!(report.session_id, "sess-zkagent-001");
    assert_eq!(report.receipt_id, package.afir_mmr.receipt_id);
    assert_eq!(report.mmr_root, package.afir_mmr.mmr_root);
    assert_eq!(report.mmr_leaf_index, 2);
    assert_eq!(report.scheme, SnarkScheme::Bn254Groth16);
    assert_eq!(report.verifying_key_id, TEST_SNARK_VK_ID);
    assert_eq!(
        report.public_inputs_digest,
        package.snark.public_inputs_digest
    );

    // 1b. Vetor wire golden compartilhado com `python/arkhe-attestation/tests/test_zkagent.py`:
    // confirma que o payload JSON canônico gerado/validado em Python decodifica sem erro em Rust.
    let golden_json =
        include_str!("../../../../python/arkhe-attestation/tests/fixtures/zkagent_wire_v1.json")
            .trim();
    let mut golden_wire = ZKAGENT_MAGIC.to_vec();
    golden_wire.extend_from_slice(golden_json.as_bytes());
    let golden_pkg = decode_zkagent_bytes(&golden_wire).expect(
        "payload wire golden compartilhado Python<->Rust deve decodificar em ZkAgentPackage",
    );
    assert_eq!(golden_pkg.schema, ZKAGENT_ENVELOPE_SCHEMA);
    assert_eq!(golden_pkg.version, ZKAGENT_FORMAT_VERSION);
    assert_eq!(golden_pkg.metadata.agent_id, "agent-fiduciario-01");
    assert_eq!(golden_pkg.metadata.session_id, "sess-cross-lang-001");
    assert_eq!(golden_pkg.snark.scheme, PROOF_SCHEME_BN254_GROTH16);
    assert_eq!(
        hex::encode(golden_pkg.snark.public_inputs_digest),
        "c19d0f128f465d7ddd93a712da49aff9edea90dfdfbc999132693a02e52af64d"
    );
    let golden_reencoded = encode_zkagent_bytes(&golden_pkg).expect("re-codificação golden");
    assert_eq!(
        decode_zkagent_bytes(&golden_reencoded).expect("round-trip golden"),
        golden_pkg
    );

    // 2. Desalinhamento da raiz MMR esperada pela política deve falhar fechado.
    let mut wrong_root_policy = policy.clone();
    wrong_root_policy.expected_mmr_root = Some([0xFF; 32]);
    assert_eq!(
        verifier.verify_package(&package, &wrong_root_policy),
        Err(ZkAgentError::MmrRootMismatch)
    );

    // 3. Prova de inclusão MMR adulterada (mesmo sem expected_mmr_root externo) deve falhar fechado.
    let mut open_root_policy = policy.clone();
    open_root_policy.expected_mmr_root = None;
    let mut tampered_mmr = package.clone();
    tampered_mmr.afir_mmr.mmr_inclusion_proof.hashes[0][0] ^= 0x01;
    assert!(matches!(
        verifier.verify_package(&tampered_mmr, &open_root_policy),
        Err(ZkAgentError::MmrInclusionFailed(_))
    ));

    // 4. Adulteração de 1 bit na prova SNARK deve falhar fechado.
    let mut tampered_snark = package.clone();
    tampered_snark.snark.proof_bytes[0] ^= 0x80;
    assert!(matches!(
        verifier.verify_package(&tampered_snark, &policy),
        Err(ZkAgentError::SnarkVerificationFailed { .. })
    ));

    // 5. Adulteração de public_inputs_digest deve falhar fechado antes da checagem SNARK.
    let mut tampered_inputs = package;
    tampered_inputs.snark.public_inputs_digest[31] ^= 0x01;
    assert_eq!(
        verifier.verify_package(&tampered_inputs, &policy),
        Err(ZkAgentError::PublicInputsDigestMismatch)
    );
}

#[test]
fn zkagent_rejects_default_fail_closed_snark_verifier_without_backend() {
    let (package, policy, _verifier) = build_valid_fixture();
    let default_verifier = DeterministicZkAgentVerifier::fail_closed();

    assert!(matches!(
        default_verifier.verify_package(&package, &policy),
        Err(ZkAgentError::SnarkVerificationFailed { .. })
    ));
}

#[test]
fn zkagent_rejects_invalid_or_disallowed_snark_scheme_and_untrusted_vk() {
    let (package, policy, verifier) = build_valid_fixture();

    // Esquema inválido / forjado.
    let mut bad_scheme = package.clone();
    bad_scheme.snark.scheme = "mock-snark-v0".to_string();
    assert_eq!(
        verifier.verify_package(&bad_scheme, &policy),
        Err(ZkAgentError::UnsupportedSnarkScheme {
            scheme: "mock-snark-v0".to_string()
        })
    );

    // Esquema válido mas não permitido pela política.
    let mut disallowed_policy = policy.clone();
    disallowed_policy.allowed_schemes = vec![SnarkScheme::PqStarkHash];
    assert_eq!(
        verifier.verify_package(&package, &disallowed_policy),
        Err(ZkAgentError::DisallowedSnarkScheme {
            scheme: PROOF_SCHEME_BN254_GROTH16.to_string()
        })
    );

    // Schema de envelope divergente deve falhar fechado.
    let mut wrong_schema = package.clone();
    wrong_schema.schema = "arkhe-zkagent/v99".to_string();
    assert_eq!(
        verifier.verify_package(&wrong_schema, &policy),
        Err(ZkAgentError::UnsupportedSchema {
            expected: ZKAGENT_ENVELOPE_SCHEMA,
            actual: "arkhe-zkagent/v99".to_string(),
        })
    );

    // Chave de verificação não confiável.
    let mut untrusted_vk = package.clone();
    untrusted_vk.snark.verifying_key_id = "vk-desconhecida".to_string();
    assert_eq!(
        verifier.verify_package(&untrusted_vk, &policy),
        Err(ZkAgentError::UntrustedVerifyingKey {
            verifying_key_id: "vk-desconhecida".to_string()
        })
    );

    // Digest de chave de verificação divergente.
    let mut wrong_vk_digest = package;
    wrong_vk_digest.snark.verifying_key_digest[0] ^= 0xFF;
    assert_eq!(
        verifier.verify_package(&wrong_vk_digest, &policy),
        Err(ZkAgentError::VerifyingKeyDigestMismatch)
    );
}

#[test]
fn zkagent_rejects_empty_zero_fields_and_metadata_afir_mismatch() {
    let (package, policy, verifier) = build_valid_fixture();

    // Campo textual vazio / espaços.
    let mut empty_agent = package.clone();
    empty_agent.metadata.agent_id = "   ".to_string();
    assert_eq!(
        verifier.verify_package(&empty_agent, &policy),
        Err(ZkAgentError::EmptyField { field: "agent_id" })
    );

    // Digest zerado.
    let mut zero_policy_digest = package.clone();
    zero_policy_digest.metadata.policy_digest = [0u8; 32];
    assert_eq!(
        verifier.verify_package(&zero_policy_digest, &policy),
        Err(ZkAgentError::ZeroDigest {
            field: "policy_digest"
        })
    );

    // Prova SNARK vazia.
    let mut empty_proof = package.clone();
    empty_proof.snark.proof_bytes.clear();
    assert_eq!(
        verifier.verify_package(&empty_proof, &policy),
        Err(ZkAgentError::EmptySnarkProof)
    );

    // Metadado divergente do recibo AFiR v2.
    let mut mismatched_session = package.clone();
    mismatched_session.metadata.session_id = "sess-forjada".to_string();
    assert_eq!(
        verifier.verify_package(&mismatched_session, &policy),
        Err(ZkAgentError::MetadataAfirMismatch {
            field: "session_id"
        })
    );

    // Compromisso IO divergente do recibo AFiR v2.
    let mut mismatched_output = package.clone();
    mismatched_output.io_commitments.output_digest[0] ^= 0x01;
    assert_eq!(
        verifier.verify_package(&mismatched_output, &policy),
        Err(ZkAgentError::IoCommitmentAfirMismatch {
            field: "output_digest"
        })
    );

    // Política de confiança vazia falha fechado.
    let mut empty_policy = policy;
    empty_policy.trusted_afir_public_keys.clear();
    assert_eq!(
        verifier.verify_package(&package, &empty_policy),
        Err(ZkAgentError::EmptyTrustPolicy {
            field: "trusted_afir_public_keys"
        })
    );
}

#[test]
fn zkagent_rejects_tampered_afir_receipt_and_untrusted_signer() {
    let (package, policy, verifier) = build_valid_fixture();

    // Adulteração no nonce do recibo AFiR v2 deve falhar na verificação ML-DSA-65.
    let mut tampered_afir = package.clone();
    tampered_afir.afir_mmr.afir_receipt.nonce[0] ^= 0x01;
    assert_eq!(
        verifier.verify_package(&tampered_afir, &policy),
        Err(ZkAgentError::AfirVerificationFailed(
            AfirError::InvalidSignature
        ))
    );

    // Chave signatária fora da raiz de confiança deve falhar fechado.
    let (_other_receipt, other_pk) = build_signed_afir_receipt(0x99);
    let mut wrong_key_policy = policy;
    wrong_key_policy.trusted_afir_public_keys = vec![other_pk];
    assert_eq!(
        verifier.verify_package(&package, &wrong_key_policy),
        Err(ZkAgentError::AfirVerificationFailed(
            AfirError::UntrustedSigner
        ))
    );
}

#[test]
fn zkagent_packager_with_mmr_appends_leaf_and_validates_bounds() {
    let (afir_receipt, _afir_pk) = build_signed_afir_receipt(0x7A);
    let mut mmr = Mmr::new();
    mmr.append(*blake3::hash(b"pre-existing-leaf").as_bytes());

    let metadata = AgentExecutionMetadata {
        agent_id: "agent-packager-test".to_string(),
        session_id: afir_receipt.session_id.clone(),
        sequence_number: afir_receipt.sequence_number,
        model_weights_cid: afir_receipt.model_weights_cid.clone(),
        executed_at_unix_secs: afir_receipt.timestamp,
        policy_digest: *blake3::hash(b"policy:packager").as_bytes(),
        trace_digest: *blake3::hash(b"trace:packager").as_bytes(),
    };
    let io_commitments = AgentIoCommitments {
        input_digest: afir_receipt.input_digest,
        output_digest: afir_receipt.output_digest,
        state_before_digest: *blake3::hash(b"state:0").as_bytes(),
        state_after_digest: *blake3::hash(b"state:1").as_bytes(),
    };

    let package = ZkAgentPackager::package_with_mmr(
        metadata,
        io_commitments,
        afir_receipt,
        &mut mmr,
        SnarkScheme::PqStarkHash,
        "vk-pq-stark-v1".to_string(),
        *blake3::hash(b"vk-bytes").as_bytes(),
        vec![0xDE, 0xAD, 0xBE, 0xEF],
    )
    .expect("package_with_mmr deve anexar folha e emitir pacote válido");

    assert_eq!(package.afir_mmr.mmr_root, mmr.root());
    assert_eq!(package.afir_mmr.mmr_inclusion_proof.leaf_index, 1);
    assert_eq!(package.afir_mmr.mmr_inclusion_proof.total_leaves, 2);
}

#[test]
fn zkagent_rejects_invalid_magic_oversized_and_malformed_envelopes() {
    let (package, policy, verifier) = build_valid_fixture();

    assert_eq!(
        verifier.verify_bytes(b"INVALID_HEADER{}", &policy),
        Err(ZkAgentError::InvalidMagic)
    );

    let mut bad_json = ZKAGENT_MAGIC.to_vec();
    bad_json.extend_from_slice(b"{not-valid-json");
    assert!(matches!(
        verifier.verify_bytes(&bad_json, &policy),
        Err(ZkAgentError::MalformedEnvelope { .. })
    ));

    // Campos desconhecidos aninhados em `afir_mmr.afir_receipt` e
    // `afir_mmr.mmr_inclusion_proof` devem ser rejeitados fail-closed (F0.1).
    let mut extra_afir_json = serde_json::to_value(&package).expect("serializar ZkAgentPackage");
    extra_afir_json["afir_mmr"]["afir_receipt"]
        .as_object_mut()
        .expect("objeto afir_receipt")
        .insert("campo_extra_afir_f01".to_string(), serde_json::json!(true));
    let mut extra_afir_wire = ZKAGENT_MAGIC.to_vec();
    extra_afir_wire.extend_from_slice(&serde_json::to_vec(&extra_afir_json).expect("json bytes"));
    assert!(matches!(
        verifier.verify_bytes(&extra_afir_wire, &policy),
        Err(ZkAgentError::MalformedEnvelope { .. })
    ));

    let mut extra_mmr_json = serde_json::to_value(&package).expect("serializar ZkAgentPackage");
    extra_mmr_json["afir_mmr"]["mmr_inclusion_proof"]
        .as_object_mut()
        .expect("objeto mmr_inclusion_proof")
        .insert("campo_extra_mmr_f01".to_string(), serde_json::json!(true));
    let mut extra_mmr_wire = ZKAGENT_MAGIC.to_vec();
    extra_mmr_wire.extend_from_slice(&serde_json::to_vec(&extra_mmr_json).expect("json bytes"));
    assert!(matches!(
        verifier.verify_bytes(&extra_mmr_wire, &policy),
        Err(ZkAgentError::MalformedEnvelope { .. })
    ));

    let oversized = vec![0u8; ZKAGENT_ENVELOPE_MAX_BYTES + 1];
    assert_eq!(
        decode_zkagent_bytes(&oversized),
        Err(ZkAgentError::EnvelopeTooLarge {
            len: ZKAGENT_ENVELOPE_MAX_BYTES + 1,
            max: ZKAGENT_ENVELOPE_MAX_BYTES,
        })
    );
}

#[test]
fn zkagent_rejects_unknown_fields_in_afir_receipt_and_mmr_inclusion_proof() {
    let (package, policy, verifier) = build_valid_fixture();

    // 1. Campo extra em `afir_mmr.afir_receipt` deve falhar fechado via `deny_unknown_fields`.
    let mut extra_afir_json = serde_json::to_value(&package).expect("serializar ZkAgentPackage");
    extra_afir_json["afir_mmr"]["afir_receipt"]
        .as_object_mut()
        .expect("objeto afir_receipt")
        .insert("campo_extra_afir".to_string(), serde_json::json!(true));
    let mut wire_extra_afir = ZKAGENT_MAGIC.to_vec();
    wire_extra_afir.extend_from_slice(&serde_json::to_vec(&extra_afir_json).expect("json bytes"));
    assert!(matches!(
        decode_zkagent_bytes(&wire_extra_afir),
        Err(ZkAgentError::MalformedEnvelope { .. })
    ));
    assert!(matches!(
        verifier.verify_bytes(&wire_extra_afir, &policy),
        Err(ZkAgentError::MalformedEnvelope { .. })
    ));

    // 2. Campo extra em `afir_mmr.mmr_inclusion_proof` deve falhar fechado via guarda de chaves exatas.
    let mut extra_mmr_json = serde_json::to_value(&package).expect("serializar ZkAgentPackage");
    extra_mmr_json["afir_mmr"]["mmr_inclusion_proof"]
        .as_object_mut()
        .expect("objeto mmr_inclusion_proof")
        .insert(
            "campo_extra_mmr_proof".to_string(),
            serde_json::json!("injetado"),
        );
    let mut wire_extra_mmr = ZKAGENT_MAGIC.to_vec();
    wire_extra_mmr.extend_from_slice(&serde_json::to_vec(&extra_mmr_json).expect("json bytes"));
    assert!(matches!(
        decode_zkagent_bytes(&wire_extra_mmr),
        Err(ZkAgentError::MalformedEnvelope { .. })
    ));
    assert!(matches!(
        verifier.verify_bytes(&wire_extra_mmr, &policy),
        Err(ZkAgentError::MalformedEnvelope { .. })
    ));
}

#[test]
fn zkagent_rejects_duplicate_json_keys_fail_closed() {
    let (package, policy, verifier) = build_valid_fixture();
    let valid_wire = encode_zkagent_bytes(&package).expect("codificação .zkagent válida");
    let valid_json =
        std::str::from_utf8(&valid_wire[ZKAGENT_MAGIC.len()..]).expect("payload JSON UTF-8 válido");

    // 1. Chave duplicada no top-level do envelope `.zkagent` (`schema`).
    let dup_top_json = valid_json.replacen(
        r#""schema":"arkhe-zkagent/v1""#,
        r#""schema":"arkhe-zkagent/shadow","schema":"arkhe-zkagent/v1""#,
        1,
    );
    assert_ne!(dup_top_json, valid_json);
    let mut dup_top_wire = ZKAGENT_MAGIC.to_vec();
    dup_top_wire.extend_from_slice(dup_top_json.as_bytes());
    match decode_zkagent_bytes(&dup_top_wire) {
        Err(ZkAgentError::MalformedEnvelope { reason }) => assert!(
            reason.contains("duplicate JSON object key"),
            "esperado erro do parser JSON estrito sem chaves duplicadas, obtido: {reason}"
        ),
        other => {
            panic!("esperado MalformedEnvelope para chave duplicada no envelope, obtido: {other:?}")
        }
    }
    match verifier.verify_bytes(&dup_top_wire, &policy) {
        Err(ZkAgentError::MalformedEnvelope { reason }) => assert!(
            reason.contains("duplicate JSON object key"),
            "esperado erro do parser JSON estrito sem chaves duplicadas, obtido: {reason}"
        ),
        other => panic!("esperado MalformedEnvelope em verify_bytes, obtido: {other:?}"),
    }

    // 2. Chave duplicada em `afir_mmr.mmr_inclusion_proof` (`leaf_index`).
    let leaf_idx = package.afir_mmr.mmr_inclusion_proof.leaf_index;
    let needle = format!(r#""leaf_index":{leaf_idx}"#);
    let replacement = format!(r#""leaf_index":999,"leaf_index":{leaf_idx}"#);
    let dup_mmr_json = valid_json.replacen(&needle, &replacement, 1);
    assert_ne!(dup_mmr_json, valid_json);
    let mut dup_mmr_wire = ZKAGENT_MAGIC.to_vec();
    dup_mmr_wire.extend_from_slice(dup_mmr_json.as_bytes());
    match decode_zkagent_bytes(&dup_mmr_wire) {
        Err(ZkAgentError::MalformedEnvelope { reason }) => assert!(
            reason.contains("duplicate JSON object key"),
            "esperado erro do parser JSON estrito em mmr_inclusion_proof, obtido: {reason}"
        ),
        other => panic!(
            "esperado MalformedEnvelope para chave duplicada em mmr_inclusion_proof, obtido: {other:?}"
        ),
    }
    match verifier.verify_bytes(&dup_mmr_wire, &policy) {
        Err(ZkAgentError::MalformedEnvelope { reason }) => assert!(
            reason.contains("duplicate JSON object key"),
            "esperado erro do parser JSON estrito em mmr_inclusion_proof, obtido: {reason}"
        ),
        other => panic!("esperado MalformedEnvelope em verify_bytes, obtido: {other:?}"),
    }
}
