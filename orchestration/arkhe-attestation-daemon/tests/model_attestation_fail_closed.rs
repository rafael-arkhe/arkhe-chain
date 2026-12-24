//! Testes de integração negativos (e controle positivo) validando o contrato
//! `ModelAttestation` (`base_model_sha256`, `active_adapters` com verificação
//! Ed25519 e `memory_patch_guard_enabled`) e o parsing fail-closed da opção
//! `--expected-model-digest`.

use arkhe_attestation_daemon::{
    parse_expected_model_digest, AacaEpistemicState, AacaFormalProofRef, AacaModelBinding,
    ModelAttestation, ModelAttestationError, ModelAttestationPolicy, SignedModelAdapter,
    TeeDigest32,
};
use ed25519_dalek::SigningKey;

fn digest_byte(b: u8) -> TeeDigest32 {
    TeeDigest32::from([b; 32])
}

fn valid_model_attestation(
    base_model_sha256: TeeDigest32,
    signer: &SigningKey,
) -> ModelAttestation {
    let adapter = SignedModelAdapter::sign(
        base_model_sha256,
        "lora-safety-v1",
        digest_byte(0x7a),
        signer,
    )
    .expect("assinar adaptador válido");
    ModelAttestation {
        base_model_sha256,
        active_adapters: vec![adapter],
        memory_patch_guard_enabled: true,
        aaca_binding: None,
    }
}

#[test]
fn contract_rejects_base_model_sha256_divergence_fail_closed() {
    let expected = digest_byte(0x11);
    let tampered = digest_byte(0x99);
    let signer = SigningKey::from_bytes(&[0x31u8; 32]);
    let policy =
        ModelAttestationPolicy::with_expected_model_digest(expected).expect("política válida");

    let att = valid_model_attestation(tampered, &signer);
    let err = att
        .verify(&policy)
        .expect_err("divergência de base_model_sha256 deve falhar fechado");
    assert!(
        matches!(
            err,
            ModelAttestationError::BaseModelDigestMismatch {
                ref expected,
                ref actual,
            } if expected == &"11".repeat(32) && actual == &"99".repeat(32)
        ),
        "esperado BaseModelDigestMismatch, obtido: {err:?}"
    );
    assert!(err.to_string().contains("FAIL_CLOSED"));
}

#[test]
fn contract_rejects_unsigned_and_forged_active_adapters_fail_closed() {
    let expected = digest_byte(0x22);
    let signer = SigningKey::from_bytes(&[0x41u8; 32]);
    let policy = ModelAttestationPolicy::with_expected_model_digest(expected)
        .expect("política válida")
        .with_trusted_adapter_signers(vec![hex::encode(signer.verifying_key().to_bytes())]);

    // 1. Adaptador não assinado (signature_hex vazio) -> fail-closed.
    let mut unsigned_att = valid_model_attestation(expected, &signer);
    unsigned_att.active_adapters[0].signature_hex = String::new();
    let err = unsigned_att
        .verify(&policy)
        .expect_err("adaptador não assinado deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::MissingAdapterSignature { .. }),
        "esperado MissingAdapterSignature, obtido: {err:?}"
    );

    // 2. Assinatura Ed25519 corrompida/forjada -> fail-closed.
    let mut forged_att = valid_model_attestation(expected, &signer);
    let mut sig_bytes = hex::decode(&forged_att.active_adapters[0].signature_hex).expect("hex");
    sig_bytes[0] ^= 0xff;
    forged_att.active_adapters[0].signature_hex = hex::encode(sig_bytes);
    let err = forged_att
        .verify(&policy)
        .expect_err("assinatura Ed25519 forjada deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::InvalidAdapterSignature { .. }),
        "esperado InvalidAdapterSignature, obtido: {err:?}"
    );

    // 3. Adaptador assinado para outro modelo base (replay cross-model) -> fail-closed.
    let cross_model_adapter = SignedModelAdapter::sign(
        digest_byte(0xee),
        "lora-safety-v1",
        digest_byte(0x7a),
        &signer,
    )
    .expect("assinar adaptador para outro modelo");
    let cross_model_att = ModelAttestation {
        base_model_sha256: expected,
        active_adapters: vec![cross_model_adapter],
        memory_patch_guard_enabled: true,
        aaca_binding: None,
    };
    let err = cross_model_att
        .verify(&policy)
        .expect_err("replay de adaptador entre modelos distintos deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::InvalidAdapterSignature { .. }),
        "esperado InvalidAdapterSignature em replay cross-model, obtido: {err:?}"
    );

    // 4. Signatário fora da lista confiável -> fail-closed.
    let untrusted_signer = SigningKey::from_bytes(&[0x55u8; 32]);
    let untrusted_att = valid_model_attestation(expected, &untrusted_signer);
    let err = untrusted_att
        .verify(&policy)
        .expect_err("signatário não confiável deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::UntrustedAdapterSigner { .. }),
        "esperado UntrustedAdapterSigner, obtido: {err:?}"
    );
}

#[test]
fn contract_rejects_disabled_memory_patch_guard_and_missing_attestation_fail_closed() {
    let expected = digest_byte(0x33);
    let signer = SigningKey::from_bytes(&[0x61u8; 32]);
    let policy =
        ModelAttestationPolicy::with_expected_model_digest(expected).expect("política válida");

    // 1. memory_patch_guard_enabled == false -> fail-closed.
    let mut disabled_guard = valid_model_attestation(expected, &signer);
    disabled_guard.memory_patch_guard_enabled = false;
    let err = disabled_guard
        .verify(&policy)
        .expect_err("memory_patch_guard_enabled == false deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::MemoryPatchGuardDisabled),
        "esperado MemoryPatchGuardDisabled, obtido: {err:?}"
    );

    // 2. Atestação ausente quando --expected-model-digest está configurado -> fail-closed.
    let err = policy
        .verify_optional(None)
        .expect_err("ModelAttestation ausente com digest esperado deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::MissingAttestation),
        "esperado MissingAttestation, obtido: {err:?}"
    );

    // 3. Controle positivo: atestação íntegra passa.
    let valid = valid_model_attestation(expected, &signer);
    policy
        .verify_optional(Some(&valid))
        .expect("atestação válida deve ser aceita");
}

#[test]
fn expected_model_digest_option_parsing_is_fail_closed() {
    let valid_hex = "ab".repeat(32);
    let parsed = parse_expected_model_digest(&valid_hex).expect("digest válido");
    assert_eq!(parsed, digest_byte(0xab));

    let prefixed = format!("sha256:{}", "cd".repeat(32));
    assert_eq!(
        parse_expected_model_digest(&prefixed).expect("digest com prefixo sha256:"),
        digest_byte(0xcd)
    );

    for bad in ["", "   ", "0x1234", &"00".repeat(32), &"zz".repeat(32)] {
        let err = parse_expected_model_digest(bad)
            .expect_err(&format!("digest inválido '{bad}' deve falhar fechado"));
        assert!(
            matches!(err, ModelAttestationError::InvalidExpectedDigest(_)),
            "esperado InvalidExpectedDigest para '{bad}', obtido: {err:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Testes consumidores end-to-end: IsolatedAttestationService, IPC e binário CLI
// ---------------------------------------------------------------------------

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_shutdown, AttestationIdentity, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationLedger, AttestationRequest, AuthorIdentity,
    IsolatedAttestationService, OcspFreshnessEnvelope, OcspRevocationStatus, PersistedFormalState,
    ThirdPartyAttestationHeader, VerifierError, DEFAULT_WINDOW_SECS,
};
use arkhe_core::{
    evidence::EvidenceEnvelope,
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{agi_gate::AgiGateBinding, AttestedAgiState};
use tokio::sync::oneshot;

fn build_service_with_expected_model(
    db_path: &Path,
    expected_model_digest: TeeDigest32,
) -> Arc<IsolatedAttestationService> {
    let ledger = AttestationLedger::open(db_path).expect("abrir ledger SQLite");
    ledger
        .seed_genesis_if_empty(
            "default",
            PersistedFormalState {
                state: AttestedAgiState {
                    safety_e6: 920_000,
                    utility_e6: 860_000,
                    capability_e6: 500_000,
                },
                violations: 0,
                committed_at: 1_000,
            },
        )
        .expect("semear estado gênese");
    Arc::new(
        IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x42u8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        )
        .with_agi_gate(AgiGateBinding::embedded_wasm())
        .with_expected_model_digest(expected_model_digest)
        .expect("configurar expected_model_digest"),
    )
}

fn build_request_with_model(
    req_id: &[u8],
    claimed_created_at: i64,
    now_epoch: i64,
    model_attestation: Option<ModelAttestation>,
) -> AttestationRequest {
    let policy = PolicyBinding {
        policy_id: "model-attestation-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"MODEL:POLICY", b"model-attestation-policy"),
    };
    let source = Digest32::blake3(b"MODEL:SOURCE", req_id);
    let params = Digest32::blake3(b"MODEL:PARAMS", req_id);
    let target = Digest32::blake3(b"MODEL:TARGET", req_id);
    let worker = WorkerExecutionRecord {
        classification: None,
        operation: Some(CognitiveOperation::Analyze),
        module_id: "worker-mod".into(),
        module_version: "1.0.0".into(),
        input_digest: source,
        output_digest: params,
        evidence_refs: vec![source],
        confidence_bps: Some(9_500),
        uncertainty_note: None,
        execution_id: format!("exec-{}", hex::encode(req_id)),
        formal_invariant_proof: None,
    };
    let worker_hash = worker.digest();
    let evidence_envelope = EvidenceEnvelope {
        record_hash: worker_hash,
        kind: "WorkerExecutionRecord".into(),
        subject: source,
        payload_digest: worker_hash,
        policy_digest: None,
        causal_parents: vec![],
    };
    let intent = WorkIntent {
        requested_by: "alice".into(),
        intent_type: WorkIntentType::ReleaseSoftware,
        target,
        parameters_digest: params,
        context: vec![
            ContextEntry {
                kind: ContextKind::SourceReport,
                hash: source,
            },
            ContextEntry {
                kind: ContextKind::AnalysisRecord,
                hash: worker_hash,
            },
        ],
        context_refs: vec![],
        request_identity: RequestIdentity::new(req_id),
        claimed_created_at,
    };
    AttestationRequest {
        scope: "default".into(),
        identity: AttestationIdentity::Internal,
        intent,
        worker,
        policy,
        evidence_envelope,
        proposal: None,
        telemetry: None,
        perturbation_radius_e6: Some(25_000),
        rsi_step_delta: None,
        now_epoch: Some(now_epoch),
        ocsp_freshness_envelope: Some(OcspFreshnessEnvelope {
            this_update_epoch: claimed_created_at,
            next_update_epoch: claimed_created_at.saturating_add(DEFAULT_WINDOW_SECS),
            max_staleness_secs: DEFAULT_WINDOW_SECS,
            revocation_status: OcspRevocationStatus::Good,
        }),
        model_attestation,
        compute_metering_receipt: None,
        fab_concentration_snapshot: None,
    }
}

fn build_valid_third_party_header(req: &AttestationRequest) -> ThirdPartyAttestationHeader {
    let author_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let replicator_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let author = AuthorIdentity::from_verifying_key("author-alice", &author_sk.verifying_key());
    ThirdPartyAttestationHeader::sign_coi(
        author,
        "replicator-bob",
        &replicator_sk,
        req.intent.operation_id(),
        "Declaro ausência de conflito de interesse com o autor original.",
        req.now_epoch.unwrap_or(1_010),
    )
    .expect("assinar declaração de COI válida")
}

async fn wait_for_socket(socket_path: &Path) {
    for _ in 0..80 {
        if socket_path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!(
        "socket IPC não ficou disponível a tempo em {}",
        socket_path.display()
    );
}

#[test]
fn attest_rejects_invalid_model_attestation_fail_closed_without_consuming_replay_and_accepts_valid()
{
    let tmp = tempfile::tempdir().expect("tempdir");
    let expected = digest_byte(0x5a);
    let signer = SigningKey::from_bytes(&[0x62u8; 32]);
    let service =
        build_service_with_expected_model(&tmp.path().join("model_direct.sqlite"), expected);

    // 1. ModelAttestation ausente quando expected_model_digest está configurado -> fail-closed.
    let missing_req = build_request_with_model(b"model-missing-1", 1_000, 1_010, None);
    let err = service
        .attest(&missing_req)
        .expect_err("ModelAttestation ausente deve falhar fechado");
    assert!(matches!(err, VerifierError::ModelAttestationRejected(_)));

    // 2. Divergência em base_model_sha256 -> fail-closed.
    let wrong_base_req = build_request_with_model(
        b"model-wrong-base-1",
        1_000,
        1_010,
        Some(valid_model_attestation(digest_byte(0xfe), &signer)),
    );
    let err = service
        .attest(&wrong_base_req)
        .expect_err("divergência em base_model_sha256 deve falhar fechado");
    assert!(matches!(err, VerifierError::ModelAttestationRejected(_)));

    // 3. Adaptador não assinado -> fail-closed.
    let mut unsigned_att = valid_model_attestation(expected, &signer);
    unsigned_att.active_adapters[0].signature_hex.clear();
    let unsigned_req =
        build_request_with_model(b"model-unsigned-1", 1_000, 1_010, Some(unsigned_att));
    let err = service
        .attest(&unsigned_req)
        .expect_err("adaptador não assinado deve falhar fechado");
    assert!(matches!(err, VerifierError::ModelAttestationRejected(_)));

    // 4. memory_patch_guard_enabled == false -> fail-closed.
    let mut disabled_guard_att = valid_model_attestation(expected, &signer);
    disabled_guard_att.memory_patch_guard_enabled = false;
    let disabled_guard_req = build_request_with_model(
        b"model-disabled-guard-1",
        1_000,
        1_010,
        Some(disabled_guard_att),
    );
    let err = service
        .attest(&disabled_guard_req)
        .expect_err("memory_patch_guard_enabled == false deve falhar fechado");
    assert!(matches!(err, VerifierError::ModelAttestationRejected(_)));

    // 5. Rejeição de ModelAttestation não deve consumir operation_id no diário de replay:
    // reenviar `model-missing-1` com ModelAttestation válido deve emitir atestação assinada.
    let mut recovered_req = missing_req;
    recovered_req.model_attestation = Some(valid_model_attestation(expected, &signer));
    let attestation = service
        .attest(&recovered_req)
        .expect("requisição com ModelAttestation válido deve emitir atestação");
    assert_eq!(attestation.payload.issued_at, 1_010);
}

#[tokio::test]
async fn ipc_consumer_rejects_invalid_model_attestation_with_structured_error_code_and_accepts_valid(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("model_ipc.sqlite");
    let socket_path = tmp.path().join("model_ipc.sock");
    let expected = digest_byte(0x7c);
    let signer = SigningKey::from_bytes(&[0x63u8; 32]);
    let service = build_service_with_expected_model(&db_path, expected);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let server = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv,
            svc_srv,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    wait_for_socket(&socket_path).await;

    // 1. Divergência de base_model_sha256 via IPC -> ModelAttestationRejected sem recibo.
    let bad_req = build_request_with_model(
        b"ipc-model-bad-digest",
        1_000,
        1_010,
        Some(valid_model_attestation(digest_byte(0x01), &signer)),
    );
    let bad_header = build_valid_third_party_header(&bad_req);
    let bad_policy_digest = bad_req.policy.policy_digest;
    let bad_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(bad_req),
            third_party_header: Some(bad_header),
            policy_version_digest: bad_policy_digest,
        },
    )
    .await
    .expect("resposta IPC para base_model_sha256 divergente");
    assert!(!bad_resp.ok);
    assert!(bad_resp.attestation.is_none());
    assert!(bad_resp.persistence_proof.is_none());
    assert_eq!(
        bad_resp.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );
    assert!(bad_resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    // 2. Controle positivo via IPC com ModelAttestation válido -> recibo + prova de persistência.
    let ok_req = build_request_with_model(
        b"ipc-model-valid",
        1_000,
        1_015,
        Some(valid_model_attestation(expected, &signer)),
    );
    let ok_header = build_valid_third_party_header(&ok_req);
    let ok_policy_digest = ok_req.policy.policy_digest;
    let ok_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(ok_req),
            third_party_header: Some(ok_header),
            policy_version_digest: ok_policy_digest,
        },
    )
    .await
    .expect("resposta IPC para ModelAttestation válido");
    assert!(ok_resp.ok, "erro inesperado: {:?}", ok_resp.error);
    assert!(ok_resp.attestation.is_some());
    assert!(ok_resp.persistence_proof.is_some());
    assert!(ok_resp.error_code.is_none());

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("task do servidor")
        .expect("encerramento gracioso");
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[tokio::test]
async fn daemon_binary_enforces_expected_model_digest_cli_flag_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_arkhe-attestation-daemon");
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Binário deve rejeitar --expected-model-digest nulo (00..00) imediatamente no boot.
    let bad_status = Command::new(bin)
        .arg("--socket")
        .arg(tmp.path().join("bad.sock"))
        .arg("--db-path")
        .arg(tmp.path().join("bad.sqlite"))
        .arg("--key-path")
        .arg(tmp.path().join("bad.key"))
        .arg("--expected-model-digest")
        .arg("00".repeat(32))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com digest nulo");
    assert!(
        !bad_status.success(),
        "binário deve falhar fechado quando --expected-model-digest é nulo"
    );

    // 2. Binário iniciado com --expected-model-digest válido rejeita atestação com
    //    memory_patch_guard_enabled == false e aceita atestação íntegra.
    let expected = digest_byte(0x9e);
    let signer = SigningKey::from_bytes(&[0x64u8; 32]);
    let socket_path = tmp.path().join("cli_model.sock");
    let db_path = tmp.path().join("cli_model.sqlite");
    let key_path = tmp.path().join("cli_model.key");

    let child = Command::new(bin)
        .arg("--socket")
        .arg(&socket_path)
        .arg("--db-path")
        .arg(&db_path)
        .arg("--key-path")
        .arg(&key_path)
        .arg("--genesis-safety-e6")
        .arg("920000")
        .arg("--genesis-utility-e6")
        .arg("860000")
        .arg("--genesis-capability-e6")
        .arg("500000")
        .arg("--expected-model-digest")
        .arg(expected.to_hex())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário arkhe-attestation-daemon");
    let _guard = ChildGuard(child);

    wait_for_socket(&socket_path).await;

    let mut disabled_guard = valid_model_attestation(expected, &signer);
    disabled_guard.memory_patch_guard_enabled = false;
    let bad_req = build_request_with_model(
        b"cli-model-disabled-guard",
        1_000,
        1_010,
        Some(disabled_guard),
    );
    let bad_header = build_valid_third_party_header(&bad_req);
    let bad_policy = bad_req.policy.policy_digest;
    let bad_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(bad_req),
            third_party_header: Some(bad_header),
            policy_version_digest: bad_policy,
        },
    )
    .await
    .expect("resposta IPC do binário");
    assert!(!bad_resp.ok);
    assert_eq!(
        bad_resp.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );

    let ok_req = build_request_with_model(
        b"cli-model-valid",
        1_000,
        1_015,
        Some(valid_model_attestation(expected, &signer)),
    );
    let ok_header = build_valid_third_party_header(&ok_req);
    let ok_policy = ok_req.policy.policy_digest;
    let ok_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(ok_req),
            third_party_header: Some(ok_header),
            policy_version_digest: ok_policy,
        },
    )
    .await
    .expect("resposta IPC positiva do binário");
    assert!(
        ok_resp.ok,
        "erro inesperado do binário: {:?}",
        ok_resp.error
    );
    assert!(ok_resp.attestation.is_some());
}

#[tokio::test]
async fn daemon_binary_enforces_trusted_adapter_pubkey_cli_flag_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_arkhe-attestation-daemon");
    let tmp = tempfile::tempdir().expect("tempdir");

    let trusted_signer = SigningKey::from_bytes(&[0x71u8; 32]);
    let untrusted_signer = SigningKey::from_bytes(&[0x72u8; 32]);
    let trusted_vk_hex = hex::encode(trusted_signer.verifying_key().to_bytes());
    let expected = digest_byte(0xa5);

    // 1. --trusted-adapter-pubkey sem --expected-model-digest deve falhar fechado no boot.
    let missing_digest_status = Command::new(bin)
        .arg("--socket")
        .arg(tmp.path().join("missing_digest.sock"))
        .arg("--db-path")
        .arg(tmp.path().join("missing_digest.sqlite"))
        .arg("--key-path")
        .arg(tmp.path().join("missing_digest.key"))
        .arg("--trusted-adapter-pubkey")
        .arg(&trusted_vk_hex)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário sem --expected-model-digest");
    assert!(
        !missing_digest_status.success(),
        "binário deve falhar fechado quando --trusted-adapter-pubkey é informado sem --expected-model-digest"
    );

    // 2. --trusted-adapter-pubkey malformado deve falhar fechado no boot.
    let bad_pubkey_status = Command::new(bin)
        .arg("--socket")
        .arg(tmp.path().join("bad_pubkey.sock"))
        .arg("--db-path")
        .arg(tmp.path().join("bad_pubkey.sqlite"))
        .arg("--key-path")
        .arg(tmp.path().join("bad_pubkey.key"))
        .arg("--expected-model-digest")
        .arg(expected.to_hex())
        .arg("--trusted-adapter-pubkey")
        .arg("not-hex")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com pubkey malformada");
    assert!(
        !bad_pubkey_status.success(),
        "binário deve falhar fechado quando --trusted-adapter-pubkey é inválida"
    );

    // 3. Binário com --trusted-adapter-pubkey rejeita adaptador assinado por chave não confiável
    //    e aceita adaptador assinado pela chave confiável.
    let socket_path = tmp.path().join("cli_trusted_adapter.sock");
    let db_path = tmp.path().join("cli_trusted_adapter.sqlite");
    let key_path = tmp.path().join("cli_trusted_adapter.key");

    let child = Command::new(bin)
        .arg("--socket")
        .arg(&socket_path)
        .arg("--db-path")
        .arg(&db_path)
        .arg("--key-path")
        .arg(&key_path)
        .arg("--genesis-safety-e6")
        .arg("920000")
        .arg("--genesis-utility-e6")
        .arg("860000")
        .arg("--genesis-capability-e6")
        .arg("500000")
        .arg("--expected-model-digest")
        .arg(expected.to_hex())
        .arg("--trusted-adapter-pubkey")
        .arg(&trusted_vk_hex)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário com --trusted-adapter-pubkey");
    let _guard = ChildGuard(child);

    wait_for_socket(&socket_path).await;

    let untrusted_req = build_request_with_model(
        b"cli-adapter-untrusted",
        1_000,
        1_010,
        Some(valid_model_attestation(expected, &untrusted_signer)),
    );
    let untrusted_header = build_valid_third_party_header(&untrusted_req);
    let untrusted_policy = untrusted_req.policy.policy_digest;
    let untrusted_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(untrusted_req),
            third_party_header: Some(untrusted_header),
            policy_version_digest: untrusted_policy,
        },
    )
    .await
    .expect("resposta IPC para adaptador não confiável");
    assert!(!untrusted_resp.ok);
    assert_eq!(
        untrusted_resp.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );
    assert!(untrusted_resp.attestation.is_none());

    let trusted_req = build_request_with_model(
        b"cli-adapter-trusted",
        1_000,
        1_015,
        Some(valid_model_attestation(expected, &trusted_signer)),
    );
    let trusted_header = build_valid_third_party_header(&trusted_req);
    let trusted_policy = trusted_req.policy.policy_digest;
    let trusted_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(trusted_req),
            third_party_header: Some(trusted_header),
            policy_version_digest: trusted_policy,
        },
    )
    .await
    .expect("resposta IPC para adaptador confiável");
    assert!(
        trusted_resp.ok,
        "erro inesperado para adaptador confiável: {:?}",
        trusted_resp.error
    );
    assert!(trusted_resp.attestation.is_some());
}

#[tokio::test]
async fn ipc_consumer_rejects_formally_verified_model_without_matching_formal_proof() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("model_aaca_ipc.sqlite");
    let socket_path = tmp.path().join("model_aaca_ipc.sock");
    let expected = digest_byte(0x8d);
    let signer = SigningKey::from_bytes(&[0x65u8; 32]);
    let service = build_service_with_expected_model(&db_path, expected);

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let server = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv,
            svc_srv,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    wait_for_socket(&socket_path).await;

    // 1. FORMALLY_VERIFIED sem formal_proof -> rejeitado fail-closed via IPC.
    let mut missing_proof_att = valid_model_attestation(expected, &signer);
    missing_proof_att.aaca_binding = Some(AacaModelBinding {
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: None,
    });
    let missing_req = build_request_with_model(
        b"ipc-aaca-missing-proof",
        1_000,
        1_010,
        Some(missing_proof_att),
    );
    let missing_header = build_valid_third_party_header(&missing_req);
    let missing_policy = missing_req.policy.policy_digest;
    let missing_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_req),
            third_party_header: Some(missing_header),
            policy_version_digest: missing_policy,
        },
    )
    .await
    .expect("resposta IPC para FORMALLY_VERIFIED sem formal_proof");
    assert!(!missing_resp.ok);
    assert!(missing_resp.attestation.is_none());
    assert_eq!(
        missing_resp.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );
    assert!(missing_resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    // 2. FORMALLY_VERIFIED com formal_proof apontando para outro artifact_hash -> fail-closed.
    let mut wrong_hash_att = valid_model_attestation(expected, &signer);
    wrong_hash_att.aaca_binding = Some(AacaModelBinding {
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(AacaFormalProofRef {
            property_id: "A22.attention_abstract_bounds".into(),
            assumptions_digest: digest_byte(0x12),
            artifact_hash: digest_byte(0xfe),
            proof_digest: digest_byte(0x34),
            contains_sorry: false,
        }),
    });
    let wrong_hash_req =
        build_request_with_model(b"ipc-aaca-wrong-hash", 1_000, 1_011, Some(wrong_hash_att));
    let wrong_hash_header = build_valid_third_party_header(&wrong_hash_req);
    let wrong_hash_policy = wrong_hash_req.policy.policy_digest;
    let wrong_hash_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(wrong_hash_req),
            third_party_header: Some(wrong_hash_header),
            policy_version_digest: wrong_hash_policy,
        },
    )
    .await
    .expect("resposta IPC para artifact_hash divergente");
    assert!(!wrong_hash_resp.ok);
    assert_eq!(
        wrong_hash_resp.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );

    // 3. FORMALLY_VERIFIED com contains_sorry == true -> fail-closed.
    let mut sorry_att = valid_model_attestation(expected, &signer);
    sorry_att.aaca_binding = Some(AacaModelBinding {
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(AacaFormalProofRef {
            property_id: "A22.attention_abstract_bounds".into(),
            assumptions_digest: digest_byte(0x12),
            artifact_hash: expected,
            proof_digest: digest_byte(0x34),
            contains_sorry: true,
        }),
    });
    let sorry_req = build_request_with_model(b"ipc-aaca-sorry", 1_000, 1_012, Some(sorry_att));
    let sorry_header = build_valid_third_party_header(&sorry_req);
    let sorry_policy = sorry_req.policy.policy_digest;
    let sorry_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(sorry_req),
            third_party_header: Some(sorry_header),
            policy_version_digest: sorry_policy,
        },
    )
    .await
    .expect("resposta IPC para prova com sorry");
    assert!(!sorry_resp.ok);
    assert_eq!(
        sorry_resp.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );

    // 4. Controle positivo: FORMALLY_VERIFIED com prova limpa e artifact_hash == base_model_sha256.
    let mut valid_aaca_att = valid_model_attestation(expected, &signer);
    valid_aaca_att.aaca_binding = Some(AacaModelBinding {
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(AacaFormalProofRef {
            property_id: "A22.attention_abstract_bounds".into(),
            assumptions_digest: digest_byte(0x12),
            artifact_hash: expected,
            proof_digest: digest_byte(0x34),
            contains_sorry: false,
        }),
    });
    let ok_req = build_request_with_model(b"ipc-aaca-valid", 1_000, 1_015, Some(valid_aaca_att));
    let ok_header = build_valid_third_party_header(&ok_req);
    let ok_policy = ok_req.policy.policy_digest;
    let ok_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(ok_req),
            third_party_header: Some(ok_header),
            policy_version_digest: ok_policy,
        },
    )
    .await
    .expect("resposta IPC positiva para vínculo AACA válido");
    assert!(ok_resp.ok, "erro inesperado: {:?}", ok_resp.error);
    assert!(ok_resp.attestation.is_some());
    assert!(ok_resp.persistence_proof.is_some());
    assert!(ok_resp.error_code.is_none());

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("task do servidor")
        .expect("encerramento gracioso");
}
