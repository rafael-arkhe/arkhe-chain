//! Testes de integração negativos (e controle positivo) validando o contrato
//! `ModelAttestation` (`base_model_sha256`, `active_adapters` com verificação
//! Ed25519 e `memory_patch_guard_enabled`) e o parsing fail-closed da opção
//! `--expected-model-digest`.

use arkhe_attestation_daemon::{
    parse_expected_model_digest, AacaEpistemicState, AacaFormalProofRef, AacaModelBinding,
    Ed25519Signature64, ModelAttestation, ModelAttestationError, ModelAttestationPolicy,
    SignedModelAdapter, TeeDigest32,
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

    // 1. Adaptador não assinado (assinatura zerada) -> fail-closed.
    let mut unsigned_att = valid_model_attestation(expected, &signer);
    unsigned_att.active_adapters[0].signature = Ed25519Signature64::ZERO;
    let err = unsigned_att
        .verify(&policy)
        .expect_err("adaptador não assinado deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::MissingAdapterSignature { .. }),
        "esperado MissingAdapterSignature, obtido: {err:?}"
    );

    // 2. Assinatura Ed25519 corrompida/forjada -> fail-closed.
    let mut forged_att = valid_model_attestation(expected, &signer);
    let mut sig_bytes = forged_att.active_adapters[0].signature.to_array();
    sig_bytes[0] ^= 0xff;
    forged_att.active_adapters[0].signature = Ed25519Signature64::from(sig_bytes);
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
fn contract_rejects_noncanonical_hex_and_whitespace_in_adapter_fields() {
    let expected = digest_byte(0x23);
    let signer = SigningKey::from_bytes(&[0x42u8; 32]);
    let canonical_vk = hex::encode(signer.verifying_key().to_bytes());
    let policy = ModelAttestationPolicy::with_expected_model_digest(expected)
        .expect("política válida")
        .with_trusted_adapter_signers(vec![canonical_vk.clone()]);

    // Controle positivo: campos em hexadecimal canônico minúsculo sem espaços passam.
    let valid_att = valid_model_attestation(expected, &signer);
    valid_att
        .verify(&policy)
        .expect("adaptador em hexadecimal canônico minúsculo deve ser aceito");

    let canonical_json = serde_json::to_value(&valid_att).expect("serializar ModelAttestation");
    let canonical_sig = valid_att.active_adapters[0].signature.to_hex();

    // 1. signer_pubkey_hex em maiúsculas -> fail-closed na desserialização estrita.
    let mut upper_vk_json = canonical_json.clone();
    upper_vk_json["active_adapters"][0]["signer_pubkey_hex"] =
        serde_json::Value::String(canonical_vk.to_ascii_uppercase());
    assert!(
        serde_json::from_value::<ModelAttestation>(upper_vk_json).is_err(),
        "signer_pubkey_hex em maiúsculas deve falhar fechado"
    );

    // 2. signer_pubkey_hex com whitespace externo -> fail-closed na desserialização estrita.
    let mut padded_vk_json = canonical_json.clone();
    padded_vk_json["active_adapters"][0]["signer_pubkey_hex"] =
        serde_json::Value::String(format!(" {canonical_vk}\n"));
    assert!(
        serde_json::from_value::<ModelAttestation>(padded_vk_json).is_err(),
        "signer_pubkey_hex com whitespace deve falhar fechado"
    );

    // 3. signature_hex em maiúsculas -> fail-closed na desserialização estrita.
    let mut upper_sig_json = canonical_json.clone();
    upper_sig_json["active_adapters"][0]["signature_hex"] =
        serde_json::Value::String(canonical_sig.to_ascii_uppercase());
    assert!(
        serde_json::from_value::<ModelAttestation>(upper_sig_json).is_err(),
        "signature_hex em maiúsculas deve falhar fechado"
    );

    // 4. signature_hex com whitespace externo -> fail-closed na desserialização estrita.
    let mut padded_sig_json = canonical_json.clone();
    padded_sig_json["active_adapters"][0]["signature_hex"] =
        serde_json::Value::String(format!(" {canonical_sig}\t"));
    assert!(
        serde_json::from_value::<ModelAttestation>(padded_sig_json).is_err(),
        "signature_hex com whitespace deve falhar fechado"
    );

    // 5. signature_hex contendo apenas espaços -> fail-closed (não canônico).
    let mut whitespace_only_sig_json = canonical_json;
    whitespace_only_sig_json["active_adapters"][0]["signature_hex"] =
        serde_json::Value::String("   ".to_string());
    assert!(
        serde_json::from_value::<ModelAttestation>(whitespace_only_sig_json).is_err(),
        "signature_hex apenas com espaços deve falhar fechado"
    );

    // 6. trusted_adapter_signers na política também rejeita maiúsculas e whitespace.
    let upper_policy = ModelAttestationPolicy::with_expected_model_digest(expected)
        .expect("política válida")
        .with_trusted_adapter_signers(vec![canonical_vk.to_ascii_uppercase()]);
    let err = valid_att
        .verify(&upper_policy)
        .expect_err("trusted_adapter_signers em maiúsculas deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::InvalidAdapterSignerKey { .. }),
        "esperado InvalidAdapterSignerKey para trusted_adapter_signers em maiúsculas, obtido: {err:?}"
    );

    let padded_policy = ModelAttestationPolicy::with_expected_model_digest(expected)
        .expect("política válida")
        .with_trusted_adapter_signers(vec![format!(" {canonical_vk} ")]);
    let err = valid_att
        .verify(&padded_policy)
        .expect_err("trusted_adapter_signers com whitespace deve falhar fechado");
    assert!(
        matches!(err, ModelAttestationError::InvalidAdapterSignerKey { .. }),
        "esperado InvalidAdapterSignerKey para trusted_adapter_signers com whitespace, obtido: {err:?}"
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
            arkhe_kernel::phi_c_signal_entry(0.85),
            arkhe_kernel::constitution_effect_signal_entry("prepare_release"),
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
    unsigned_att.active_adapters[0].signature = Ed25519Signature64::ZERO;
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

// ---------------------------------------------------------------------------
// Testes consumidores end-to-end de ComputeAttestationPolicy (COMP-G1..G4)
// ---------------------------------------------------------------------------

use arkhe_attestation_daemon::{
    AdversarialVulnerabilityLevel, ComputeAttestationPolicy, ComputeMeteringReceipt,
    FabConcentrationSnapshot, ProofOfTrainingRecord, TrlMaturityEntry, EVENT_WINDOW_CLOSING,
};

fn build_service_with_compute_policy(
    db_path: &Path,
    compute_policy: ComputeAttestationPolicy,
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
            SigningKey::from_bytes(&[0x43u8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        )
        .with_agi_gate(AgiGateBinding::embedded_wasm())
        .with_compute_attestation_policy(compute_policy),
    )
}

fn valid_compute_metering_receipt(model_digest: TeeDigest32) -> ComputeMeteringReceipt {
    let mut receipt = ComputeMeteringReceipt {
        receipt_id: "mtace-daemon-ipc-0001".to_string(),
        mtace_targets: ("H4".to_string(), "FS".to_string()),
        model_digest,
        flops_consumed: Some(2_500_000_000_000_000u128),
        chip_counter_attestation_digest: digest_byte(0x55),
        metering_window_start_epoch: 1_800_000_000,
        metering_window_end_epoch: 1_800_003_600,
        proof_of_training: Some(ProofOfTrainingRecord {
            model_digest,
            dataset_digest: digest_byte(0x52),
            hyperparameters_digest: digest_byte(0x53),
            declared_training_flops: 10_000_000_000_000_000_000u128,
            hardware_cluster_id: "h100-cluster-br-01".to_string(),
            tee_quote_digest: Some(digest_byte(0x54)),
        }),
        governance_mechanisms: vec![TrlMaturityEntry {
            mechanism_id: "on_chip_metering".to_string(),
            trl_level: 6,
            adversarial_vulnerability: AdversarialVulnerabilityLevel::Medium,
            threat_vector_summary:
                "risco de desabilitação física de contadores sem selo de enclave".to_string(),
            critical_rd_lag_months: 14,
        }],
        report_data: None,
    };
    receipt.report_data = Some(receipt.derive_report_data());
    receipt
}

#[tokio::test]
async fn ipc_attest_rejects_missing_or_invalid_compute_metering_receipt_and_surfaces_window_closing(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("compute_ipc.sqlite");
    let socket_path = tmp.path().join("compute_ipc.sock");
    let service = build_service_with_compute_policy(&db_path, ComputeAttestationPolicy::default());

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

    let model_digest = digest_byte(0x51);
    let valid_receipt = valid_compute_metering_receipt(model_digest);

    // 1. Ausência de compute_metering_receipt com ComputeAttestationPolicy ativa -> fail-closed.
    let missing_req = build_request_with_model(b"ipc-comp-missing", 1_000, 1_010, None);
    let missing_header = build_valid_third_party_header(&missing_req);
    let missing_policy = missing_req.policy.policy_digest;
    let missing_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_req.clone()),
            third_party_header: Some(missing_header),
            policy_version_digest: missing_policy,
        },
    )
    .await
    .expect("resposta IPC para compute_metering_receipt ausente");
    assert!(!missing_resp.ok);
    assert!(missing_resp.attestation.is_none());
    assert!(missing_resp.persistence_proof.is_none());
    assert!(missing_resp.window_closing_alert.is_none());
    assert_eq!(
        missing_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );
    assert!(missing_resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    // 2. COMP-G1: flops_consumed ausente -> ComputeAttestationRejected sem recibo.
    let mut missing_flops_receipt = valid_receipt.clone();
    missing_flops_receipt.flops_consumed = None;
    missing_flops_receipt.report_data = Some(missing_flops_receipt.derive_report_data());
    let mut missing_flops_req = build_request_with_model(b"ipc-comp-no-flops", 1_000, 1_010, None);
    missing_flops_req.compute_metering_receipt = Some(missing_flops_receipt);
    let missing_flops_header = build_valid_third_party_header(&missing_flops_req);
    let missing_flops_policy = missing_flops_req.policy.policy_digest;
    let missing_flops_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_flops_req),
            third_party_header: Some(missing_flops_header),
            policy_version_digest: missing_flops_policy,
        },
    )
    .await
    .expect("resposta IPC para flops_consumed ausente");
    assert!(!missing_flops_resp.ok);
    assert!(missing_flops_resp.attestation.is_none());
    assert_eq!(
        missing_flops_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );

    // 3. COMP-G2: proof_of_training ausente -> ComputeAttestationRejected sem recibo.
    let mut missing_pot_receipt = valid_receipt.clone();
    missing_pot_receipt.proof_of_training = None;
    missing_pot_receipt.report_data = Some(missing_pot_receipt.derive_report_data());
    let mut missing_pot_req = build_request_with_model(b"ipc-comp-no-pot", 1_000, 1_010, None);
    missing_pot_req.compute_metering_receipt = Some(missing_pot_receipt);
    let missing_pot_header = build_valid_third_party_header(&missing_pot_req);
    let missing_pot_policy = missing_pot_req.policy.policy_digest;
    let missing_pot_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_pot_req),
            third_party_header: Some(missing_pot_header),
            policy_version_digest: missing_pot_policy,
        },
    )
    .await
    .expect("resposta IPC para proof_of_training ausente");
    assert!(!missing_pot_resp.ok);
    assert!(missing_pot_resp.attestation.is_none());
    assert_eq!(
        missing_pot_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );

    // 4. COMP-G3: taxonomia TRL vazia -> ComputeAttestationRejected sem recibo.
    let mut missing_trl_receipt = valid_receipt.clone();
    missing_trl_receipt.governance_mechanisms.clear();
    missing_trl_receipt.report_data = Some(missing_trl_receipt.derive_report_data());
    let mut missing_trl_req = build_request_with_model(b"ipc-comp-no-trl", 1_000, 1_010, None);
    missing_trl_req.compute_metering_receipt = Some(missing_trl_receipt);
    let missing_trl_header = build_valid_third_party_header(&missing_trl_req);
    let missing_trl_policy = missing_trl_req.policy.policy_digest;
    let missing_trl_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_trl_req),
            third_party_header: Some(missing_trl_header),
            policy_version_digest: missing_trl_policy,
        },
    )
    .await
    .expect("resposta IPC para taxonomia TRL vazia");
    assert!(!missing_trl_resp.ok);
    assert!(missing_trl_resp.attestation.is_none());
    assert_eq!(
        missing_trl_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );

    // 5. COMP-G4 (modo alerta, block_on_window_closing = false):
    //    Reenviar `ipc-comp-missing` (rejeição anterior não consumiu replay) com recibo MTACE
    //    válido e FabConcentrationSnapshot acima do limiar emite atestação + WINDOW_CLOSING.
    let lagged_snapshot = FabConcentrationSnapshot {
        top_fab_share_bps: 8_500,
        concentration_threshold_bps: 7_000,
        critical_rd_lag_months: 18,
        max_acceptable_rd_lag_months: 12,
    };
    let mut alert_req = missing_req;
    alert_req.compute_metering_receipt = Some(valid_receipt.clone());
    alert_req.fab_concentration_snapshot = Some(lagged_snapshot);
    let alert_header = build_valid_third_party_header(&alert_req);
    let alert_policy = alert_req.policy.policy_digest;
    let alert_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(alert_req),
            third_party_header: Some(alert_header),
            policy_version_digest: alert_policy,
        },
    )
    .await
    .expect("resposta IPC com alerta WINDOW_CLOSING");
    assert!(alert_resp.ok, "erro inesperado: {:?}", alert_resp.error);
    let signed_att = alert_resp
        .attestation
        .as_ref()
        .expect("atestação assinada deve estar presente na resposta IPC");
    assert_eq!(
        signed_att.payload.compute_receipt_digest,
        Some(Digest32(valid_receipt.digest().to_array())),
        "payload assinado Ed25519 deve vincular o digest canônico do recibo MTACE"
    );
    assert!(alert_resp.persistence_proof.is_some());
    let alert = alert_resp
        .window_closing_alert
        .expect("resposta IPC deve propagar WindowClosingAlert quando limiar é ultrapassado");
    assert_eq!(alert.event_type, EVENT_WINDOW_CLOSING);
    assert_eq!(alert.receipt_id, "mtace-daemon-ipc-0001");
    assert_eq!(alert.top_fab_share_bps, 8_500);
    assert_eq!(alert.max_rd_lag_months, 18);

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("task do servidor")
        .expect("encerramento gracioso");

    // 6. COMP-G4 (modo bloqueante, block_on_window_closing = true):
    //    FabConcentrationSnapshot acima do limiar bloqueia fail-closed via IPC.
    let block_db_path = tmp.path().join("compute_ipc_block.sqlite");
    let block_socket_path = tmp.path().join("compute_ipc_block.sock");
    let blocking_service = build_service_with_compute_policy(
        &block_db_path,
        ComputeAttestationPolicy {
            block_on_window_closing: true,
            ..ComputeAttestationPolicy::default()
        },
    );
    let (block_tx, block_rx) = oneshot::channel::<()>();
    let block_sock_srv = block_socket_path.clone();
    let block_svc_srv = Arc::clone(&blocking_service);
    let block_server = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &block_sock_srv,
            block_svc_srv,
            async move {
                let _ = block_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    wait_for_socket(&block_socket_path).await;

    // 6a. COMP-G4 (modo bloqueante): omitir fab_concentration_snapshot deve falhar fechado
    //     sem emitir atestação assinada nem prova de persistência.
    let mut missing_snap_req =
        build_request_with_model(b"ipc-comp-wc-missing-snap", 1_000, 1_015, None);
    missing_snap_req.compute_metering_receipt = Some(valid_receipt.clone());
    missing_snap_req.fab_concentration_snapshot = None;
    let missing_snap_header = build_valid_third_party_header(&missing_snap_req);
    let missing_snap_policy = missing_snap_req.policy.policy_digest;
    let missing_snap_resp = send_ipc_command(
        &block_socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_snap_req),
            third_party_header: Some(missing_snap_header),
            policy_version_digest: missing_snap_policy,
        },
    )
    .await
    .expect("resposta IPC para fab_concentration_snapshot ausente em modo bloqueante");
    assert!(!missing_snap_resp.ok);
    assert!(missing_snap_resp.attestation.is_none());
    assert!(missing_snap_resp.persistence_proof.is_none());
    assert_eq!(
        missing_snap_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );
    assert!(missing_snap_resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("fab_concentration_snapshot"));

    // 6b. COMP-G4 (modo bloqueante): FabConcentrationSnapshot acima do limiar bloqueia fail-closed.
    let mut blocked_req = build_request_with_model(b"ipc-comp-wc-block", 1_000, 1_015, None);
    blocked_req.compute_metering_receipt = Some(valid_receipt);
    blocked_req.fab_concentration_snapshot = Some(lagged_snapshot);
    let blocked_header = build_valid_third_party_header(&blocked_req);
    let blocked_policy = blocked_req.policy.policy_digest;
    let blocked_resp = send_ipc_command(
        &block_socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(blocked_req),
            third_party_header: Some(blocked_header),
            policy_version_digest: blocked_policy,
        },
    )
    .await
    .expect("resposta IPC para bloqueio WINDOW_CLOSING");
    assert!(!blocked_resp.ok);
    assert!(blocked_resp.attestation.is_none());
    assert!(blocked_resp.persistence_proof.is_none());
    assert_eq!(
        blocked_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );
    assert!(blocked_resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("WINDOW_CLOSING"));

    let _ = block_tx.send(());
    block_server
        .await
        .expect("task do servidor bloqueante")
        .expect("encerramento gracioso");
}

#[tokio::test]
async fn daemon_binary_enforces_compute_attestation_cli_flags_fail_closed() {
    let bin = env!("CARGO_BIN_EXE_arkhe-attestation-daemon");
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Flag --compute-block-on-window-closing sem --require-compute-attestation falha no boot.
    let missing_enable_status = Command::new(bin)
        .arg("--socket")
        .arg(tmp.path().join("bad_comp_flag.sock"))
        .arg("--db-path")
        .arg(tmp.path().join("bad_comp_flag.sqlite"))
        .arg("--key-path")
        .arg(tmp.path().join("bad_comp_flag.key"))
        .arg("--compute-block-on-window-closing")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com flag --compute-* órfã");
    assert!(
        !missing_enable_status.success(),
        "binário deve falhar fechado quando --compute-* é usado sem --require-compute-attestation"
    );

    // 2. --compute-min-trl fora da escala 1..=9 falha no boot.
    let bad_trl_status = Command::new(bin)
        .arg("--socket")
        .arg(tmp.path().join("bad_trl.sock"))
        .arg("--db-path")
        .arg(tmp.path().join("bad_trl.sqlite"))
        .arg("--key-path")
        .arg(tmp.path().join("bad_trl.key"))
        .arg("--require-compute-attestation")
        .arg("--compute-min-trl")
        .arg("10")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("executar binário com --compute-min-trl inválido");
    assert!(
        !bad_trl_status.success(),
        "binário deve falhar fechado quando --compute-min-trl está fora de 1..=9"
    );

    // 3. Binário iniciado com --require-compute-attestation --compute-block-on-window-closing
    //    rejeita ausência de recibo MTACE, bloqueia WINDOW_CLOSING e aceita recibo válido sem atraso.
    let socket_path = tmp.path().join("cli_compute.sock");
    let db_path = tmp.path().join("cli_compute.sqlite");
    let key_path = tmp.path().join("cli_compute.key");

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
        .arg("--require-compute-attestation")
        .arg("--compute-min-trl")
        .arg("5")
        .arg("--compute-block-on-window-closing")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("iniciar binário com --require-compute-attestation");
    let _guard = ChildGuard(child);

    wait_for_socket(&socket_path).await;

    let missing_req = build_request_with_model(b"cli-comp-missing", 1_000, 1_010, None);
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
    .expect("resposta IPC do binário sem recibo MTACE");
    assert!(!missing_resp.ok);
    assert_eq!(
        missing_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );

    // 3b. Recibo MTACE válido sem fab_concentration_snapshot sob --compute-block-on-window-closing
    //     deve ser rejeitado em modo fail-closed (impede bypass de COMP-G4 por omissão do snapshot).
    let mut missing_snap_req =
        build_request_with_model(b"cli-comp-missing-snap", 1_000, 1_015, None);
    missing_snap_req.compute_metering_receipt =
        Some(valid_compute_metering_receipt(digest_byte(0x51)));
    missing_snap_req.fab_concentration_snapshot = None;
    let missing_snap_header = build_valid_third_party_header(&missing_snap_req);
    let missing_snap_policy = missing_snap_req.policy.policy_digest;
    let missing_snap_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_snap_req),
            third_party_header: Some(missing_snap_header),
            policy_version_digest: missing_snap_policy,
        },
    )
    .await
    .expect("resposta IPC do binário sem fab_concentration_snapshot");
    assert!(!missing_snap_resp.ok);
    assert!(missing_snap_resp.attestation.is_none());
    assert!(missing_snap_resp.persistence_proof.is_none());
    assert_eq!(
        missing_snap_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );
    assert!(missing_snap_resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("fab_concentration_snapshot"));

    // 3c. Controle positivo: exige recibo MTACE válido e fab_concentration_snapshot saudável explícito.
    let healthy_snapshot = FabConcentrationSnapshot {
        top_fab_share_bps: 8_500,
        concentration_threshold_bps: 7_000,
        critical_rd_lag_months: 6,
        max_acceptable_rd_lag_months: 18,
    };
    let mut ok_req = build_request_with_model(b"cli-comp-valid", 1_000, 1_015, None);
    ok_req.compute_metering_receipt = Some(valid_compute_metering_receipt(digest_byte(0x51)));
    ok_req.fab_concentration_snapshot = Some(healthy_snapshot);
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
    .expect("resposta IPC positiva do binário com recibo MTACE");
    assert!(
        ok_resp.ok,
        "erro inesperado do binário: {:?}",
        ok_resp.error
    );
    assert!(ok_resp.attestation.is_some());
    assert!(ok_resp.window_closing_alert.is_none());
}

#[tokio::test]
async fn ipc_attest_rejects_compute_receipt_model_digest_mismatch_with_model_attestation_fail_closed(
) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let model_a = digest_byte(0xaa);
    let model_b = digest_byte(0xbb);
    let signer = SigningKey::from_bytes(&[0x77u8; 32]);

    // Servidor 1: `--expected-model-digest M_B` + `ComputeAttestationPolicy::default()`.
    let db_path = tmp.path().join("cross_binding_expected.sqlite");
    let socket_path = tmp.path().join("cross_binding_expected.sock");
    let ledger = AttestationLedger::open(&db_path).expect("abrir ledger SQLite");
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
    let service = Arc::new(
        IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x44u8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        )
        .with_agi_gate(AgiGateBinding::embedded_wasm())
        .with_expected_model_digest(model_b)
        .expect("configurar expected_model_digest M_B")
        .with_compute_attestation_policy(ComputeAttestationPolicy::default()),
    );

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

    let mismatched_receipt = valid_compute_metering_receipt(model_a);
    let matching_receipt = valid_compute_metering_receipt(model_b);

    // (a) ModelAttestation(M_B) + ComputeMeteringReceipt(M_A) com --expected-model-digest M_B
    //     -> rejeição fail-closed (ComputeAttestationRejected), sem recibo nem consumo de replay.
    let mut mismatch_req = build_request_with_model(
        b"ipc-cross-binding-a",
        1_000,
        1_010,
        Some(valid_model_attestation(model_b, &signer)),
    );
    mismatch_req.compute_metering_receipt = Some(mismatched_receipt.clone());
    let mismatch_header = build_valid_third_party_header(&mismatch_req);
    let mismatch_policy = mismatch_req.policy.policy_digest;
    let mismatch_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(mismatch_req.clone()),
            third_party_header: Some(mismatch_header),
            policy_version_digest: mismatch_policy,
        },
    )
    .await
    .expect("resposta IPC para divergência de model_digest com expected_model_digest");
    assert!(
        !mismatch_resp.ok,
        "ComputeMeteringReceipt(M_A) com ModelAttestation(M_B) deve falhar fechado"
    );
    assert!(mismatch_resp.attestation.is_none());
    assert!(mismatch_resp.persistence_proof.is_none());
    assert_eq!(
        mismatch_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );
    assert!(
        mismatch_resp
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("FAIL_CLOSED"),
        "erro deve sinalizar FAIL_CLOSED, obtido: {:?}",
        mismatch_resp.error
    );

    // (b) --expected-model-digest M_B sem ModelAttestation mas com ComputeMeteringReceipt(M_A)
    //     -> rejeição fail-closed sem emissão de atestação nem prova de persistência.
    let mut no_model_att_req = build_request_with_model(b"ipc-cross-binding-b", 1_000, 1_010, None);
    no_model_att_req.compute_metering_receipt = Some(mismatched_receipt.clone());
    let no_model_att_header = build_valid_third_party_header(&no_model_att_req);
    let no_model_att_policy = no_model_att_req.policy.policy_digest;
    let no_model_att_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(no_model_att_req),
            third_party_header: Some(no_model_att_header),
            policy_version_digest: no_model_att_policy,
        },
    )
    .await
    .expect("resposta IPC para ausência de ModelAttestation com expected_model_digest M_B");
    assert!(
        !no_model_att_resp.ok,
        "requisição sem ModelAttestation com --expected-model-digest M_B deve falhar fechado"
    );
    assert!(no_model_att_resp.attestation.is_none());
    assert!(no_model_att_resp.persistence_proof.is_none());
    assert!(
        matches!(
            no_model_att_resp.error_code,
            Some(
                AttestationIpcErrorCode::ModelAttestationRejected
                    | AttestationIpcErrorCode::ComputeAttestationRejected
            )
        ),
        "erro esperado ModelAttestationRejected ou ComputeAttestationRejected, obtido: {:?}",
        no_model_att_resp.error_code
    );
    assert!(no_model_att_resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    // (c) Controle positivo: M_B == M_B (reutilizando a identidade de (a) para comprovar que a
    //     rejeição anterior não consumiu replay) -> atestação emitida e `compute_receipt_digest`
    //     assinado no payload Ed25519 para auditoria offline.
    let mut ok_req = mismatch_req;
    ok_req.compute_metering_receipt = Some(matching_receipt.clone());
    let ok_header = build_valid_third_party_header(&ok_req);
    let ok_policy = ok_req.policy.policy_digest;
    let ok_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(ok_req.clone()),
            third_party_header: Some(ok_header),
            policy_version_digest: ok_policy,
        },
    )
    .await
    .expect("resposta IPC de controle positivo M_B == M_B");
    assert!(
        ok_resp.ok,
        "controle positivo M_B == M_B deve ser aceito; erro: {:?}",
        ok_resp.error
    );
    assert!(ok_resp.persistence_proof.is_some());

    let signed = ok_resp
        .attestation
        .expect("SignedConstitutionalAttestation deve ser retornado via IPC");
    let expected_receipt_digest = Digest32(matching_receipt.digest().to_array());
    assert_eq!(
        signed.payload.compute_receipt_digest,
        Some(expected_receipt_digest),
        "compute_receipt_digest no payload assinado deve coincidir com o digest canônico do recibo MTACE"
    );

    // Auditoria offline: assinatura Ed25519 valida o payload incluindo compute_receipt_digest.
    signed
        .verify(
            &service.verifying_key(),
            &ok_req.intent,
            &ok_req.worker,
            &ok_req.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
        )
        .expect("verificação offline Ed25519 deve aprovar atestação com compute_receipt_digest");

    // Adulterar compute_receipt_digest no payload deve invalidar a assinatura Ed25519.
    let mut tampered = signed.clone();
    tampered.payload.compute_receipt_digest =
        Some(Digest32(mismatched_receipt.digest().to_array()));
    assert!(
        tampered
            .verify(
                &service.verifying_key(),
                &ok_req.intent,
                &ok_req.worker,
                &ok_req.policy,
                1_010,
                DEFAULT_WINDOW_SECS,
            )
            .is_err(),
        "adulteração de compute_receipt_digest deve invalidar assinatura Ed25519 offline"
    );

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("task do servidor 1")
        .expect("encerramento gracioso do servidor 1");

    // Servidor 2: sem `--expected-model-digest`, com `ModelAttestation(M_B)` +
    // `ComputeMeteringReceipt(M_A)` -> rejeição fail-closed por divergência direta com
    // `req.model_attestation.base_model_sha256` (invariante 2).
    let db_path_2 = tmp.path().join("cross_binding_att_only.sqlite");
    let socket_path_2 = tmp.path().join("cross_binding_att_only.sock");
    let service_2 =
        build_service_with_compute_policy(&db_path_2, ComputeAttestationPolicy::default());

    let (shutdown_tx_2, shutdown_rx_2) = oneshot::channel::<()>();
    let sock_srv_2 = socket_path_2.clone();
    let svc_srv_2 = Arc::clone(&service_2);
    let server_2 = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv_2,
            svc_srv_2,
            async move {
                let _ = shutdown_rx_2.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    wait_for_socket(&socket_path_2).await;

    let mut att_mismatch_req = build_request_with_model(
        b"ipc-cross-binding-att-only",
        1_000,
        1_010,
        Some(valid_model_attestation(model_b, &signer)),
    );
    att_mismatch_req.compute_metering_receipt = Some(mismatched_receipt);
    let att_mismatch_header = build_valid_third_party_header(&att_mismatch_req);
    let att_mismatch_policy = att_mismatch_req.policy.policy_digest;
    let att_mismatch_resp = send_ipc_command(
        &socket_path_2,
        &AttestationIpcCommand::Attest {
            request: Box::new(att_mismatch_req),
            third_party_header: Some(att_mismatch_header),
            policy_version_digest: att_mismatch_policy,
        },
    )
    .await
    .expect("resposta IPC para divergência com model_attestation sem expected_model_digest");
    assert!(
        !att_mismatch_resp.ok,
        "ComputeMeteringReceipt(M_A) divergindo de ModelAttestation(M_B) deve falhar fechado mesmo sem expected_model_digest"
    );
    assert!(att_mismatch_resp.attestation.is_none());
    assert!(att_mismatch_resp.persistence_proof.is_none());
    assert_eq!(
        att_mismatch_resp.error_code,
        Some(AttestationIpcErrorCode::ComputeAttestationRejected)
    );
    assert!(att_mismatch_resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    let _ = shutdown_tx_2.send(());
    server_2
        .await
        .expect("task do servidor 2")
        .expect("encerramento gracioso do servidor 2");
}

#[tokio::test]
async fn ipc_attest_binds_model_attestation_digest_in_signed_constitutional_payload() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let expected_model = digest_byte(0x7c);
    let signer = SigningKey::from_bytes(&[0x73u8; 32]);
    let att = valid_model_attestation(expected_model, &signer);
    let expected_att_digest = Digest32(att.digest().to_array());

    // Servidor 1: com `--expected-model-digest`, exige e vincula `model_attestation_digest`.
    let db_path_1 = tmp.path().join("bind_model_att_digest.sqlite");
    let socket_path_1 = tmp.path().join("bind_model_att_digest.sock");
    let service_1 = build_service_with_expected_model(&db_path_1, expected_model);

    let (shutdown_tx_1, shutdown_rx_1) = oneshot::channel::<()>();
    let sock_srv_1 = socket_path_1.clone();
    let svc_srv_1 = Arc::clone(&service_1);
    let server_1 = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv_1,
            svc_srv_1,
            async move {
                let _ = shutdown_rx_1.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    wait_for_socket(&socket_path_1).await;

    let req_with_att = build_request_with_model(
        b"ipc-bind-model-att-digest-1",
        1_000,
        1_010,
        Some(att.clone()),
    );
    let header_1 = build_valid_third_party_header(&req_with_att);
    let policy_1 = req_with_att.policy.policy_digest;
    let resp_1 = send_ipc_command(
        &socket_path_1,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_with_att.clone()),
            third_party_header: Some(header_1),
            policy_version_digest: policy_1,
        },
    )
    .await
    .expect("resposta IPC com ModelAttestation válido");
    assert!(
        resp_1.ok,
        "atestação com ModelAttestation válido deve ser aceita; erro: {:?}",
        resp_1.error
    );

    let signed = resp_1
        .attestation
        .expect("SignedConstitutionalAttestation deve ser retornado via IPC");
    assert_eq!(
        signed.payload.model_attestation_digest,
        Some(expected_att_digest),
        "model_attestation_digest no payload assinado deve coincidir com ModelAttestation::digest()"
    );

    // Auditoria offline: assinatura Ed25519 aprova o payload com model_attestation_digest.
    signed
        .verify(
            &service_1.verifying_key(),
            &req_with_att.intent,
            &req_with_att.worker,
            &req_with_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
        )
        .expect("verificação offline Ed25519 deve aprovar payload com model_attestation_digest");
    signed
        .verify_with_expected_model_attestation_digest(
            &service_1.verifying_key(),
            &req_with_att.intent,
            &req_with_att.worker,
            &req_with_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
            Some(expected_att_digest),
        )
        .expect("verificação com digest esperado coincidente deve aprovar");

    // Adulterar model_attestation_digest (valor divergente ou None) invalida a assinatura Ed25519.
    let mut tampered = signed.clone();
    tampered.payload.model_attestation_digest = Some(Digest32([0xee; 32]));
    let err = tampered
        .verify(
            &service_1.verifying_key(),
            &req_with_att.intent,
            &req_with_att.worker,
            &req_with_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
        )
        .expect_err("adulteração de model_attestation_digest deve invalidar assinatura Ed25519");
    assert!(
        matches!(err, arkhe_kernel::AttestationError::InvalidSignature(_)),
        "esperado InvalidSignature após adulteração de model_attestation_digest, obtido: {err:?}"
    );

    let mut stripped = signed.clone();
    stripped.payload.model_attestation_digest = None;
    let err = stripped
        .verify(
            &service_1.verifying_key(),
            &req_with_att.intent,
            &req_with_att.worker,
            &req_with_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
        )
        .expect_err("remoção de model_attestation_digest deve invalidar assinatura Ed25519");
    assert!(
        matches!(err, arkhe_kernel::AttestationError::InvalidSignature(_)),
        "esperado InvalidSignature após remoção de model_attestation_digest, obtido: {err:?}"
    );

    // Divergência de digest esperado ou Digest32::ZERO deve falhar fechado com BindingMismatch.
    let err = signed
        .verify_with_expected_model_attestation_digest(
            &service_1.verifying_key(),
            &req_with_att.intent,
            &req_with_att.worker,
            &req_with_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
            Some(Digest32([0xdd; 32])),
        )
        .expect_err("divergência com expected_model_attestation_digest deve falhar fechado");
    assert!(
        matches!(err, arkhe_kernel::AttestationError::BindingMismatch(_)),
        "esperado BindingMismatch para digest divergente, obtido: {err:?}"
    );

    let err = signed
        .verify_with_expected_model_attestation_digest(
            &service_1.verifying_key(),
            &req_with_att.intent,
            &req_with_att.worker,
            &req_with_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
            Some(Digest32::ZERO),
        )
        .expect_err("expected_model_attestation_digest nulo deve falhar fechado");
    assert!(
        matches!(err, arkhe_kernel::AttestationError::BindingMismatch(_)),
        "esperado BindingMismatch para digest esperado nulo, obtido: {err:?}"
    );

    // Payload assinado com model_attestation_digest == Some(Digest32::ZERO) deve falhar fechado.
    let mut zero_digest_payload = signed.payload.clone();
    zero_digest_payload.model_attestation_digest = Some(Digest32::ZERO);
    let zero_digest_signed = arkhe_kernel::SignedConstitutionalAttestation::sign(
        zero_digest_payload,
        &SigningKey::from_bytes(&[0x42u8; 32]),
    )
    .expect("assinar payload de teste com digest nulo");
    let err = zero_digest_signed
        .verify(
            &service_1.verifying_key(),
            &req_with_att.intent,
            &req_with_att.worker,
            &req_with_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
        )
        .expect_err("model_attestation_digest == Some(Digest32::ZERO) deve falhar fechado");
    assert!(
        matches!(err, arkhe_kernel::AttestationError::BindingMismatch(_)),
        "esperado BindingMismatch para model_attestation_digest nulo, obtido: {err:?}"
    );

    let _ = shutdown_tx_1.send(());
    server_1
        .await
        .expect("task do servidor 1")
        .expect("encerramento gracioso do servidor 1");

    // Servidor 2: sem `--expected-model-digest` e requisição sem `model_attestation` ->
    // `model_attestation_digest` permanece `None` e assinatura continua válida, mas exigir
    // um digest esperado na verificação falha fechado.
    let db_path_2 = tmp.path().join("bind_model_att_none.sqlite");
    let socket_path_2 = tmp.path().join("bind_model_att_none.sock");
    let ledger_2 = AttestationLedger::open(&db_path_2).expect("abrir ledger SQLite 2");
    ledger_2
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
        .expect("semear estado gênese 2");
    let service_2 = Arc::new(
        IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x43u8; 32]),
            ledger_2,
            DEFAULT_WINDOW_SECS,
        )
        .with_agi_gate(AgiGateBinding::embedded_wasm()),
    );

    let (shutdown_tx_2, shutdown_rx_2) = oneshot::channel::<()>();
    let sock_srv_2 = socket_path_2.clone();
    let svc_srv_2 = Arc::clone(&service_2);
    let server_2 = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv_2,
            svc_srv_2,
            async move {
                let _ = shutdown_rx_2.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    wait_for_socket(&socket_path_2).await;

    let req_without_att =
        build_request_with_model(b"ipc-bind-model-att-digest-none", 1_000, 1_010, None);
    let header_2 = build_valid_third_party_header(&req_without_att);
    let policy_2 = req_without_att.policy.policy_digest;
    let resp_2 = send_ipc_command(
        &socket_path_2,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_without_att.clone()),
            third_party_header: Some(header_2),
            policy_version_digest: policy_2,
        },
    )
    .await
    .expect("resposta IPC sem ModelAttestation");
    assert!(
        resp_2.ok,
        "atestação sem ModelAttestation deve ser aceita sem expected_model_digest; erro: {:?}",
        resp_2.error
    );
    let signed_none = resp_2
        .attestation
        .expect("SignedConstitutionalAttestation deve ser retornado via IPC");
    assert_eq!(
        signed_none.payload.model_attestation_digest, None,
        "model_attestation_digest deve permanecer None quando model_attestation está ausente"
    );
    signed_none
        .verify(
            &service_2.verifying_key(),
            &req_without_att.intent,
            &req_without_att.worker,
            &req_without_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
        )
        .expect(
            "verificação offline Ed25519 deve aprovar payload com model_attestation_digest == None",
        );
    let err = signed_none
        .verify_with_expected_model_attestation_digest(
            &service_2.verifying_key(),
            &req_without_att.intent,
            &req_without_att.worker,
            &req_without_att.policy,
            1_010,
            DEFAULT_WINDOW_SECS,
            Some(expected_att_digest),
        )
        .expect_err("ausência de model_attestation_digest quando digest esperado é exigido deve falhar fechado");
    assert!(
        matches!(err, arkhe_kernel::AttestationError::BindingMismatch(_)),
        "esperado BindingMismatch quando model_attestation_digest está ausente mas exigido, obtido: {err:?}"
    );

    let _ = shutdown_tx_2.send(());
    server_2
        .await
        .expect("task do servidor 2")
        .expect("encerramento gracioso do servidor 2");
}

#[tokio::test]
async fn ipc_and_ledger_expose_and_persist_model_attestation_digest_atomically() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("model_digest_ipc.sqlite");
    let socket_path = tmp.path().join("model_digest_ipc.sock");
    let expected_model = digest_byte(0x4b);
    let signer = SigningKey::from_bytes(&[0x66u8; 32]);
    let service = build_service_with_expected_model(&db_path, expected_model);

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

    // 1. Controle positivo com ModelAttestation completo (incluindo adaptador assinado e AACA):
    //    a resposta IPC e o registro no ledger atômico devem conter
    //    `model_attestation_digest == Some(att.digest())` junto ao `intent_digest` / `operation_id`.
    let mut att = valid_model_attestation(expected_model, &signer);
    att.aaca_binding = Some(AacaModelBinding {
        epistemic_state: AacaEpistemicState::FormallyVerified,
        formal_proof: Some(AacaFormalProofRef {
            property_id: "INV-ARKHE-18".into(),
            assumptions_digest: digest_byte(0x12),
            artifact_hash: expected_model,
            proof_digest: digest_byte(0x34),
            contains_sorry: false,
        }),
    });
    let expected_att_digest = Digest32(*att.digest().as_bytes());

    let ok_req = build_request_with_model(b"ipc-model-digest-ok", 1_000, 1_015, Some(att));
    let expected_op_id = ok_req.intent.operation_id();
    let expected_intent_digest = ok_req.intent.digest();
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
    .expect("resposta IPC para ModelAttestation válido");

    assert!(ok_resp.ok, "erro inesperado: {:?}", ok_resp.error);
    assert_eq!(
        ok_resp.model_attestation_digest,
        Some(expected_att_digest),
        "envelope IPC deve expor model_attestation_digest == Some(att.digest())"
    );

    let ledger_entry = service
        .ledger()
        .replay_journal_entry(expected_op_id)
        .expect("consultar replay_journal no ledger ativo")
        .expect("registro do replay_journal deve existir após emissão");
    assert_eq!(ledger_entry.operation_id, expected_op_id);
    assert_eq!(ledger_entry.intent_digest, expected_intent_digest);
    assert_eq!(
        ledger_entry.model_attestation_digest,
        Some(expected_att_digest),
        "ledger atômico deve persistir model_attestation_digest == Some(att.digest()) junto ao intent_digest/operation_id"
    );

    // 2. Controle negativo fail-closed: rejeição de ModelAttestation não expõe digest
    //    nem grava entrada no ledger.
    let bad_req = build_request_with_model(
        b"ipc-model-digest-rejected",
        1_000,
        1_016,
        Some(valid_model_attestation(digest_byte(0xee), &signer)),
    );
    let bad_op_id = bad_req.intent.operation_id();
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
    .expect("resposta IPC para ModelAttestation inválido");
    assert!(!bad_resp.ok);
    assert_eq!(
        bad_resp.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );
    assert!(
        bad_resp.model_attestation_digest.is_none(),
        "resposta fail-closed nunca deve expor model_attestation_digest"
    );
    assert!(
        service
            .ledger()
            .replay_journal_entry(bad_op_id)
            .expect("consultar replay_journal para operação rejeitada")
            .is_none(),
        "operação rejeitada não deve criar registro no replay_journal"
    );

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("task do servidor")
        .expect("encerramento gracioso");

    // Reabrir o banco SQLite de forma independente confirma durabilidade em disco.
    let reopened = AttestationLedger::open(&db_path).expect("reabrir ledger SQLite em disco");
    let reopened_entry = reopened
        .replay_journal_entry(expected_op_id)
        .expect("consultar replay_journal após reabertura")
        .expect("entrada persistida deve sobreviver à reabertura");
    assert_eq!(reopened_entry.intent_digest, expected_intent_digest);
    assert_eq!(
        reopened_entry.model_attestation_digest,
        Some(expected_att_digest)
    );

    // 3. Sem ModelAttestation (quando política não exige --expected-model-digest):
    //    resposta IPC e ledger registram model_attestation_digest == None.
    let db_no_model = tmp.path().join("no_model_digest.sqlite");
    let socket_no_model = tmp.path().join("no_model_digest.sock");
    let ledger_no_model = AttestationLedger::open(&db_no_model).expect("abrir ledger sem modelo");
    ledger_no_model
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
        .expect("semear gênese");
    let service_no_model = Arc::new(
        IsolatedAttestationService::new(
            SigningKey::from_bytes(&[0x43u8; 32]),
            ledger_no_model,
            DEFAULT_WINDOW_SECS,
        )
        .with_agi_gate(AgiGateBinding::embedded_wasm()),
    );
    let (tx_2, rx_2) = oneshot::channel::<()>();
    let sock_srv_2 = socket_no_model.clone();
    let svc_srv_2 = Arc::clone(&service_no_model);
    let server_2 = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv_2,
            svc_srv_2,
            async move {
                let _ = rx_2.await;
            },
            Duration::from_secs(5),
        )
        .await
    });
    wait_for_socket(&socket_no_model).await;

    let none_req = build_request_with_model(b"ipc-model-digest-none", 1_000, 1_015, None);
    let none_op_id = none_req.intent.operation_id();
    let none_intent_digest = none_req.intent.digest();
    let none_header = build_valid_third_party_header(&none_req);
    let none_policy = none_req.policy.policy_digest;
    let none_resp = send_ipc_command(
        &socket_no_model,
        &AttestationIpcCommand::Attest {
            request: Box::new(none_req),
            third_party_header: Some(none_header),
            policy_version_digest: none_policy,
        },
    )
    .await
    .expect("resposta IPC sem ModelAttestation");
    assert!(none_resp.ok, "erro inesperado: {:?}", none_resp.error);
    assert_eq!(none_resp.model_attestation_digest, None);

    let none_entry = service_no_model
        .ledger()
        .replay_journal_entry(none_op_id)
        .expect("consultar replay_journal sem modelo")
        .expect("registro deve existir sem ModelAttestation");
    assert_eq!(none_entry.intent_digest, none_intent_digest);
    assert_eq!(none_entry.model_attestation_digest, None);

    let _ = tx_2.send(());
    server_2
        .await
        .expect("task do servidor 2")
        .expect("encerramento gracioso 2");

    // 4. Migração retrocompatível: banco SQLite legado sem coluna `model_attestation_digest`
    //    em `replay_journal` deve ser migrado automaticamente na abertura do `AttestationLedger`.
    let legacy_db = tmp.path().join("legacy_replay_journal.sqlite");
    let legacy_op = Digest32::blake3(b"LEGACY:OP", b"legacy-1");
    let legacy_req_id = Digest32::blake3(b"LEGACY:REQ", b"legacy-1");
    let legacy_intent = Digest32::blake3(b"LEGACY:INTENT", b"legacy-1");
    {
        let conn = rusqlite::Connection::open(&legacy_db).expect("criar banco legado");
        conn.execute_batch(
            "CREATE TABLE replay_journal (
                 operation_id TEXT PRIMARY KEY,
                 request_identity TEXT NOT NULL,
                 intent_digest TEXT NOT NULL,
                 issued_at INTEGER NOT NULL,
                 expires_at INTEGER NOT NULL
             );",
        )
        .expect("criar tabela legada");
        conn.execute(
            "INSERT INTO replay_journal (operation_id, request_identity, intent_digest, issued_at, expires_at)
             VALUES (?1, ?2, ?3, 1000, 1300)",
            rusqlite::params![legacy_op.to_hex(), legacy_req_id.to_hex(), legacy_intent.to_hex()],
        )
        .expect("inserir linha legada");
    }
    let migrated = AttestationLedger::open(&legacy_db).expect("migrar banco legado ao abrir");
    let legacy_entry = migrated
        .replay_journal_entry(legacy_op)
        .expect("ler linha legada")
        .expect("linha legada deve permanecer acessível");
    assert_eq!(legacy_entry.intent_digest, legacy_intent);
    assert_eq!(legacy_entry.model_attestation_digest, None);

    let new_op = Digest32::blake3(b"LEGACY:OP", b"post-migration");
    let new_intent = Digest32::blake3(b"LEGACY:INTENT", b"post-migration");
    migrated
        .commit_attestation_with_model_digest_atomically(
            "default",
            new_op,
            Digest32::blake3(b"LEGACY:REQ", b"post-migration"),
            new_intent,
            1_100,
            1_400,
            PersistedFormalState {
                state: AttestedAgiState {
                    safety_e6: 920_000,
                    utility_e6: 860_000,
                    capability_e6: 500_000,
                },
                violations: 0,
                committed_at: 1_100,
            },
            Some(expected_att_digest),
        )
        .expect("gravar digest em banco migrado");
    let post_entry = migrated
        .replay_journal_entry(new_op)
        .expect("consultar entrada pós-migração")
        .expect("entrada pós-migração deve existir");
    assert_eq!(post_entry.intent_digest, new_intent);
    assert_eq!(
        post_entry.model_attestation_digest,
        Some(expected_att_digest)
    );
}

#[test]
fn ipc_json_boundary_rejects_non_canonical_hex_in_signed_model_adapter_and_binds_v2_digest() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let expected = digest_byte(0x7d);
    let signer = SigningKey::from_bytes(&[0x64u8; 32]);
    let att = valid_model_attestation(expected, &signer);
    let req = build_request_with_model(b"ipc-strict-hex-v2", 1_000, 1_010, Some(att.clone()));
    let header = build_valid_third_party_header(&req);
    let policy_digest = req.policy.policy_digest;
    let cmd = AttestationIpcCommand::Attest {
        request: Box::new(req),
        third_party_header: Some(header),
        policy_version_digest: policy_digest,
    };

    let canonical_json = serde_json::to_value(&cmd).expect("serializar comando IPC");
    let pk_lower = att.active_adapters[0].signer_pubkey.to_hex();
    let sig_lower = att.active_adapters[0].signature.to_hex();

    // Hex maiúsculo, espaços, prefixo 0x e vazio devem ser rejeitados na fronteira JSON/IPC.
    for (field, bad_value) in [
        ("signer_pubkey_hex", pk_lower.to_ascii_uppercase()),
        ("signer_pubkey_hex", format!(" {pk_lower}")),
        ("signer_pubkey_hex", format!("0x{pk_lower}")),
        ("signer_pubkey_hex", String::new()),
        ("signature_hex", sig_lower.to_ascii_uppercase()),
        ("signature_hex", format!("{sig_lower} ")),
        ("signature_hex", format!("0x{sig_lower}")),
        ("signature_hex", String::new()),
    ] {
        let mut bad_json = canonical_json.clone();
        bad_json["request"]["model_attestation"]["active_adapters"][0][field] =
            serde_json::Value::String(bad_value.clone());
        assert!(
            serde_json::from_value::<AttestationIpcCommand>(bad_json).is_err(),
            "fronteira JSON IPC deve rejeitar {field}={bad_value:?}"
        );
    }

    // Controle positivo: desserialização canônica passa e o daemon emite o digest V2 de bytes brutos.
    let decoded: AttestationIpcCommand =
        serde_json::from_value(canonical_json).expect("desserializar comando IPC canônico");
    let AttestationIpcCommand::Attest {
        request: decoded_req,
        ..
    } = decoded
    else {
        panic!("esperado AttestationIpcCommand::Attest");
    };
    let service =
        build_service_with_expected_model(&tmp.path().join("model_v2_digest.sqlite"), expected);
    let emission = service
        .attest_with_metadata(&decoded_req)
        .expect("requisição IPC canônica deve emitir atestação");
    assert_eq!(
        emission.model_attestation_digest,
        Some(Digest32(att.digest().to_array()))
    );
}
