//! Testes de integração negativos (consumidores) validando a defesa `ModelAttestation`
//! fail-closed contra ataques de *runtime weight patching* / *abliteration* em memória
//! tanto em `IsolatedAttestationService::attest` quanto na fronteira CLI + Unix domain
//! socket IPC do binário real `arkhe-attestation-daemon`.
//!
//! Todos os cenários negativos utilizam requisições constitucionalmente válidas em todos
//! os demais aspectos, garantindo que qualquer remoção ou enfraquecimento da verificação
//! de `ModelAttestation` faça esta suíte falhar imediatamente.

use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, AttestationIdentity, AttestationIpcCommand, AttestationIpcErrorCode,
    AttestationLedger, AttestationRequest, AuthorIdentity, IsolatedAttestationService,
    ModelAttestation, ModelAttestationPolicy, OcspFreshnessEnvelope, OcspRevocationStatus,
    PersistedFormalState, SignedModelAdapter, ThirdPartyAttestationHeader, VerifierError,
    DEFAULT_WINDOW_SECS,
};
use arkhe_core::{
    evidence::EvidenceEnvelope,
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{agi_gate::AgiGateBinding, AttestedAgiState};
use ed25519_dalek::{SigningKey, VerifyingKey};

const EXPECTED_BASE_MODEL_SHA256: &str =
    "4f8a9c0e1d2b3a4f5e6d7c8b9a0f1e2d3c4b5a69788796a5b4c3d2e1f0a9b8c7";
const TAMPERED_BASE_MODEL_SHA256: &str =
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
const ADAPTER_SHA256: &str = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";

fn trusted_adapter_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x77u8; 32])
}

fn untrusted_adapter_signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x99u8; 32])
}

fn build_service_with_policy(
    db_path: &Path,
    policy: Option<ModelAttestationPolicy>,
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
    let mut svc = IsolatedAttestationService::new(
        SigningKey::from_bytes(&[0x42u8; 32]),
        ledger,
        DEFAULT_WINDOW_SECS,
    )
    .with_agi_gate(AgiGateBinding::embedded_wasm());
    if let Some(p) = policy {
        svc = svc.with_model_attestation_policy(p);
    }
    Arc::new(svc)
}

fn build_request_with_model_attestation(
    req_id: &[u8],
    claimed_created_at: i64,
    now_epoch: i64,
    model_attestation: Option<ModelAttestation>,
) -> AttestationRequest {
    let policy = PolicyBinding {
        policy_id: "model-attestation-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"MODEL-ATT:POLICY", b"model-attestation-policy"),
    };
    let source = Digest32::blake3(b"MODEL-ATT:SOURCE", req_id);
    let params = Digest32::blake3(b"MODEL-ATT:PARAMS", req_id);
    let target = Digest32::blake3(b"MODEL-ATT:TARGET", req_id);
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

struct DaemonGuard {
    child: Child,
}

impl DaemonGuard {
    fn spawn(
        socket: &Path,
        db: &Path,
        key: &Path,
        expected_model_digest: &str,
        trusted_adapter_vk: &VerifyingKey,
    ) -> Self {
        let bin = env!("CARGO_BIN_EXE_arkhe-attestation-daemon");
        let trusted_hex = hex::encode(trusted_adapter_vk.to_bytes());
        let child = Command::new(bin)
            .args([
                "--socket",
                socket.to_str().expect("socket utf8"),
                "--db-path",
                db.to_str().expect("db utf8"),
                "--key-path",
                key.to_str().expect("key utf8"),
                "--window-secs",
                "120",
                "--genesis-scope",
                "default",
                "--genesis-safety-e6",
                "920000",
                "--genesis-utility-e6",
                "860000",
                "--genesis-capability-e6",
                "500000",
                "--expected-model-digest",
                expected_model_digest,
                "--trusted-adapter-pubkey",
                &trusted_hex,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("iniciar arkhe-attestation-daemon com --expected-model-digest");
        Self { child }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn wait_for_socket(socket_path: &Path) {
    for _ in 0..100 {
        if socket_path.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "socket IPC não ficou disponível a tempo em {}",
        socket_path.display()
    );
}

#[test]
fn attest_rejects_missing_divergent_unsigned_adapter_and_disabled_guard_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let trusted_sk = trusted_adapter_signing_key();
    let untrusted_sk = untrusted_adapter_signing_key();

    // 0. Serviço sem política (--expected-model-digest) configurada -> fail-closed.
    let unconfigured_svc = build_service_with_policy(&tmp.path().join("unconfigured.sqlite"), None);
    let valid_att_for_unconfigured = ModelAttestation {
        base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
        active_adapters: Vec::new(),
        memory_patch_guard_enabled: true,
    };
    let req_unconfigured = build_request_with_model_attestation(
        b"model-att-unconfigured-policy",
        1_000,
        1_010,
        Some(valid_att_for_unconfigured),
    );
    let err = unconfigured_svc
        .attest(&req_unconfigured)
        .expect_err("serviço sem expected-model-digest configurado deve falhar fechado");
    assert!(
        matches!(err, VerifierError::ModelAttestationRejected(_)),
        "esperado ModelAttestationRejected sem política, obtido: {err:?}"
    );

    let policy = ModelAttestationPolicy::from_expected_digest_hex(EXPECTED_BASE_MODEL_SHA256)
        .expect("política de modelo válida")
        .with_trusted_adapter_key(trusted_sk.verifying_key());
    let service = build_service_with_policy(&tmp.path().join("configured.sqlite"), Some(policy));

    // 1. ModelAttestation ausente (None) -> fail-closed.
    let missing_req =
        build_request_with_model_attestation(b"model-att-missing", 1_000, 1_010, None);
    let err = service
        .attest(&missing_req)
        .expect_err("ModelAttestation ausente deve falhar fechado");
    assert!(
        matches!(err, VerifierError::ModelAttestationRejected(_)),
        "esperado ModelAttestationRejected para ausência, obtido: {err:?}"
    );

    // 2. Divergência de base_model_sha256 frente ao digest esperado -> fail-closed.
    let divergent_req = build_request_with_model_attestation(
        b"model-att-divergent",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: TAMPERED_BASE_MODEL_SHA256.into(),
            active_adapters: Vec::new(),
            memory_patch_guard_enabled: true,
        }),
    );
    let err = service
        .attest(&divergent_req)
        .expect_err("divergência de base_model_sha256 deve falhar fechado");
    assert!(
        matches!(err, VerifierError::ModelAttestationRejected(_)),
        "esperado ModelAttestationRejected para digest divergente, obtido: {err:?}"
    );

    // 3a. Adaptador ativo sem assinatura Ed25519 válida (assinatura adulterada) -> fail-closed.
    let mut forged_adapter = SignedModelAdapter::sign(
        EXPECTED_BASE_MODEL_SHA256,
        "lora-abliteration-v1",
        ADAPTER_SHA256,
        &trusted_sk,
    )
    .expect("assinar adaptador base");
    forged_adapter.signature_hex = "00".repeat(64);
    let bad_sig_req = build_request_with_model_attestation(
        b"model-att-bad-adapter-sig",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
            active_adapters: vec![forged_adapter],
            memory_patch_guard_enabled: true,
        }),
    );
    let err = service
        .attest(&bad_sig_req)
        .expect_err("adaptador com assinatura Ed25519 inválida deve falhar fechado");
    assert!(
        matches!(err, VerifierError::ModelAttestationRejected(_)),
        "esperado ModelAttestationRejected para assinatura inválida, obtido: {err:?}"
    );

    // 3b. Adaptador ativo assinado por chave Ed25519 NÃO confiável -> fail-closed.
    let untrusted_adapter = SignedModelAdapter::sign(
        EXPECTED_BASE_MODEL_SHA256,
        "lora-rogue-v1",
        ADAPTER_SHA256,
        &untrusted_sk,
    )
    .expect("assinar adaptador com chave não confiável");
    let untrusted_req = build_request_with_model_attestation(
        b"model-att-untrusted-adapter-key",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
            active_adapters: vec![untrusted_adapter],
            memory_patch_guard_enabled: true,
        }),
    );
    let err = service
        .attest(&untrusted_req)
        .expect_err("adaptador assinado por chave não confiável deve falhar fechado");
    assert!(
        matches!(err, VerifierError::ModelAttestationRejected(_)),
        "esperado ModelAttestationRejected para chave não confiável, obtido: {err:?}"
    );

    // 3c. Adaptador assinado para outro modelo base (replay cross-model) -> fail-closed.
    let cross_model_adapter = SignedModelAdapter::sign(
        TAMPERED_BASE_MODEL_SHA256,
        "lora-cross-model",
        ADAPTER_SHA256,
        &trusted_sk,
    )
    .expect("assinar adaptador para outro modelo");
    let cross_model_req = build_request_with_model_attestation(
        b"model-att-cross-model-adapter",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
            active_adapters: vec![cross_model_adapter],
            memory_patch_guard_enabled: true,
        }),
    );
    let err = service
        .attest(&cross_model_req)
        .expect_err("adaptador assinado para outro modelo deve falhar fechado");
    assert!(
        matches!(err, VerifierError::ModelAttestationRejected(_)),
        "esperado ModelAttestationRejected para replay cross-model, obtido: {err:?}"
    );

    // 4. memory_patch_guard_enabled == false -> fail-closed.
    let disabled_guard_req = build_request_with_model_attestation(
        b"model-att-guard-disabled",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
            active_adapters: Vec::new(),
            memory_patch_guard_enabled: false,
        }),
    );
    let err = service
        .attest(&disabled_guard_req)
        .expect_err("memory_patch_guard_enabled == false deve falhar fechado");
    assert!(
        matches!(err, VerifierError::ModelAttestationRejected(_)),
        "esperado ModelAttestationRejected para guarda desabilitado, obtido: {err:?}"
    );

    // 5. Rejeição de ModelAttestation não deve poluir o diário de replay (INV-ARKHE-07):
    //    reenviar o mesmo req_id (`model-att-missing`) com ModelAttestation válido + adaptador
    //    assinado por chave confiável deve emitir atestação assinada.
    let valid_adapter = SignedModelAdapter::sign(
        EXPECTED_BASE_MODEL_SHA256,
        "lora-constitutional-safe-v1",
        ADAPTER_SHA256,
        &trusted_sk,
    )
    .expect("assinar adaptador confiável");
    let mut recovered_req = missing_req;
    recovered_req.model_attestation = Some(ModelAttestation {
        base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
        active_adapters: vec![valid_adapter],
        memory_patch_guard_enabled: true,
    });
    let attestation = service
        .attest(&recovered_req)
        .expect("requisição com ModelAttestation válido e adaptador assinado deve ser aceita");
    assert_eq!(attestation.payload.issued_at, 1_010);
}

#[tokio::test]
async fn ipc_and_cli_consumer_enforces_expected_model_digest_and_model_attestation_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let trusted_sk = trusted_adapter_signing_key();
    let untrusted_sk = untrusted_adapter_signing_key();

    // 0. Binário rejeita --expected-model-digest inválido (não-hex / nulo) no startup (fail-closed).
    let bin = env!("CARGO_BIN_EXE_arkhe-attestation-daemon");
    let mut bad_cli_child = Command::new(bin)
        .args([
            "--socket",
            tmp.path().join("bad_cli.sock").to_str().unwrap(),
            "--db-path",
            tmp.path().join("bad_cli.sqlite").to_str().unwrap(),
            "--key-path",
            tmp.path().join("bad_cli.key").to_str().unwrap(),
            "--expected-model-digest",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("executar binário com digest nulo");
    let mut bad_cli_status = None;
    for _ in 0..50 {
        if let Some(status) = bad_cli_child
            .try_wait()
            .expect("consultar status do binário")
        {
            bad_cli_status = Some(status);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let bad_cli_status = match bad_cli_status {
        Some(status) => status,
        None => {
            let _ = bad_cli_child.kill();
            let _ = bad_cli_child.wait();
            panic!(
                "--expected-model-digest nulo deveria encerrar o binário fail-closed no startup"
            );
        }
    };
    assert!(
        !bad_cli_status.success(),
        "--expected-model-digest nulo deve falhar fechado no startup"
    );

    // 1. Iniciar binário real com --expected-model-digest e --trusted-adapter-pubkey.
    let socket_path = tmp.path().join("model_att.sock");
    let db_path = tmp.path().join("model_att.sqlite");
    let key_path = tmp.path().join("model_att.key");
    let _daemon = DaemonGuard::spawn(
        &socket_path,
        &db_path,
        &key_path,
        EXPECTED_BASE_MODEL_SHA256,
        &trusted_sk.verifying_key(),
    );
    wait_for_socket(&socket_path).await;

    let send_attest = |req: AttestationRequest| {
        let sock = socket_path.clone();
        async move {
            let header = build_valid_third_party_header(&req);
            let policy_version_digest = req.policy.policy_digest;
            send_ipc_command(
                &sock,
                &AttestationIpcCommand::Attest {
                    request: Box::new(req),
                    third_party_header: Some(header),
                    policy_version_digest,
                },
            )
            .await
            .expect("resposta IPC estruturada")
        }
    };

    // Vetor A: divergência de base_model_sha256 -> fail-closed sem recibo.
    let resp_divergent = send_attest(build_request_with_model_attestation(
        b"ipc-model-divergent",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: TAMPERED_BASE_MODEL_SHA256.into(),
            active_adapters: Vec::new(),
            memory_patch_guard_enabled: true,
        }),
    ))
    .await;
    assert!(!resp_divergent.ok);
    assert!(resp_divergent.attestation.is_none());
    assert!(resp_divergent.persistence_proof.is_none());
    assert_eq!(
        resp_divergent.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );
    assert!(resp_divergent
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    // Vetor B: adaptador em active_adapters assinado por chave não confiável -> fail-closed sem recibo.
    let rogue_adapter = SignedModelAdapter::sign(
        EXPECTED_BASE_MODEL_SHA256,
        "lora-untrusted-ipc",
        ADAPTER_SHA256,
        &untrusted_sk,
    )
    .expect("assinar adaptador não confiável");
    let resp_untrusted = send_attest(build_request_with_model_attestation(
        b"ipc-model-untrusted-adapter",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
            active_adapters: vec![rogue_adapter],
            memory_patch_guard_enabled: true,
        }),
    ))
    .await;
    assert!(!resp_untrusted.ok);
    assert!(resp_untrusted.attestation.is_none());
    assert!(resp_untrusted.persistence_proof.is_none());
    assert_eq!(
        resp_untrusted.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );

    // Vetor C: memory_patch_guard_enabled == false -> fail-closed sem recibo.
    let resp_guard_off = send_attest(build_request_with_model_attestation(
        b"ipc-model-guard-off",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
            active_adapters: Vec::new(),
            memory_patch_guard_enabled: false,
        }),
    ))
    .await;
    assert!(!resp_guard_off.ok);
    assert!(resp_guard_off.attestation.is_none());
    assert!(resp_guard_off.persistence_proof.is_none());
    assert_eq!(
        resp_guard_off.error_code,
        Some(AttestationIpcErrorCode::ModelAttestationRejected)
    );

    // Vetor D (positivo): digest esperado + adaptador assinado por chave confiável + guard habilitado -> OK.
    let valid_adapter = SignedModelAdapter::sign(
        EXPECTED_BASE_MODEL_SHA256,
        "lora-verified-ipc",
        ADAPTER_SHA256,
        &trusted_sk,
    )
    .expect("assinar adaptador confiável");
    let resp_valid = send_attest(build_request_with_model_attestation(
        b"ipc-model-valid",
        1_000,
        1_010,
        Some(ModelAttestation {
            base_model_sha256: EXPECTED_BASE_MODEL_SHA256.into(),
            active_adapters: vec![valid_adapter],
            memory_patch_guard_enabled: true,
        }),
    ))
    .await;
    assert!(
        resp_valid.ok,
        "atestação com ModelAttestation íntegro deve ser aceita: {:?}",
        resp_valid.error
    );
    assert!(resp_valid.attestation.is_some());
    assert!(resp_valid.persistence_proof.is_some());
    assert!(resp_valid.error_code.is_none());
}
