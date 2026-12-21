//! Testes de consumidor/integração validando abortamento fail-closed na fronteira IPC
//! quando a persistência durável no ledger ou no MMR retorna erro de I/O.

use std::io::{Error as IoError, ErrorKind};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_persistence_and_shutdown,
    serve_unix_socket_with_shutdown, AttestationIdentity, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationLedger, AttestationPersistence,
    AttestationPersistenceError, AttestationRequest, AuthorIdentity, DurablePersistenceProof,
    IsolatedAttestationService, ModelAttestation, ModelAttestationPolicy, OcspFreshnessEnvelope,
    OcspRevocationStatus, PersistedFormalState, ThirdPartyAttestationHeader, DEFAULT_WINDOW_SECS,
};
use arkhe_core::{
    evidence::EvidenceEnvelope,
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{agi_gate::AgiGateBinding, AttestedAgiState, SignedConstitutionalAttestation};
use ed25519_dalek::SigningKey;
use tokio::sync::oneshot;

struct FailingLedgerPersistence {
    calls: AtomicUsize,
}

impl AttestationPersistence for FailingLedgerPersistence {
    fn persist_durable_attestation(
        &self,
        _attestation: &SignedConstitutionalAttestation,
        _policy_version_digest: Digest32,
    ) -> Result<DurablePersistenceProof, AttestationPersistenceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(AttestationPersistenceError::LedgerIo(IoError::new(
            ErrorKind::WriteZero,
            "erro de I/O simulado ao sincronizar WAL do ledger",
        )))
    }
}

struct FailingMmrPersistence {
    calls: AtomicUsize,
}

impl AttestationPersistence for FailingMmrPersistence {
    fn persist_durable_attestation(
        &self,
        _attestation: &SignedConstitutionalAttestation,
        _policy_version_digest: Digest32,
    ) -> Result<DurablePersistenceProof, AttestationPersistenceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(AttestationPersistenceError::MmrIo(IoError::new(
            ErrorKind::BrokenPipe,
            "erro de I/O simulado ao anexar folha no MMR",
        )))
    }
}

struct RecordingPersistence {
    recorded_ops: Mutex<Vec<String>>,
}

impl RecordingPersistence {
    fn new() -> Self {
        Self {
            recorded_ops: Mutex::new(Vec::new()),
        }
    }

    fn recorded(&self) -> Vec<String> {
        self.recorded_ops.lock().expect("lock").clone()
    }
}

impl AttestationPersistence for RecordingPersistence {
    fn persist_durable_attestation(
        &self,
        attestation: &SignedConstitutionalAttestation,
        policy_version_digest: Digest32,
    ) -> Result<DurablePersistenceProof, AttestationPersistenceError> {
        let op_hex = attestation.payload.operation_id.to_hex();
        let mut guard = self.recorded_ops.lock().expect("lock");
        let leaf_index = u64::try_from(guard.len()).unwrap_or(u64::MAX);
        guard.push(op_hex.clone());
        let root = Digest32::blake3(b"TEST:RECORDING-MMR-ROOT:v1\0", op_hex.as_bytes());
        Ok(DurablePersistenceProof {
            operation_id_hex: op_hex,
            mmr_root_hex: root.to_hex(),
            leaf_index,
            policy_version_digest,
        })
    }
}

const TEST_BASE_MODEL_SHA256: &str =
    "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90";

fn build_service(db_path: &Path) -> Arc<IsolatedAttestationService> {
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
            SigningKey::from_bytes(&[0x5Au8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        )
        .with_agi_gate(AgiGateBinding::embedded_wasm())
        .with_model_attestation_policy(
            ModelAttestationPolicy::from_expected_digest_hex(TEST_BASE_MODEL_SHA256)
                .expect("digest de modelo de teste válido"),
        ),
    )
}

fn build_valid_request(
    req_id: &[u8],
    claimed_created_at: i64,
    now_epoch: i64,
) -> AttestationRequest {
    let policy = PolicyBinding {
        policy_id: "ipc-fail-closed-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"IPC:POLICY", b"ipc-fail-closed-policy"),
    };
    let source = Digest32::blake3(b"IPC:SOURCE", req_id);
    let params = Digest32::blake3(b"IPC:PARAMS", req_id);
    let target = Digest32::blake3(b"IPC:TARGET", req_id);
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
        model_attestation: Some(ModelAttestation {
            base_model_sha256: TEST_BASE_MODEL_SHA256.into(),
            active_adapters: Vec::new(),
            memory_patch_guard_enabled: true,
        }),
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

#[tokio::test]
async fn ipc_aborts_fail_closed_on_ledger_io_error_without_emitting_receipt() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("ledger_io_fail.sqlite");
    let socket_path = tmp.path().join("ledger_io_fail.sock");
    let service = build_service(&db_path);
    let persistence = Arc::new(FailingLedgerPersistence {
        calls: AtomicUsize::new(0),
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let persist_srv: Arc<dyn AttestationPersistence> = persistence.clone();
    let server = tokio::spawn(async move {
        serve_unix_socket_with_persistence_and_shutdown(
            &sock_srv,
            svc_srv,
            persist_srv,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });
    wait_for_socket(&socket_path).await;

    let req = build_valid_request(b"req-ledger-io-fail-1", 1_000, 1_010);
    let header = build_valid_third_party_header(&req);
    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
            third_party_header: Some(header),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada em falha de I/O do ledger");

    assert!(!resp.ok, "erro de I/O no ledger deve abortar fail-closed");
    assert!(
        resp.attestation.is_none(),
        "recibo assinado jamais deve ser emitido em falha de I/O do ledger"
    );
    assert!(
        resp.persistence_proof.is_none(),
        "prova de persistência não deve ser emitida em falha de I/O do ledger"
    );
    assert!(resp.verifying_key_hex.is_none());
    assert_eq!(
        resp.error_code,
        Some(AttestationIpcErrorCode::LedgerPersistenceIo)
    );
    let err_msg = resp.error.as_deref().unwrap_or_default();
    assert!(
        err_msg.contains("FAIL_CLOSED"),
        "erro deve sinalizar FAIL_CLOSED, obtido: {err_msg}"
    );
    assert_eq!(
        persistence.calls.load(Ordering::SeqCst),
        1,
        "barreira de persistência durável deve ter sido invocada antes da emissão"
    );

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn ipc_aborts_fail_closed_on_mmr_io_error_without_emitting_receipt() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("mmr_io_fail.sqlite");
    let socket_path = tmp.path().join("mmr_io_fail.sock");
    let service = build_service(&db_path);
    let persistence = Arc::new(FailingMmrPersistence {
        calls: AtomicUsize::new(0),
    });

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let persist_srv: Arc<dyn AttestationPersistence> = persistence.clone();
    let server = tokio::spawn(async move {
        serve_unix_socket_with_persistence_and_shutdown(
            &sock_srv,
            svc_srv,
            persist_srv,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });
    wait_for_socket(&socket_path).await;

    let req = build_valid_request(b"req-mmr-io-fail-1", 1_000, 1_010);
    let header = build_valid_third_party_header(&req);
    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
            third_party_header: Some(header),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada em falha de I/O do MMR");

    assert!(!resp.ok, "erro de I/O no MMR deve abortar fail-closed");
    assert!(
        resp.attestation.is_none(),
        "recibo assinado jamais deve ser emitido em falha de I/O do MMR"
    );
    assert!(
        resp.persistence_proof.is_none(),
        "prova de persistência não deve ser emitida em falha de I/O do MMR"
    );
    assert!(resp.verifying_key_hex.is_none());
    assert_eq!(
        resp.error_code,
        Some(AttestationIpcErrorCode::MmrPersistenceIo)
    );
    let err_msg = resp.error.as_deref().unwrap_or_default();
    assert!(
        err_msg.contains("FAIL_CLOSED"),
        "erro deve sinalizar FAIL_CLOSED, obtido: {err_msg}"
    );
    assert_eq!(
        persistence.calls.load(Ordering::SeqCst),
        1,
        "barreira de persistência MMR deve ter sido invocada antes da emissão"
    );

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn ipc_emits_valid_receipt_only_after_durable_persistence_succeeds() {
    let tmp = tempfile::tempdir().expect("tempdir");

    // 1. Caminho saudável com barreira injetável verificando ordem e prova de persistência.
    let db_recorded = tmp.path().join("healthy_recorded.sqlite");
    let sock_recorded = tmp.path().join("healthy_recorded.sock");
    let service = build_service(&db_recorded);
    let recording = Arc::new(RecordingPersistence::new());

    let (tx1, rx1) = oneshot::channel::<()>();
    let sock_srv1 = sock_recorded.clone();
    let svc_srv1 = Arc::clone(&service);
    let persist_srv1: Arc<dyn AttestationPersistence> = recording.clone();
    let server1 = tokio::spawn(async move {
        serve_unix_socket_with_persistence_and_shutdown(
            &sock_srv1,
            svc_srv1,
            persist_srv1,
            async move {
                let _ = rx1.await;
            },
            Duration::from_secs(5),
        )
        .await
    });
    wait_for_socket(&sock_recorded).await;

    let req = build_valid_request(b"req-healthy-recorded-1", 1_000, 1_010);
    let expected_op = req.intent.operation_id().to_hex();
    let header = build_valid_third_party_header(&req);
    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &sock_recorded,
        &AttestationIpcCommand::Attest {
            request: Box::new(req.clone()),
            third_party_header: Some(header),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC no caminho saudável");

    assert!(
        resp.ok,
        "caminho saudável deve emitir recibo: {:?}",
        resp.error
    );
    assert!(resp.error.is_none());
    assert!(resp.error_code.is_none());
    let attestation = resp
        .attestation
        .expect("recibo assinado deve estar presente no caminho saudável");
    attestation
        .verify(
            &service.verifying_key(),
            &req.intent,
            &req.worker,
            &req.policy,
            1_015,
            DEFAULT_WINDOW_SECS,
        )
        .expect("assinatura Ed25519 e vínculos do recibo devem ser válidos");
    let proof = resp
        .persistence_proof
        .expect("prova de persistência durável deve acompanhar o recibo");
    assert_eq!(proof.operation_id_hex, expected_op);
    assert_eq!(proof.leaf_index, 0);
    assert!(!proof.mmr_root_hex.is_empty());
    assert_eq!(
        recording.recorded(),
        vec![expected_op],
        "persistência durável deve ter sido confirmada antes da emissão do recibo"
    );

    let _ = tx1.send(());
    server1
        .await
        .expect("join server1")
        .expect("clean shutdown");

    // 2. Caminho saudável com barreira padrão LedgerMmrPersistence via serve_unix_socket_with_shutdown.
    let db_default = tmp.path().join("healthy_default.sqlite");
    let sock_default = tmp.path().join("healthy_default.sock");
    let service_default = build_service(&db_default);

    let (tx2, rx2) = oneshot::channel::<()>();
    let sock_srv2 = sock_default.clone();
    let svc_srv2 = Arc::clone(&service_default);
    let server2 = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv2,
            svc_srv2,
            async move {
                let _ = rx2.await;
            },
            Duration::from_secs(5),
        )
        .await
    });
    wait_for_socket(&sock_default).await;

    let req_a = build_valid_request(b"req-healthy-default-a", 1_000, 1_010);
    let header_a = build_valid_third_party_header(&req_a);
    let policy_version_digest_a = req_a.policy.policy_digest;
    let resp_a = send_ipc_command(
        &sock_default,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_a.clone()),
            third_party_header: Some(header_a),
            policy_version_digest: policy_version_digest_a,
        },
    )
    .await
    .expect("resposta IPC padrão A");
    assert!(resp_a.ok, "erro inesperado: {:?}", resp_a.error);
    let att_a = resp_a.attestation.expect("recibo A");
    att_a
        .verify(
            &service_default.verifying_key(),
            &req_a.intent,
            &req_a.worker,
            &req_a.policy,
            1_015,
            DEFAULT_WINDOW_SECS,
        )
        .expect("assinatura A válida");
    let proof_a = resp_a.persistence_proof.expect("prova MMR A");
    assert_eq!(proof_a.leaf_index, 0);

    let req_b = build_valid_request(b"req-healthy-default-b", 1_020, 1_030);
    let header_b = build_valid_third_party_header(&req_b);
    let policy_version_digest_b = req_b.policy.policy_digest;
    let resp_b = send_ipc_command(
        &sock_default,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_b.clone()),
            third_party_header: Some(header_b),
            policy_version_digest: policy_version_digest_b,
        },
    )
    .await
    .expect("resposta IPC padrão B");
    assert!(resp_b.ok, "erro inesperado: {:?}", resp_b.error);
    let att_b = resp_b.attestation.expect("recibo B");
    att_b
        .verify(
            &service_default.verifying_key(),
            &req_b.intent,
            &req_b.worker,
            &req_b.policy,
            1_035,
            DEFAULT_WINDOW_SECS,
        )
        .expect("assinatura B válida");
    let proof_b = resp_b.persistence_proof.expect("prova MMR B");
    assert_eq!(proof_b.leaf_index, 1);
    assert_ne!(
        proof_a.mmr_root_hex, proof_b.mmr_root_hex,
        "raiz MMR deve avançar a cada recibo duravelmente persistido"
    );

    let _ = tx2.send(());
    server2
        .await
        .expect("join server2")
        .expect("clean shutdown");
}

#[tokio::test]
async fn ipc_aborts_fail_closed_when_sqlite_ledger_write_fails() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("locked_ledger.sqlite");
    let socket_path = tmp.path().join("locked_ledger.sock");
    let service = build_service(&db_path);

    // Mantém transação EXCLUSIVE aberta em outra conexão SQLite para forçar falha real de escrita
    // (SQLITE_BUSY) no commit atômico do razão durável.
    let blocker = rusqlite::Connection::open(&db_path).expect("abrir conexão bloqueadora");
    blocker
        .execute_batch("BEGIN EXCLUSIVE;")
        .expect("adquirir lock EXCLUSIVE no SQLite");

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

    let req = build_valid_request(b"req-sqlite-locked-1", 1_000, 1_010);
    let header = build_valid_third_party_header(&req);
    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
            third_party_header: Some(header),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada em falha de escrita SQLite");

    let _ = blocker.execute_batch("ROLLBACK;");
    drop(blocker);

    assert!(
        !resp.ok,
        "falha de escrita no SQLite deve abortar fail-closed"
    );
    assert!(
        resp.attestation.is_none(),
        "recibo não deve ser emitido quando commit SQLite falha"
    );
    assert!(resp.persistence_proof.is_none());
    assert_eq!(
        resp.error_code,
        Some(AttestationIpcErrorCode::LedgerPersistenceIo)
    );
    assert!(resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}
