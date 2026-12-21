//! Testes de consumidor/integração validando a separação criptográfica de chaves
//! autor/replicador e declarações fail-closed de conflito de interesse (COI) tanto
//! na fronteira IPC (`ThirdPartyAttestationHeader` -> `ConflictOfInterestRejected`)
//! quanto em [`IsolatedAttestationService`] (`AttestationIdentity` / `CoiDeclaration`
//! -> `CoiViolation`).

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_persistence_and_shutdown,
    serve_unix_socket_with_shutdown, AttestationIdentity, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationIpcResponse, AttestationLedger, AttestationPersistence,
    AttestationPersistenceError, AttestationRequest, AuthorIdentity, CoiDeclaration,
    DurablePersistenceProof, IndependentReplicatorIdentity, IsolatedAttestationService,
    ModelAttestation, ModelAttestationPolicy, OcspFreshnessEnvelope, OcspRevocationStatus,
    PersistedFormalState, SignedCoiDeclaration, ThirdPartyAttestationHeader, DEFAULT_WINDOW_SECS,
};
use arkhe_core::{
    evidence::EvidenceEnvelope,
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{agi_gate::AgiGateBinding, AttestedAgiState, SignedConstitutionalAttestation};
use ed25519_dalek::{Signer, SigningKey};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

struct CountingPersistence {
    calls: AtomicUsize,
}

impl CountingPersistence {
    fn new() -> Self {
        Self {
            calls: AtomicUsize::new(0),
        }
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl AttestationPersistence for CountingPersistence {
    fn persist_durable_attestation(
        &self,
        attestation: &SignedConstitutionalAttestation,
        policy_version_digest: Digest32,
    ) -> Result<DurablePersistenceProof, AttestationPersistenceError> {
        let leaf_index = u64::try_from(self.calls.fetch_add(1, Ordering::SeqCst)).unwrap_or(0);
        let op_hex = attestation.payload.operation_id.to_hex();
        let root = Digest32::blake3(b"TEST:COI-PERSIST-ROOT:v1\0", op_hex.as_bytes());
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
            SigningKey::from_bytes(&[0x5Bu8; 32]),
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

fn key_hex_from_seed(seed: u8) -> String {
    let sk = SigningKey::from_bytes(&[seed; 32]);
    hex::encode(sk.verifying_key().to_bytes())
}

fn build_request(
    req_id: &[u8],
    identity: AttestationIdentity,
    claimed_created_at: i64,
    now_epoch: i64,
) -> AttestationRequest {
    let policy = PolicyBinding {
        policy_id: "ipc-third-party-coi-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"IPC:COI:POLICY", b"ipc-third-party-coi-policy"),
    };
    let source = Digest32::blake3(b"IPC:COI:SOURCE", req_id);
    let params = Digest32::blake3(b"IPC:COI:PARAMS", req_id);
    let target = Digest32::blake3(b"IPC:COI:TARGET", req_id);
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
        requested_by: "independent-replicator".into(),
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
        identity,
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

fn build_valid_request(
    req_id: &[u8],
    claimed_created_at: i64,
    now_epoch: i64,
) -> AttestationRequest {
    build_request(
        req_id,
        AttestationIdentity::Internal,
        claimed_created_at,
        now_epoch,
    )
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
async fn rejects_replication_attestation_with_same_author_key() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_same_key.sqlite");
    let socket_path = tmp.path().join("coi_same_key.sock");
    let service = build_service(&db_path);
    let persistence = Arc::new(CountingPersistence::new());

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

    // 1. Mesmo par de chaves Ed25519 no ThirdPartyAttestationHeader (fronteira IPC).
    let req_header_coi = build_valid_request(b"req-coi-same-key-1", 1_000, 1_010);
    let op_id = req_header_coi.intent.operation_id();
    let shared_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let author = AuthorIdentity::from_verifying_key("author-alice", &shared_sk.verifying_key());
    let mut header_same_key = ThirdPartyAttestationHeader::sign_coi(
        author,
        "replicator-masquerade",
        &shared_sk,
        op_id,
        "Declaro ausência de conflito de interesse.",
        1_010,
    )
    .expect("assinar cabeçalho com mesma chave");

    let policy_version_digest = req_header_coi.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_header_coi.clone()),
            third_party_header: Some(header_same_key.clone()),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada em COI por chave coincidente");

    assert!(
        !resp.ok,
        "atestação com author_pubkey == replicator_pubkey deve ser rejeitada fail-closed"
    );
    assert_eq!(
        resp.error_code,
        Some(AttestationIpcErrorCode::ConflictOfInterestRejected)
    );
    assert!(resp.attestation.is_none());
    assert!(resp.persistence_proof.is_none());
    assert!(resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));
    assert_eq!(
        persistence.call_count(),
        0,
        "persistência jamais deve ser invocada quando COI é rejeitado"
    );
    assert!(
        !service
            .ledger()
            .has_replayed(op_id)
            .expect("consultar replay journal"),
        "rejeição de COI na fronteira IPC não pode mutar o ledger SQLite"
    );

    // Tentativa de evasão mudando caixa hexadecimal (uppercase) também deve ser rejeitada.
    header_same_key.replicator.replicator_pubkey_hex = header_same_key
        .replicator
        .replicator_pubkey_hex
        .to_uppercase();
    let resp_upper = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_header_coi),
            third_party_header: Some(header_same_key),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada em COI com hex maiúsculo");

    assert!(!resp_upper.ok);
    assert_eq!(
        resp_upper.error_code,
        Some(AttestationIpcErrorCode::ConflictOfInterestRejected)
    );
    assert!(resp_upper.attestation.is_none());
    assert_eq!(persistence.call_count(), 0);

    // 2. Mesmo material de chave em AttestationIdentity::ThirdPartyReplication (camada verifier.rs).
    let author_key = key_hex_from_seed(0x11);
    let same_key_upper = format!("  {}  ", author_key.to_uppercase());
    let req_verifier_coi = build_request(
        b"req-coi-same-key-1",
        AttestationIdentity::ThirdPartyReplication {
            author_key_hex: author_key.clone(),
            replicator_key_hex: same_key_upper,
            coi: CoiDeclaration {
                has_conflict: false,
                statement: "Sem conflito de interesse financeiro ou organizacional.".into(),
            },
        },
        1_000,
        1_010,
    );
    let valid_header = build_valid_third_party_header(&req_verifier_coi);
    let resp_verifier = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_verifier_coi),
            third_party_header: Some(valid_header),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada ao rejeitar mesma chave autor/replicador no verificador");

    assert!(
        !resp_verifier.ok,
        "atestação de replicação com mesma chave de autor e replicador deve falhar fechada"
    );
    assert!(
        resp_verifier.attestation.is_none(),
        "recibo assinado jamais deve ser emitido quando autor == replicador"
    );
    assert!(resp_verifier.persistence_proof.is_none());
    assert!(resp_verifier.verifying_key_hex.is_none());
    assert_eq!(
        resp_verifier.error_code,
        Some(AttestationIpcErrorCode::CoiViolation)
    );
    let err_msg = resp_verifier.error.as_deref().unwrap_or_default();
    assert!(
        err_msg.contains("FAIL_CLOSED") && err_msg.contains(&author_key),
        "erro deve reportar FAIL_CLOSED e a chave coincidente, obtido: {err_msg}"
    );
    assert_eq!(
        persistence.call_count(),
        0,
        "barreira de persistência não deve ser acionada quando COI falha"
    );

    // 3. Garantir que nenhuma rejeição consumiu o diário de replay para a mesma operação ao reenviar com chaves distintas.
    let distinct_replicator_key = key_hex_from_seed(0x22);
    let valid_retry = build_request(
        b"req-coi-same-key-1",
        AttestationIdentity::ThirdPartyReplication {
            author_key_hex: author_key,
            replicator_key_hex: distinct_replicator_key,
            coi: CoiDeclaration {
                has_conflict: false,
                statement: "Replicador independente sem conflito de interesse.".into(),
            },
        },
        1_000,
        1_010,
    );
    let retry_header = build_valid_third_party_header(&valid_retry);
    let retry_policy_version_digest = valid_retry.policy.policy_digest;
    let retry_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(valid_retry),
            third_party_header: Some(retry_header),
            policy_version_digest: retry_policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC na tentativa válida com chave distinta");
    assert!(
        retry_resp.ok,
        "requisição válida com chaves distintas deve ser aceita após rejeição anterior: {:?}",
        retry_resp.error
    );
    assert_eq!(persistence.call_count(), 1);

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn rejects_replication_attestation_when_coi_conflict_is_declared() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_conflict.sqlite");
    let socket_path = tmp.path().join("coi_conflict.sock");
    let service = build_service(&db_path);
    let persistence = Arc::new(CountingPersistence::new());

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

    let req = build_request(
        b"req-coi-declared-conflict",
        AttestationIdentity::ThirdPartyReplication {
            author_key_hex: key_hex_from_seed(0x31),
            replicator_key_hex: key_hex_from_seed(0x32),
            coi: CoiDeclaration {
                has_conflict: true,
                statement: "Participação societária compartilhada com o autor.".into(),
            },
        },
        1_000,
        1_010,
    );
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
    .expect("resposta IPC estruturada em conflito de interesse declarado");

    assert!(!resp.ok);
    assert!(resp.attestation.is_none());
    assert!(resp.persistence_proof.is_none());
    assert_eq!(resp.error_code, Some(AttestationIpcErrorCode::CoiViolation));
    assert!(resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));
    assert_eq!(persistence.call_count(), 0);

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn rejects_replication_attestation_with_empty_coi_statement() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_empty_stmt.sqlite");
    let socket_path = tmp.path().join("coi_empty_stmt.sock");
    let service = build_service(&db_path);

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

    let req = build_request(
        b"req-coi-empty-statement",
        AttestationIdentity::ThirdPartyReplication {
            author_key_hex: key_hex_from_seed(0x41),
            replicator_key_hex: key_hex_from_seed(0x42),
            coi: CoiDeclaration {
                has_conflict: false,
                statement: "   \t\n  ".into(),
            },
        },
        1_000,
        1_010,
    );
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
    .expect("resposta IPC em declaração de COI vazia");

    assert!(!resp.ok);
    assert!(resp.attestation.is_none());
    assert_eq!(resp.error_code, Some(AttestationIpcErrorCode::CoiViolation));
    assert!(resp
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn rejects_replication_attestation_with_malformed_keys() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_bad_keys.sqlite");
    let socket_path = tmp.path().join("coi_bad_keys.sock");
    let service = build_service(&db_path);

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

    let valid_key = key_hex_from_seed(0x51);
    let cases = [
        ("", valid_key.as_str()),
        ("zzzz-not-hex", valid_key.as_str()),
        ("deadbeef", valid_key.as_str()),
        (valid_key.as_str(), ""),
        (valid_key.as_str(), "001122"),
    ];

    for (idx, (author_k, replicator_k)) in cases.iter().enumerate() {
        let req_id = format!("req-coi-bad-key-{idx}");
        let req = build_request(
            req_id.as_bytes(),
            AttestationIdentity::ThirdPartyReplication {
                author_key_hex: (*author_k).into(),
                replicator_key_hex: (*replicator_k).into(),
                coi: CoiDeclaration {
                    has_conflict: false,
                    statement: "Sem conflito de interesse.".into(),
                },
            },
            1_000,
            1_010,
        );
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
        .expect("resposta IPC para chave malformada");
        assert!(!resp.ok, "caso {idx} deve falhar fechado");
        assert!(resp.attestation.is_none());
        assert_eq!(resp.error_code, Some(AttestationIpcErrorCode::CoiViolation));
    }

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn rejects_ipc_payload_missing_identity_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_missing_identity.sqlite");
    let socket_path = tmp.path().join("coi_missing_identity.sock");
    let service = build_service(&db_path);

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

    // Monta JSON válido e remove o campo `identity` para provar rejeição fail-closed na fronteira IPC.
    let req = build_request(
        b"req-missing-identity",
        AttestationIdentity::Internal,
        1_000,
        1_010,
    );
    let header = build_valid_third_party_header(&req);
    let policy_version_digest = req.policy.policy_digest;
    let mut cmd_json = serde_json::to_value(AttestationIpcCommand::Attest {
        request: Box::new(req),
        third_party_header: Some(header),
        policy_version_digest,
    })
    .expect("serializar comando");
    cmd_json
        .get_mut("request")
        .and_then(|v| v.as_object_mut())
        .expect("objeto request")
        .remove("identity");

    let mut stream = UnixStream::connect(&socket_path)
        .await
        .expect("conectar socket IPC");
    let mut raw = serde_json::to_vec(&cmd_json).expect("serializar json sem identity");
    raw.push(b'\n');
    stream.write_all(&raw).await.expect("enviar payload bruto");
    stream.shutdown().await.expect("encerrar escrita");

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).await.expect("ler resposta IPC");
    let resp: AttestationIpcResponse =
        serde_json::from_str(line.trim()).expect("desserializar resposta IPC");

    assert!(!resp.ok);
    assert!(resp.attestation.is_none());
    assert_eq!(
        resp.error_code,
        Some(AttestationIpcErrorCode::InvalidCommand)
    );

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn rejects_replication_attestation_with_missing_header_or_coi_declaration() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_missing.sqlite");
    let socket_path = tmp.path().join("coi_missing.sock");
    let service = build_service(&db_path);
    let persistence = Arc::new(CountingPersistence::new());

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

    let req = build_valid_request(b"req-coi-missing-1", 1_000, 1_010);
    let policy_version_digest = req.policy.policy_digest;

    // 1. Cabeçalho ThirdPartyAttestationHeader completamente ausente.
    let resp_no_header = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req.clone()),
            third_party_header: None,
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC sem cabeçalho");

    assert!(!resp_no_header.ok);
    assert_eq!(
        resp_no_header.error_code,
        Some(AttestationIpcErrorCode::ConflictOfInterestRejected)
    );
    assert!(resp_no_header.attestation.is_none());
    assert!(resp_no_header.persistence_proof.is_none());
    assert_eq!(persistence.call_count(), 0);

    // 2. Cabeçalho presente com chaves distintas, mas sem declaração assinada de COI.
    let author_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let replicator_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let header_without_coi = ThirdPartyAttestationHeader {
        author: AuthorIdentity::from_verifying_key("author-alice", &author_sk.verifying_key()),
        replicator: IndependentReplicatorIdentity::from_verifying_key(
            "replicator-bob",
            &replicator_sk.verifying_key(),
        ),
        coi_declaration: None,
    };

    let resp_no_coi = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
            third_party_header: Some(header_without_coi),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC sem declaração de COI");

    assert!(!resp_no_coi.ok);
    assert_eq!(
        resp_no_coi.error_code,
        Some(AttestationIpcErrorCode::ConflictOfInterestRejected)
    );
    assert!(resp_no_coi.attestation.is_none());
    assert!(resp_no_coi.persistence_proof.is_none());
    assert_eq!(persistence.call_count(), 0);

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn rejects_replication_attestation_with_invalid_coi_signature() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_bad_sig.sqlite");
    let socket_path = tmp.path().join("coi_bad_sig.sock");
    let service = build_service(&db_path);
    let persistence = Arc::new(CountingPersistence::new());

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

    let req = build_valid_request(b"req-coi-bad-sig-1", 1_000, 1_010);
    let op_id = req.intent.operation_id();
    let policy_version_digest = req.policy.policy_digest;

    let author_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let replicator_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let author = AuthorIdentity::from_verifying_key("author-alice", &author_sk.verifying_key());
    let replicator = IndependentReplicatorIdentity::from_verifying_key(
        "replicator-bob",
        &replicator_sk.verifying_key(),
    );

    // 1. Assinatura gerada pela chave do AUTOR em vez da chave do REPLICADOR.
    let statement = "Declaro ausência de conflito de interesse com o autor original.";
    let digest = ThirdPartyAttestationHeader::coi_signing_digest(
        &author,
        &replicator,
        op_id,
        statement,
        1_010,
    )
    .expect("calcular resumo COI");
    let wrong_signer_sig = author_sk.sign(&digest.0);
    let header_wrong_signer = ThirdPartyAttestationHeader {
        author: author.clone(),
        replicator: replicator.clone(),
        coi_declaration: Some(SignedCoiDeclaration {
            statement: statement.into(),
            declared_at_epoch: 1_010,
            signature_hex: hex::encode(wrong_signer_sig.to_bytes()),
        }),
    };

    let resp_wrong_signer = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req.clone()),
            third_party_header: Some(header_wrong_signer),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC com signatário incorreto");
    assert!(!resp_wrong_signer.ok);
    assert_eq!(
        resp_wrong_signer.error_code,
        Some(AttestationIpcErrorCode::ConflictOfInterestRejected)
    );
    assert!(resp_wrong_signer.attestation.is_none());
    assert_eq!(persistence.call_count(), 0);

    // 2. Declaração adulterada após assinatura válida do replicador.
    let mut header_tampered = ThirdPartyAttestationHeader::sign_coi(
        author,
        "replicator-bob",
        &replicator_sk,
        op_id,
        statement,
        1_010,
    )
    .expect("assinar COI válido");
    header_tampered
        .coi_declaration
        .as_mut()
        .expect("coi_declaration")
        .statement = "Texto adulterado após assinatura.".into();

    let resp_tampered = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req.clone()),
            third_party_header: Some(header_tampered),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC com declaração adulterada");
    assert!(!resp_tampered.ok);
    assert_eq!(
        resp_tampered.error_code,
        Some(AttestationIpcErrorCode::ConflictOfInterestRejected)
    );
    assert!(resp_tampered.attestation.is_none());
    assert_eq!(persistence.call_count(), 0);

    // 3. Assinatura hex corrompida/truncada.
    let header_corrupt = ThirdPartyAttestationHeader {
        author: AuthorIdentity::from_verifying_key("author-alice", &author_sk.verifying_key()),
        replicator,
        coi_declaration: Some(SignedCoiDeclaration {
            statement: statement.into(),
            declared_at_epoch: 1_010,
            signature_hex: "deadbeef".into(),
        }),
    };
    let resp_corrupt = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
            third_party_header: Some(header_corrupt),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC com assinatura corrompida");
    assert!(!resp_corrupt.ok);
    assert_eq!(
        resp_corrupt.error_code,
        Some(AttestationIpcErrorCode::ConflictOfInterestRejected)
    );
    assert!(resp_corrupt.attestation.is_none());
    assert_eq!(persistence.call_count(), 0);

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn accepts_replication_attestation_with_distinct_identities_and_valid_signed_coi() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_valid_signed.sqlite");
    let socket_path = tmp.path().join("coi_valid_signed.sock");
    let service = build_service(&db_path);
    let persistence = Arc::new(CountingPersistence::new());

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

    let req = build_valid_request(b"req-coi-valid-1", 1_000, 1_010);
    let author_sk = SigningKey::from_bytes(&[0x11u8; 32]);
    let replicator_sk = SigningKey::from_bytes(&[0x22u8; 32]);
    let author = AuthorIdentity::from_verifying_key("author-alice", &author_sk.verifying_key());
    let header = ThirdPartyAttestationHeader::sign_coi(
        author,
        "replicator-bob",
        &replicator_sk,
        req.intent.operation_id(),
        "Declaro ausência de conflito de interesse com o autor original na replicação independente.",
        1_010,
    )
    .expect("assinar cabeçalho de terceiros válido");

    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req.clone()),
            third_party_header: Some(header),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC no caminho válido com COI");

    assert!(resp.ok, "erro inesperado: {:?}", resp.error);
    assert!(resp.error.is_none());
    assert!(resp.error_code.is_none());
    let attestation = resp
        .attestation
        .expect("recibo assinado deve ser emitido quando COI é válido");
    attestation
        .verify(
            &service.verifying_key(),
            &req.intent,
            &req.worker,
            &req.policy,
            1_015,
            DEFAULT_WINDOW_SECS,
        )
        .expect("assinatura Ed25519 do recibo deve ser válida");
    assert!(resp.persistence_proof.is_some());
    assert_eq!(persistence.call_count(), 1);

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn accepts_replication_attestation_with_distinct_keys_and_clean_coi_declaration() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_valid_verifier.sqlite");
    let socket_path = tmp.path().join("coi_valid_verifier.sock");
    let service = build_service(&db_path);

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

    let req = build_request(
        b"req-coi-valid-2",
        AttestationIdentity::ThirdPartyReplication {
            author_key_hex: key_hex_from_seed(0x61),
            replicator_key_hex: key_hex_from_seed(0x62),
            coi: CoiDeclaration {
                has_conflict: false,
                statement:
                    "Laboratório independente sem vínculo financeiro ou operacional com o autor."
                        .into(),
            },
        },
        1_000,
        1_010,
    );
    let header = build_valid_third_party_header(&req);
    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req.clone()),
            third_party_header: Some(header),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC para replicação válida");

    assert!(
        resp.ok,
        "replicação válida com chaves distintas e COI limpo deve ser aprovada: {:?}",
        resp.error
    );
    assert!(resp.error.is_none());
    assert!(resp.error_code.is_none());
    let attestation = resp.attestation.expect("recibo assinado presente");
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
    let proof = resp.persistence_proof.expect("prova de persistência");
    assert_eq!(proof.leaf_index, 0);
    assert!(!proof.mmr_root_hex.is_empty());

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}
