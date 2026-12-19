//! Testes de consumidor/integração na fronteira IPC validando a separação
//! criptográfica de chaves autor/replicador e a declaração fail-closed de COI
//! em [`IsolatedAttestationService`] e `ipc.rs`.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_persistence_and_shutdown,
    serve_unix_socket_with_shutdown, AttestationIdentity, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationIpcResponse, AttestationLedger, AttestationPersistence,
    AttestationPersistenceError, AttestationRequest, CoiDeclaration, DurablePersistenceProof,
    IsolatedAttestationService, OcspFreshnessEnvelope, OcspRevocationStatus, PersistedFormalState,
    DEFAULT_WINDOW_SECS,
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

    fn count(&self) -> usize {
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
        let root = Digest32::blake3(b"TEST:COI-MMR-ROOT:v1\0", op_hex.as_bytes());
        Ok(DurablePersistenceProof {
            operation_id_hex: op_hex,
            mmr_root_hex: root.to_hex(),
            leaf_index,
            policy_version_digest,
        })
    }
}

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
            SigningKey::from_bytes(&[0x42u8; 32]),
            ledger,
            DEFAULT_WINDOW_SECS,
        )
        .with_agi_gate(AgiGateBinding::embedded_wasm()),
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
        policy_digest: Digest32::blake3(b"COI:POLICY", b"ipc-third-party-coi-policy"),
    };
    let source = Digest32::blake3(b"COI:SOURCE", req_id);
    let params = Digest32::blake3(b"COI:PARAMS", req_id);
    let target = Digest32::blake3(b"COI:TARGET", req_id);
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
    }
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

    let author_key = key_hex_from_seed(0x11);
    // Mesmo material de chave em maiúsculas com espaços para garantir normalização criptográfica.
    let same_key_upper = format!("  {}  ", author_key.to_uppercase());
    let req = build_request(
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

    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
            policy_version_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada ao rejeitar mesma chave autor/replicador");

    assert!(
        !resp.ok,
        "atestação de replicação com mesma chave de autor e replicador deve falhar fechada"
    );
    assert!(
        resp.attestation.is_none(),
        "recibo assinado jamais deve ser emitido quando autor == replicador"
    );
    assert!(resp.persistence_proof.is_none());
    assert!(resp.verifying_key_hex.is_none());
    assert_eq!(resp.error_code, Some(AttestationIpcErrorCode::CoiViolation));
    let err_msg = resp.error.as_deref().unwrap_or_default();
    assert!(
        err_msg.contains("FAIL_CLOSED") && err_msg.contains(&author_key),
        "erro deve reportar FAIL_CLOSED e a chave coincidente, obtido: {err_msg}"
    );
    assert_eq!(
        persistence.count(),
        0,
        "barreira de persistência não deve ser acionada quando COI falha"
    );

    // Garantir que a rejeição não consumiu o diário de replay para a mesma operação ao reenviar com chave distinta.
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
    let retry_policy_version_digest = valid_retry.policy.policy_digest;
    let retry_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(valid_retry),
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
    assert_eq!(persistence.count(), 1);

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

    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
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
    assert_eq!(persistence.count(), 0);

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

    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req),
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
        let policy_version_digest = req.policy.policy_digest;
        let resp = send_ipc_command(
            &socket_path,
            &AttestationIpcCommand::Attest {
                request: Box::new(req),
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
    let policy_version_digest = req.policy.policy_digest;
    let mut cmd_json = serde_json::to_value(AttestationIpcCommand::Attest {
        request: Box::new(req),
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
async fn accepts_replication_attestation_with_distinct_keys_and_clean_coi_declaration() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("coi_valid.sqlite");
    let socket_path = tmp.path().join("coi_valid.sock");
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
        b"req-coi-valid-1",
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

    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req.clone()),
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
