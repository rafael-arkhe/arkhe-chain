//! Testes de consumidor/integração validando `ThirdPartyAttestationHeader` e declaração
//! assinada de ausência de conflito de interesse (COI) na fronteira IPC.
//!
//! Garante modo estritamente fail-closed (`AttestationIpcErrorCode::ConflictOfInterestRejected`)
//! antes da persistência ou emissão de recibo quando:
//! 1. `author_pubkey == replicator_pubkey` (mesma chave, inclusive com caixa hexadecimal distinta).
//! 2. `ThirdPartyAttestationHeader` ou `SignedCoiDeclaration` está ausente.
//! 3. A assinatura Ed25519 da declaração de COI é inválida, produzida por outra chave ou adulterada.
//! 4. Controle positivo: identidades distintas e declaração de COI validamente assinada emitem recibo.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_persistence_and_shutdown, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationLedger, AttestationPersistence,
    AttestationPersistenceError, AttestationRequest, AuthorIdentity, DurablePersistenceProof,
    IndependentReplicatorIdentity, IsolatedAttestationService, OcspFreshnessEnvelope,
    OcspRevocationStatus, PersistedFormalState, SignedCoiDeclaration, ThirdPartyAttestationHeader,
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
use ed25519_dalek::{Signer, SigningKey};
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
        .with_agi_gate(AgiGateBinding::embedded_wasm()),
    )
}

fn build_valid_request(
    req_id: &[u8],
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

    let req = build_valid_request(b"req-coi-same-key-1", 1_000, 1_010);
    let op_id = req.intent.operation_id();

    // Mesmo par de chaves Ed25519 usado tanto para AuthorIdentity quanto para IndependentReplicatorIdentity,
    // mesmo com uma assinatura matematicamente válida sobre a declaração de COI.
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

    let policy_version_digest = req.policy.policy_digest;
    let resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req.clone()),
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
            request: Box::new(req),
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
    let db_path = tmp.path().join("coi_valid.sqlite");
    let socket_path = tmp.path().join("coi_valid.sock");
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
