//! Testes de integração consumidores validando o envelope de frescor e revogação
//! OCSP/C2PA em modo fail-closed em `IsolatedAttestationService::attest` e na
//! fronteira IPC do `arkhe-attestation-daemon`.
//!
//! Todos os cenários negativos usam requisições constitucionalmente válidas em todos
//! os demais aspectos, garantindo que qualquer remoção da checagem de frescor OCSP/C2PA
//! faça esta suíte falhar imediatamente.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_shutdown, AttestationIdentity, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationLedger, AttestationRequest, AuthorIdentity,
    IsolatedAttestationService, ModelAttestation, ModelAttestationPolicy, OcspFreshnessEnvelope,
    OcspRevocationStatus, PersistedFormalState, ThirdPartyAttestationHeader, VerifierError,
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
use ed25519_dalek::SigningKey;
use tokio::sync::oneshot;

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
            SigningKey::from_bytes(&[0x42u8; 32]),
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

fn build_request_with_ocsp(
    req_id: &[u8],
    claimed_created_at: i64,
    now_epoch: i64,
    ocsp_freshness_envelope: Option<OcspFreshnessEnvelope>,
) -> AttestationRequest {
    let policy = PolicyBinding {
        policy_id: "ocsp-freshness-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"OCSP:POLICY", b"ocsp-freshness-policy"),
    };
    let source = Digest32::blake3(b"OCSP:SOURCE", req_id);
    let params = Digest32::blake3(b"OCSP:PARAMS", req_id);
    let target = Digest32::blake3(b"OCSP:TARGET", req_id);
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
        ocsp_freshness_envelope,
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

#[test]
fn attest_rejects_missing_revoked_unknown_expired_future_and_stale_ocsp_envelopes_fail_closed() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let service = build_service(&tmp.path().join("ocsp_direct.sqlite"));

    // 1. Envelope OCSP/C2PA ausente -> fail-closed.
    let missing_req = build_request_with_ocsp(b"ocsp-missing-1", 1_000, 1_010, None);
    let err = service
        .attest(&missing_req)
        .expect_err("envelope OCSP/C2PA ausente deve falhar fechado");
    assert!(
        matches!(err, VerifierError::StaleOrMissingRevocationEnvelope(_)),
        "esperado StaleOrMissingRevocationEnvelope, obtido: {err:?}"
    );

    // 2. Certificado revogado -> fail-closed.
    let revoked_req = build_request_with_ocsp(
        b"ocsp-revoked-1",
        1_000,
        1_010,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_000,
            next_update_epoch: 1_200,
            max_staleness_secs: 60,
            revocation_status: OcspRevocationStatus::Revoked,
        }),
    );
    let err = service
        .attest(&revoked_req)
        .expect_err("status Revoked deve falhar fechado");
    assert!(
        matches!(err, VerifierError::StaleOrMissingRevocationEnvelope(_)),
        "esperado StaleOrMissingRevocationEnvelope, obtido: {err:?}"
    );

    // 3. Status Unknown -> fail-closed.
    let unknown_req = build_request_with_ocsp(
        b"ocsp-unknown-1",
        1_000,
        1_010,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_000,
            next_update_epoch: 1_200,
            max_staleness_secs: 60,
            revocation_status: OcspRevocationStatus::Unknown,
        }),
    );
    let err = service
        .attest(&unknown_req)
        .expect_err("status Unknown deve falhar fechado");
    assert!(
        matches!(err, VerifierError::StaleOrMissingRevocationEnvelope(_)),
        "esperado StaleOrMissingRevocationEnvelope, obtido: {err:?}"
    );

    // 4. Resposta expirada (now_epoch > next_update_epoch) -> fail-closed.
    let expired_req = build_request_with_ocsp(
        b"ocsp-expired-1",
        1_000,
        1_051,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_000,
            next_update_epoch: 1_050,
            max_staleness_secs: 120,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    let err = service
        .attest(&expired_req)
        .expect_err("envelope expirado deve falhar fechado");
    assert!(
        matches!(err, VerifierError::StaleOrMissingRevocationEnvelope(_)),
        "esperado StaleOrMissingRevocationEnvelope, obtido: {err:?}"
    );

    // 5. Resposta futura (now_epoch < this_update_epoch) -> fail-closed.
    let future_req = build_request_with_ocsp(
        b"ocsp-future-1",
        1_000,
        1_010,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_011,
            next_update_epoch: 1_200,
            max_staleness_secs: 60,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    let err = service
        .attest(&future_req)
        .expect_err("envelope com this_update_epoch no futuro deve falhar fechado");
    assert!(
        matches!(err, VerifierError::StaleOrMissingRevocationEnvelope(_)),
        "esperado StaleOrMissingRevocationEnvelope, obtido: {err:?}"
    );

    // 6. Resposta obsoleta além de max_staleness_secs mesmo dentro de [this_update, next_update] -> fail-closed.
    let stale_req = build_request_with_ocsp(
        b"ocsp-stale-1",
        1_000,
        1_061,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_000,
            next_update_epoch: 1_500,
            max_staleness_secs: 60,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    let err = service
        .attest(&stale_req)
        .expect_err("envelope além de max_staleness_secs deve falhar fechado");
    assert!(
        matches!(err, VerifierError::StaleOrMissingRevocationEnvelope(_)),
        "esperado StaleOrMissingRevocationEnvelope, obtido: {err:?}"
    );

    // 7. Janela invertida e max_staleness_secs <= 0 -> fail-closed.
    let inverted_req = build_request_with_ocsp(
        b"ocsp-inverted-1",
        1_000,
        1_010,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_020,
            next_update_epoch: 1_010,
            max_staleness_secs: 60,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    assert!(matches!(
        service.attest(&inverted_req),
        Err(VerifierError::StaleOrMissingRevocationEnvelope(_))
    ));

    let zero_staleness_req = build_request_with_ocsp(
        b"ocsp-zero-staleness-1",
        1_000,
        1_010,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_010,
            next_update_epoch: 1_200,
            max_staleness_secs: 0,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    assert!(matches!(
        service.attest(&zero_staleness_req),
        Err(VerifierError::StaleOrMissingRevocationEnvelope(_))
    ));

    // 8. Rejeição OCSP/C2PA não deve consumir operation_id no diário de replay:
    // reenviar a mesma intenção (`ocsp-missing-1`) com envelope válido e fresco deve emitir atestação.
    let mut recovered_req = missing_req;
    recovered_req.ocsp_freshness_envelope = Some(OcspFreshnessEnvelope {
        this_update_epoch: 1_000,
        next_update_epoch: 1_060,
        max_staleness_secs: 60,
        revocation_status: OcspRevocationStatus::Good,
    });
    let attestation = service
        .attest(&recovered_req)
        .expect("requisição com envelope OCSP/C2PA válido e fresco deve emitir atestação");
    assert_eq!(attestation.payload.issued_at, 1_010);

    // 9. Limites inclusivos exatos ([this_update_epoch, next_update_epoch] e age == max_staleness_secs) são aceitos.
    let lower_bound_req = build_request_with_ocsp(
        b"ocsp-lower-bound-1",
        1_010,
        1_010,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_010,
            next_update_epoch: 1_070,
            max_staleness_secs: 60,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    service
        .attest(&lower_bound_req)
        .expect("limite inferior inclusivo now_epoch == this_update_epoch deve ser aceito");

    let upper_bound_req = build_request_with_ocsp(
        b"ocsp-upper-bound-1",
        1_010,
        1_070,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_010,
            next_update_epoch: 1_070,
            max_staleness_secs: 60,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    service
        .attest(&upper_bound_req)
        .expect("limite superior inclusivo now_epoch == next_update_epoch e age == max_staleness_secs deve ser aceito");
}

#[tokio::test]
async fn ipc_consumer_rejects_missing_or_expired_ocsp_envelope_fail_closed_and_accepts_fresh() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("ocsp_ipc.sqlite");
    let socket_path = tmp.path().join("ocsp_ipc.sock");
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

    // Consumidor envia requisição sem envelope OCSP/C2PA -> falha fechada sem recibo.
    let missing_req = build_request_with_ocsp(b"ipc-ocsp-missing", 1_000, 1_010, None);
    let missing_header = build_valid_third_party_header(&missing_req);
    let missing_policy_digest = missing_req.policy.policy_digest;
    let missing_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_req),
            third_party_header: Some(missing_header),
            policy_version_digest: missing_policy_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada para envelope ausente");
    assert!(!missing_resp.ok);
    assert!(missing_resp.attestation.is_none());
    assert!(missing_resp.persistence_proof.is_none());
    assert_eq!(
        missing_resp.error_code,
        Some(AttestationIpcErrorCode::AttestationRejected)
    );
    assert!(
        missing_resp
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("FAIL_CLOSED"),
        "erro IPC deve conter FAIL_CLOSED, obtido: {:?}",
        missing_resp.error
    );

    // Consumidor envia envelope OCSP/C2PA expirado -> falha fechada sem recibo.
    let expired_req = build_request_with_ocsp(
        b"ipc-ocsp-expired",
        1_000,
        1_061,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_000,
            next_update_epoch: 1_060,
            max_staleness_secs: 120,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    let expired_header = build_valid_third_party_header(&expired_req);
    let expired_policy_digest = expired_req.policy.policy_digest;
    let expired_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(expired_req),
            third_party_header: Some(expired_header),
            policy_version_digest: expired_policy_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada para envelope expirado");
    assert!(!expired_resp.ok);
    assert!(expired_resp.attestation.is_none());
    assert!(expired_resp.persistence_proof.is_none());
    assert_eq!(
        expired_resp.error_code,
        Some(AttestationIpcErrorCode::AttestationRejected)
    );

    // Consumidor envia envelope OCSP/C2PA válido e fresco -> atestação emitida com prova de persistência.
    let fresh_req = build_request_with_ocsp(
        b"ipc-ocsp-fresh",
        1_000,
        1_020,
        Some(OcspFreshnessEnvelope {
            this_update_epoch: 1_000,
            next_update_epoch: 1_120,
            max_staleness_secs: 60,
            revocation_status: OcspRevocationStatus::Good,
        }),
    );
    let fresh_header = build_valid_third_party_header(&fresh_req);
    let fresh_policy_digest = fresh_req.policy.policy_digest;
    let fresh_resp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(fresh_req),
            third_party_header: Some(fresh_header),
            policy_version_digest: fresh_policy_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada para envelope fresco");
    assert!(fresh_resp.ok, "erro inesperado: {:?}", fresh_resp.error);
    assert!(fresh_resp.attestation.is_some());
    assert!(fresh_resp.persistence_proof.is_some());
    assert!(fresh_resp.error_code.is_none());

    let _ = shutdown_tx.send(());
    server
        .await
        .expect("task do servidor")
        .expect("encerramento gracioso");
}
