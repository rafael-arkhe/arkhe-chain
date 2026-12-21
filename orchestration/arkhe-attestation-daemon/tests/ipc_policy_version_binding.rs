//! Testes consumidores validando o vínculo obrigatório de `policy_version_digest`
//! no payload IPC, na política ativa em tempo real e no recibo retornado.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_policy_and_shutdown, ActivePolicyVersionProvider,
    AttestationIdentity, AttestationIpcCommand, AttestationIpcErrorCode, AttestationIpcResponse,
    AttestationLedger, AttestationRequest, AuthorIdentity, IsolatedAttestationService,
    ModelAttestation, ModelAttestationPolicy, OcspFreshnessEnvelope, OcspRevocationStatus,
    PersistedFormalState, RealtimePolicyVersionProvider, ThirdPartyAttestationHeader,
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
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::oneshot,
};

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
            SigningKey::from_bytes(&[0x6Bu8; 32]),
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

fn build_request(
    req_id: &[u8],
    policy_digest: Digest32,
    policy_version: u64,
    claimed_created_at: i64,
    now_epoch: i64,
) -> AttestationRequest {
    let policy = PolicyBinding {
        policy_id: "realtime-constitutional-rule".into(),
        version: policy_version,
        policy_digest,
    };
    let source = Digest32::blake3(b"IPC:POLICY-TEST:SOURCE", req_id);
    let params = Digest32::blake3(b"IPC:POLICY-TEST:PARAMS", req_id);
    let target = Digest32::blake3(b"IPC:POLICY-TEST:TARGET", req_id);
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
        policy_digest: Some(policy_digest),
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

async fn send_raw_json_line(socket_path: &Path, raw_json: &str) -> AttestationIpcResponse {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .expect("conectar ao socket IPC");
    stream
        .write_all(raw_json.as_bytes())
        .await
        .expect("enviar payload JSON bruto");
    stream.write_all(b"\n").await.expect("enviar delimitador");
    stream.shutdown().await.expect("encerrar escrita IPC");

    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader
        .read_line(&mut response_line)
        .await
        .expect("ler resposta IPC");
    serde_json::from_str::<AttestationIpcResponse>(response_line.trim())
        .expect("decodificar AttestationIpcResponse")
}

#[tokio::test]
async fn receipt_binds_exact_realtime_rule_version_hash() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("policy_binding.sqlite");
    let socket_path = tmp.path().join("policy_binding.sock");
    let service = build_service(&db_path);

    let rule_v1_digest = Digest32::blake3(
        b"AKG:POLICY:REALTIME-RULE:v1\0",
        b"regra=constitutional-safety-v1;ms=1770000001000",
    );
    let rule_v2_digest = Digest32::blake3(
        b"AKG:POLICY:REALTIME-RULE:v1\0",
        b"regra=constitutional-safety-v2;ms=1770000001001",
    );
    assert_ne!(rule_v1_digest, rule_v2_digest);

    let policy_provider = Arc::new(RealtimePolicyVersionProvider::new(rule_v1_digest));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let provider_srv: Arc<dyn ActivePolicyVersionProvider> = policy_provider.clone();
    let server = tokio::spawn(async move {
        serve_unix_socket_with_policy_and_shutdown(
            &sock_srv,
            svc_srv,
            provider_srv,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });
    wait_for_socket(&socket_path).await;

    // 1. Requisição com o digest exato da regra vigente (v1) emite recibo vinculado a v1.
    let req_v1 = build_request(b"req-rule-v1", rule_v1_digest, 1, 1_000, 1_010);
    let header_v1 = build_valid_third_party_header(&req_v1);
    let resp_v1 = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_v1.clone()),
            third_party_header: Some(header_v1),
            policy_version_digest: rule_v1_digest,
        },
    )
    .await
    .expect("resposta IPC para política v1");

    assert!(
        resp_v1.ok,
        "política v1 vigente deve ser aceita: {:?}",
        resp_v1.error
    );
    assert_eq!(
        resp_v1.policy_version_digest,
        Some(rule_v1_digest),
        "recibo IPC deve fixar exatamente o policy_version_digest vigente (v1)"
    );
    let proof_v1 = resp_v1
        .persistence_proof
        .expect("prova durável deve acompanhar o recibo v1");
    assert_eq!(
        proof_v1.policy_version_digest, rule_v1_digest,
        "prova de persistência durável deve fixar o policy_version_digest v1"
    );
    let att_v1 = resp_v1
        .attestation
        .expect("atestação assinada deve estar presente para v1");
    assert_eq!(att_v1.payload.policy_digest, rule_v1_digest);
    att_v1
        .verify(
            &service.verifying_key(),
            &req_v1.intent,
            &req_v1.worker,
            &req_v1.policy,
            1_015,
            DEFAULT_WINDOW_SECS,
        )
        .expect("assinatura Ed25519 do recibo v1 deve ser válida");

    // 2. Rotação em tempo real da regra ativa para v2 invalida imediatamente v1 (fail-closed).
    policy_provider
        .set_active_policy_version_digest(rule_v2_digest)
        .expect("rotacionar política ativa para v2");

    let req_stale_v1 = build_request(b"req-stale-v1", rule_v1_digest, 1, 1_015, 1_020);
    let header_stale_v1 = build_valid_third_party_header(&req_stale_v1);
    let resp_stale = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_stale_v1),
            third_party_header: Some(header_stale_v1),
            policy_version_digest: rule_v1_digest,
        },
    )
    .await
    .expect("resposta IPC estruturada para digest obsoleto");

    assert!(
        !resp_stale.ok,
        "policy_version_digest obsoleto após rotação deve ser rejeitado fail-closed"
    );
    assert_eq!(
        resp_stale.error_code,
        Some(AttestationIpcErrorCode::PolicyVersionMismatch)
    );
    assert!(resp_stale.attestation.is_none());
    assert!(resp_stale.persistence_proof.is_none());
    assert!(resp_stale.policy_version_digest.is_none());
    assert!(resp_stale
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    // 3. Requisição com o digest exato da regra v2 vigente é aceita e vinculada a v2 no recibo.
    let req_v2 = build_request(b"req-rule-v2", rule_v2_digest, 2, 1_020, 1_025);
    let header_v2 = build_valid_third_party_header(&req_v2);
    let resp_v2 = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_v2.clone()),
            third_party_header: Some(header_v2),
            policy_version_digest: rule_v2_digest,
        },
    )
    .await
    .expect("resposta IPC para política v2");

    assert!(
        resp_v2.ok,
        "política v2 vigente deve ser aceita: {:?}",
        resp_v2.error
    );
    assert_eq!(
        resp_v2.policy_version_digest,
        Some(rule_v2_digest),
        "recibo IPC deve fixar exatamente o policy_version_digest vigente (v2)"
    );
    let proof_v2 = resp_v2
        .persistence_proof
        .expect("prova durável deve acompanhar o recibo v2");
    assert_eq!(proof_v2.policy_version_digest, rule_v2_digest);
    assert_ne!(
        proof_v1.mmr_root_hex, proof_v2.mmr_root_hex,
        "raiz MMR deve refletir novo recibo vinculado à política v2"
    );
    let att_v2 = resp_v2
        .attestation
        .expect("atestação assinada deve estar presente para v2");
    assert_eq!(att_v2.payload.policy_digest, rule_v2_digest);
    att_v2
        .verify(
            &service.verifying_key(),
            &req_v2.intent,
            &req_v2.worker,
            &req_v2.policy,
            1_030,
            DEFAULT_WINDOW_SECS,
        )
        .expect("assinatura Ed25519 do recibo v2 deve ser válida");

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn ipc_rejects_missing_policy_version_digest_and_free_text_policy_label() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("missing_digest.sqlite");
    let socket_path = tmp.path().join("missing_digest.sock");
    let service = build_service(&db_path);

    let active_digest = Digest32::blake3(b"AKG:POLICY:REALTIME-RULE:v1\0", b"regra=strict-v1");
    let policy_provider = Arc::new(RealtimePolicyVersionProvider::new(active_digest));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let provider_srv: Arc<dyn ActivePolicyVersionProvider> = policy_provider.clone();
    let server = tokio::spawn(async move {
        serve_unix_socket_with_policy_and_shutdown(
            &sock_srv,
            svc_srv,
            provider_srv,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });
    wait_for_socket(&socket_path).await;

    let req = build_request(b"req-missing-digest", active_digest, 1, 1_000, 1_010);
    let req_json = serde_json::to_value(&req).expect("serializar AttestationRequest");

    // 1. Payload sem `policy_version_digest` deve ser rejeitado fail-closed.
    let missing_payload = serde_json::json!({
        "command": "attest",
        "request": req_json,
    })
    .to_string();
    let resp_missing = send_raw_json_line(&socket_path, &missing_payload).await;
    assert!(
        !resp_missing.ok,
        "requisição sem policy_version_digest deve ser rejeitada"
    );
    assert_eq!(
        resp_missing.error_code,
        Some(AttestationIpcErrorCode::InvalidCommand)
    );
    assert!(resp_missing.attestation.is_none());
    assert!(resp_missing.persistence_proof.is_none());
    assert!(resp_missing.policy_version_digest.is_none());
    assert!(resp_missing
        .error
        .as_deref()
        .unwrap_or_default()
        .contains("FAIL_CLOSED"));

    // 2. Payload com campo textual livre `policy_label` no lugar de `policy_version_digest` deve ser rejeitado.
    let free_text_only = serde_json::json!({
        "command": "attest",
        "request": req_json,
        "policy_label": "strict-v1",
    })
    .to_string();
    let resp_label_only = send_raw_json_line(&socket_path, &free_text_only).await;
    assert!(!resp_label_only.ok);
    assert_eq!(
        resp_label_only.error_code,
        Some(AttestationIpcErrorCode::InvalidCommand)
    );
    assert!(resp_label_only.attestation.is_none());
    assert!(resp_label_only.policy_version_digest.is_none());

    // 3. Payload com `policy_label` extra além de `policy_version_digest` também é rejeitado (`deny_unknown_fields`).
    let extra_label = serde_json::json!({
        "command": "attest",
        "request": req_json,
        "policy_version_digest": active_digest,
        "policy_label": "strict-v1",
    })
    .to_string();
    let resp_extra_label = send_raw_json_line(&socket_path, &extra_label).await;
    assert!(!resp_extra_label.ok);
    assert_eq!(
        resp_extra_label.error_code,
        Some(AttestationIpcErrorCode::InvalidCommand)
    );
    assert!(resp_extra_label.attestation.is_none());
    assert!(resp_extra_label.policy_version_digest.is_none());

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}

#[tokio::test]
async fn ipc_rejects_zero_or_divergent_digest_without_mutating_replay_journal() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("divergent_digest.sqlite");
    let socket_path = tmp.path().join("divergent_digest.sock");
    let service = build_service(&db_path);

    let active_digest = Digest32::blake3(b"AKG:POLICY:REALTIME-RULE:v1\0", b"regra=ativa-v1");
    let forged_digest = Digest32::blake3(b"AKG:POLICY:REALTIME-RULE:v1\0", b"regra=forjada");
    let policy_provider = Arc::new(RealtimePolicyVersionProvider::new(active_digest));

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let provider_srv: Arc<dyn ActivePolicyVersionProvider> = policy_provider.clone();
    let server = tokio::spawn(async move {
        serve_unix_socket_with_policy_and_shutdown(
            &sock_srv,
            svc_srv,
            provider_srv,
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });
    wait_for_socket(&socket_path).await;

    let req_id = b"req-no-replay-pollution";

    // 1. Digest nulo (Digest32::ZERO) deve ser rejeitado fail-closed.
    let req_zero = build_request(req_id, active_digest, 1, 1_000, 1_010);
    let header_zero = build_valid_third_party_header(&req_zero);
    let resp_zero = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_zero),
            third_party_header: Some(header_zero),
            policy_version_digest: Digest32::ZERO,
        },
    )
    .await
    .expect("resposta IPC para digest nulo");
    assert!(!resp_zero.ok);
    assert_eq!(
        resp_zero.error_code,
        Some(AttestationIpcErrorCode::PolicyVersionMismatch)
    );
    assert!(resp_zero.attestation.is_none());
    assert!(resp_zero.policy_version_digest.is_none());

    // 2. Envelope com digest ativo, mas request.policy.policy_digest divergente deve falhar fechado.
    let req_mismatched_inner = build_request(req_id, forged_digest, 1, 1_000, 1_010);
    let header_mismatched = build_valid_third_party_header(&req_mismatched_inner);
    let resp_inner = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_mismatched_inner),
            third_party_header: Some(header_mismatched),
            policy_version_digest: active_digest,
        },
    )
    .await
    .expect("resposta IPC para policy_digest interno divergente");
    assert!(!resp_inner.ok);
    assert_eq!(
        resp_inner.error_code,
        Some(AttestationIpcErrorCode::PolicyVersionMismatch)
    );
    assert!(resp_inner.attestation.is_none());
    assert!(resp_inner.policy_version_digest.is_none());

    // 3. Reenviar o mesmo req_id com digest consistente deve ser aceito (prova que rejeições
    //    anteriores abortaram antes de mutar o diário de replay ou o estado formal).
    let req_valid = build_request(req_id, active_digest, 1, 1_000, 1_010);
    let header_valid = build_valid_third_party_header(&req_valid);
    let resp_valid = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(req_valid),
            third_party_header: Some(header_valid),
            policy_version_digest: active_digest,
        },
    )
    .await
    .expect("resposta IPC válida após rejeições");
    assert!(
        resp_valid.ok,
        "requisição válida após rejeições não deve sofrer poluição de replay: {:?}",
        resp_valid.error
    );
    assert_eq!(resp_valid.policy_version_digest, Some(active_digest));
    assert!(resp_valid.attestation.is_some());

    let _ = shutdown_tx.send(());
    server.await.expect("join server").expect("clean shutdown");
}
