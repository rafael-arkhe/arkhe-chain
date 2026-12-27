//! Teste de consumidor/integração validando desserialização estrita (`deny_unknown_fields`)
//! e resposta fail-closed (`InvalidCommand`) na fronteira Unix domain socket do
//! `arkhe-attestation-daemon`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_shutdown, AttestationIdentity, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationIpcResponse, AttestationLedger, AttestationRequest,
    AuthorIdentity, IsolatedAttestationService, OcspFreshnessEnvelope, OcspRevocationStatus,
    PersistedFormalState, ThirdPartyAttestationHeader, DEFAULT_IPC_READ_TIMEOUT,
    DEFAULT_WINDOW_SECS, MAX_IPC_LINE_BYTES,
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
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::oneshot;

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

fn build_valid_request(
    req_id: &[u8],
    claimed_created_at: i64,
    now_epoch: i64,
) -> AttestationRequest {
    let policy = PolicyBinding {
        policy_id: "ipc-strict-schema-policy".into(),
        version: 1,
        policy_digest: Digest32::blake3(b"IPC:STRICT:POLICY", b"ipc-strict-schema-policy"),
    };
    let source = Digest32::blake3(b"IPC:STRICT:SOURCE", req_id);
    let params = Digest32::blake3(b"IPC:STRICT:PARAMS", req_id);
    let target = Digest32::blake3(b"IPC:STRICT:TARGET", req_id);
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
        model_attestation: None,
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
        req.now_epoch.unwrap_or(1_015),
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

async fn send_raw_ipc_json(socket_path: &Path, payload: &Value) -> AttestationIpcResponse {
    let mut stream = UnixStream::connect(socket_path)
        .await
        .expect("conectar ao socket Unix IPC");
    let mut encoded = serde_json::to_vec(payload).expect("serializar payload JSON");
    encoded.push(b'\n');
    stream
        .write_all(&encoded)
        .await
        .expect("enviar linha NDJSON");
    stream.shutdown().await.expect("encerrar escrita IPC");

    let mut reader = BufReader::new(stream);
    let mut response_line = String::new();
    reader
        .read_line(&mut response_line)
        .await
        .expect("ler resposta IPC");
    serde_json::from_str::<AttestationIpcResponse>(response_line.trim())
        .expect("desserializar AttestationIpcResponse")
}

fn assert_fail_closed_invalid_command(resp: &AttestationIpcResponse, context: &str) {
    assert!(
        !resp.ok,
        "comando com campo desconhecido deve falhar fechado ({context}): {resp:?}"
    );
    assert_eq!(
        resp.error_code,
        Some(AttestationIpcErrorCode::InvalidCommand),
        "error_code esperado InvalidCommand ({context}): {resp:?}"
    );
    assert!(
        resp.attestation.is_none(),
        "comando rejeitado nunca deve emitir atestação ({context})"
    );
    assert!(
        resp.persistence_proof.is_none(),
        "comando rejeitado nunca deve emitir prova de persistência ({context})"
    );
    assert!(
        resp.verifying_key_hex.is_none(),
        "comando rejeitado não deve retornar verifying_key_hex ({context})"
    );
    assert!(
        resp.health.is_none(),
        "comando rejeitado não deve retornar payload de saúde ({context})"
    );
    let err_msg = resp.error.as_deref().expect("mensagem de erro ausente");
    assert!(
        err_msg.contains("FAIL_CLOSED"),
        "erro deve indicar FAIL_CLOSED ({context}): {err_msg}"
    );
    assert!(
        err_msg.contains("unknown field"),
        "erro deve indicar campo desconhecido rejeitado por deny_unknown_fields ({context}): {err_msg}"
    );
}

#[tokio::test]
async fn rejects_unknown_fields_in_attestation_ipc_command() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("strict_schema.sqlite");
    let socket_path = tmp.path().join("strict_schema.sock");
    let service = build_service(&db_path);

    let (tx, rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let server = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv,
            svc_srv,
            async move {
                let _ = rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    wait_for_socket(&socket_path).await;

    // 1. Variante unitária `health` com campo extra desconhecido.
    let bad_health = send_raw_ipc_json(
        &socket_path,
        &json!({
            "command": "health",
            "extra_field": "injected"
        }),
    )
    .await;
    assert_fail_closed_invalid_command(&bad_health, "command=health com campo extra");

    // 2. Variante unitária `get_public_key` com campo extra desconhecido.
    let bad_pubkey = send_raw_ipc_json(
        &socket_path,
        &json!({
            "command": "get_public_key",
            "override_key": true
        }),
    )
    .await;
    assert_fail_closed_invalid_command(&bad_pubkey, "command=get_public_key com campo extra");

    // 3. Variante `attest` com campo extra no envelope `AttestationIpcCommand`.
    let valid_req = build_valid_request(b"strict-schema-req-1", 1_010, 1_015);
    let policy_version_digest = valid_req.policy.policy_digest;
    let valid_req_value = serde_json::to_value(&valid_req).expect("serializar AttestationRequest");
    let bad_attest_envelope = send_raw_ipc_json(
        &socket_path,
        &json!({
            "command": "attest",
            "request": valid_req_value,
            "policy_version_digest": policy_version_digest,
            "bypass_verification": true
        }),
    )
    .await;
    assert_fail_closed_invalid_command(
        &bad_attest_envelope,
        "command=attest com campo extra no envelope",
    );

    // 4. Variante `attest` com campo extra aninhado dentro de `AttestationRequest`.
    let mut polluted_req = serde_json::to_value(&valid_req).expect("serializar AttestationRequest");
    polluted_req
        .as_object_mut()
        .expect("objeto AttestationRequest")
        .insert("injected_claim".into(), json!("CONFIRMADO"));
    let bad_attest_inner = send_raw_ipc_json(
        &socket_path,
        &json!({
            "command": "attest",
            "request": polluted_req,
            "policy_version_digest": policy_version_digest
        }),
    )
    .await;
    assert_fail_closed_invalid_command(
        &bad_attest_inner,
        "command=attest com campo extra em AttestationRequest",
    );

    // 5. Controle positivo: comandos canônicos válidos continuam sendo aceitos normalmente.
    let ok_health = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
        .await
        .expect("comando Health válido");
    assert!(ok_health.ok);

    let ok_pubkey = send_ipc_command(&socket_path, &AttestationIpcCommand::GetPublicKey)
        .await
        .expect("comando GetPublicKey válido");
    assert!(ok_pubkey.ok);
    assert!(ok_pubkey.verifying_key_hex.is_some());

    let third_party_header = build_valid_third_party_header(&valid_req);
    let ok_attest = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(valid_req),
            third_party_header: Some(third_party_header),
            policy_version_digest,
        },
    )
    .await
    .expect("comando Attest válido");
    assert!(ok_attest.ok, "attest válido deve suceder: {ok_attest:?}");
    assert!(ok_attest.attestation.is_some());
    assert!(ok_attest.persistence_proof.is_some());

    let _ = tx.send(());
    server
        .await
        .expect("join servidor IPC")
        .expect("encerramento limpo");
}

#[tokio::test]
async fn rejects_oversized_payload_without_newline_and_times_out_silent_client() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("bounded_ipc.sqlite");
    let socket_path = tmp.path().join("bounded_ipc.sock");
    let service = build_service(&db_path);

    let (tx, rx) = oneshot::channel::<()>();
    let sock_srv = socket_path.clone();
    let svc_srv = Arc::clone(&service);
    let server = tokio::spawn(async move {
        serve_unix_socket_with_shutdown(
            &sock_srv,
            svc_srv,
            async move {
                let _ = rx.await;
            },
            Duration::from_secs(5),
        )
        .await
    });

    wait_for_socket(&socket_path).await;

    // 1. Payload acima de MAX_IPC_LINE_BYTES sem '\n' mantendo o socket aberto ->
    //    rejeitado imediatamente em modo fail-closed antes de DEFAULT_IPC_READ_TIMEOUT.
    {
        let stream = UnixStream::connect(&socket_path)
            .await
            .expect("conectar ao socket Unix IPC");
        let (read_half, mut write_half) = stream.into_split();
        let writer = tokio::spawn(async move {
            let oversized = vec![b'A'; MAX_IPC_LINE_BYTES + 4096];
            let _ = write_half.write_all(&oversized).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let started = std::time::Instant::now();
        let mut reader = BufReader::new(read_half);
        let mut response_line = String::new();
        let n = tokio::time::timeout(
            DEFAULT_IPC_READ_TIMEOUT,
            reader.read_line(&mut response_line),
        )
        .await
        .expect("servidor deve rejeitar payload oversized sem '\\n' antes do timeout")
        .expect("ler resposta fail-closed");
        let elapsed = started.elapsed();
        writer.abort();

        assert!(
            n > 0,
            "servidor deve responder erro estruturado PayloadTooLarge"
        );
        assert!(
            elapsed < DEFAULT_IPC_READ_TIMEOUT,
            "rejeição de payload oversized deve ocorrer antes de DEFAULT_IPC_READ_TIMEOUT (elapsed={elapsed:?})"
        );
        let resp: AttestationIpcResponse = serde_json::from_str(response_line.trim())
            .expect("desserializar AttestationIpcResponse");
        assert!(!resp.ok);
        assert_eq!(
            resp.error_code,
            Some(AttestationIpcErrorCode::PayloadTooLarge)
        );
        assert!(resp.attestation.is_none());
    }

    // 2. Cliente silencioso (slowloris) que abre o socket sem enviar '\n' nem encerrar ->
    //    expira em DEFAULT_IPC_READ_TIMEOUT com resposta fail-closed ReadTimeout e fecha conexão.
    {
        let stream = UnixStream::connect(&socket_path)
            .await
            .expect("conectar cliente silencioso ao socket Unix IPC");
        let (read_half, mut write_half) = stream.into_split();
        // Envia prefixo parcial sem '\n' e mantém escrita aberta.
        write_half
            .write_all(b"{\"command\":\"hea")
            .await
            .expect("enviar prefixo parcial");

        let started = std::time::Instant::now();
        let mut reader = BufReader::new(read_half);
        let mut response_line = String::new();
        let n = tokio::time::timeout(
            DEFAULT_IPC_READ_TIMEOUT + Duration::from_secs(3),
            reader.read_line(&mut response_line),
        )
        .await
        .expect("servidor IPC não aplicou DEFAULT_IPC_READ_TIMEOUT para peer silencioso")
        .expect("ler resposta de timeout");
        let elapsed = started.elapsed();

        assert!(
            n > 0,
            "servidor deve enviar resposta estruturada ReadTimeout antes de encerrar"
        );
        assert!(
            elapsed >= DEFAULT_IPC_READ_TIMEOUT.saturating_sub(Duration::from_millis(150)),
            "timeout não deve disparar prematuramente (elapsed={elapsed:?})"
        );
        let resp: AttestationIpcResponse = serde_json::from_str(response_line.trim())
            .expect("desserializar AttestationIpcResponse");
        assert!(!resp.ok);
        assert_eq!(resp.error_code, Some(AttestationIpcErrorCode::ReadTimeout));
        assert!(resp
            .error
            .as_deref()
            .unwrap_or_default()
            .contains("FAIL_CLOSED"));

        // Conexão deve ser encerrada (EOF) após o timeout.
        let mut trailing = String::new();
        let eof = reader
            .read_line(&mut trailing)
            .await
            .expect("verificar EOF");
        assert_eq!(eof, 0, "conexão deve estar encerrada após ReadTimeout");
        drop(write_half);
    }

    // 3. Controle positivo: daemon permanece saudável e responsivo após ambos os ataques.
    let ok_health = send_ipc_command(&socket_path, &AttestationIpcCommand::Health)
        .await
        .expect("Health deve responder após vetores de ataque");
    assert!(ok_health.ok);

    // 4. Lado cliente (`send_ipc_command`): rejeita resposta oversized sem '\n' antes do timeout.
    {
        let mock_sock = tmp.path().join("malicious_att_server.sock");
        let listener = tokio::net::UnixListener::bind(&mock_sock).expect("bind mock socket");
        let mock_server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept mock");
            let (read_half, mut write_half) = stream.into_split();
            let mut req_reader = BufReader::new(read_half);
            let mut req_line = String::new();
            let _ = req_reader.read_line(&mut req_line).await;
            let oversized = vec![b'X'; MAX_IPC_LINE_BYTES + 4096];
            let _ = write_half.write_all(&oversized).await;
            tokio::time::sleep(Duration::from_secs(10)).await;
        });

        let started = std::time::Instant::now();
        let err = send_ipc_command(&mock_sock, &AttestationIpcCommand::Health)
            .await
            .expect_err("send_ipc_command deve rejeitar resposta oversized sem '\\n'");
        let elapsed = started.elapsed();
        mock_server.abort();

        assert!(
            err.contains("excede limite máximo"),
            "erro do cliente deve indicar excesso de limite, obtido: {err}"
        );
        assert!(
            elapsed < DEFAULT_IPC_READ_TIMEOUT,
            "rejeição no cliente deve ocorrer antes de DEFAULT_IPC_READ_TIMEOUT (elapsed={elapsed:?})"
        );
    }

    let _ = tx.send(());
    server
        .await
        .expect("join servidor IPC")
        .expect("encerramento limpo");
}
