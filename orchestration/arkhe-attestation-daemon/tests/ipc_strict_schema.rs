//! Teste de consumidor/integração validando desserialização estrita (`deny_unknown_fields`)
//! e resposta fail-closed (`InvalidCommand`) na fronteira Unix domain socket do
//! `arkhe-attestation-daemon`.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use arkhe_attestation_daemon::{
    send_ipc_command, serve_unix_socket_with_shutdown, AttestationIdentity, AttestationIpcCommand,
    AttestationIpcErrorCode, AttestationIpcResponse, AttestationLedger, AttestationRequest,
    AuthorIdentity, ConstitutionalTransitionCheck, IsolatedAttestationService,
    OcspFreshnessEnvelope, OcspRevocationStatus, PersistedFormalState, ThirdPartyAttestationHeader,
    DEFAULT_WINDOW_SECS,
};
use arkhe_core::{
    evidence::EvidenceEnvelope,
    work::{ContextEntry, ContextKind, RequestIdentity, WorkIntent, WorkIntentType},
    worker::{CognitiveOperation, WorkerExecutionRecord},
    ArkheInvariant, Digest32, VerificationOutcome,
};
use arkhe_governance::PolicyBinding;
use arkhe_kernel::{
    agi_gate::AgiGateBinding,
    constitutional::{CONSTITUTION_EFFECT_SIGNAL_PREFIX, PHI_C_SIGNAL_PREFIX},
    AttestedAgiState,
};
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
        constitutional_transition: Some(ConstitutionalTransitionCheck {
            phi_c: Some(0.85),
            declared_effect: "prepare_release".into(),
            target_scope: Some("release/ipc-strict-schema".into()),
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
async fn test_attestation_request_requires_typed_constitutional_transition_for_governance_release()
{
    let tmp = tempfile::tempdir().expect("tempdir");
    let db_path = tmp.path().join("constitutional_transition.sqlite");
    let socket_path = tmp.path().join("constitutional_transition.sock");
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

    let assert_rejected_inv17 = |resp: &AttestationIpcResponse, label: &str| {
        assert!(
            !resp.ok,
            "requisição inválida deve falhar fechada ({label}): {resp:?}"
        );
        assert_eq!(
            resp.error_code,
            Some(AttestationIpcErrorCode::AttestationRejected),
            "error_code esperado AttestationRejected ({label}): {resp:?}"
        );
        assert!(
            resp.attestation.is_none(),
            "requisição rejeitada nunca deve emitir atestação ({label})"
        );
        let err = resp.error.as_deref().expect("mensagem de erro ausente");
        assert!(
            err.contains("INV-ARKHE-17"),
            "erro deve citar INV-ARKHE-17 ({label}): {err}"
        );
    };

    // 1. GovernanceRelease (ReleaseSoftware) sem `constitutional_transition` deve falhar fechado.
    let mut missing_rel = build_valid_request(b"const-trans-missing-rel", 1_010, 1_015);
    missing_rel.constitutional_transition = None;
    let missing_rel_digest = missing_rel.policy.policy_digest;
    let missing_rel_header = build_valid_third_party_header(&missing_rel);
    let resp_missing_rel = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_rel),
            third_party_header: Some(missing_rel_header),
            policy_version_digest: missing_rel_digest,
        },
    )
    .await
    .expect("enviar comando IPC");
    assert_rejected_inv17(&resp_missing_rel, "GovernanceRelease sem campo tipado");

    // 2. GovernanceRelease sem `constitutional_transition` mas com strings legadas em
    //    `intent.context` NÃO pode burlar o contrato tipado.
    let mut legacy_spoof = build_valid_request(b"const-trans-legacy-spoof", 1_010, 1_015);
    legacy_spoof.constitutional_transition = None;
    legacy_spoof.intent.context.push(ContextEntry {
        kind: ContextKind::Named(format!("{PHI_C_SIGNAL_PREFIX}0.85")),
        hash: Digest32::blake3(b"TEST:SPOOF:PHI_C", b"0.85"),
    });
    legacy_spoof.intent.context.push(ContextEntry {
        kind: ContextKind::Named(format!(
            "{CONSTITUTION_EFFECT_SIGNAL_PREFIX}prepare_release"
        )),
        hash: Digest32::blake3(b"TEST:SPOOF:EFFECT", b"prepare_release"),
    });
    let legacy_spoof_digest = legacy_spoof.policy.policy_digest;
    let legacy_spoof_header = build_valid_third_party_header(&legacy_spoof);
    let resp_legacy_spoof = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(legacy_spoof),
            third_party_header: Some(legacy_spoof_header),
            policy_version_digest: legacy_spoof_digest,
        },
    )
    .await
    .expect("enviar comando IPC");
    assert_rejected_inv17(
        &resp_legacy_spoof,
        "GovernanceRelease tentando burlar campo tipado via strings legadas",
    );

    // 3. AutonomousExpansion (AgentRegistration) sem `constitutional_transition` deve falhar fechado.
    let mut missing_exp = build_valid_request(b"const-trans-missing-exp", 1_010, 1_015);
    missing_exp.intent.intent_type = WorkIntentType::AgentRegistration;
    missing_exp.constitutional_transition = None;
    let missing_exp_digest = missing_exp.policy.policy_digest;
    let missing_exp_header = build_valid_third_party_header(&missing_exp);
    let resp_missing_exp = send_ipc_command(
        &socket_path,
        &AttestationIpcCommand::Attest {
            request: Box::new(missing_exp),
            third_party_header: Some(missing_exp_header),
            policy_version_digest: missing_exp_digest,
        },
    )
    .await
    .expect("enviar comando IPC");
    assert_rejected_inv17(&resp_missing_exp, "AutonomousExpansion sem campo tipado");

    // 4. Transições tipadas inválidas (Φ_C ausente/fora da banda Gap-1, efeito reservado/predatório
    //    ou escopo predatório) devem falhar fechadas.
    let invalid_cases = [
        (
            "phi_c_none",
            ConstitutionalTransitionCheck {
                phi_c: None,
                declared_effect: "prepare_release".into(),
                target_scope: None,
            },
        ),
        (
            "phi_c_below_gap1",
            ConstitutionalTransitionCheck {
                phi_c: Some(0.50),
                declared_effect: "prepare_release".into(),
                target_scope: None,
            },
        ),
        (
            "phi_c_above_zeno",
            ConstitutionalTransitionCheck {
                phi_c: Some(0.99995),
                declared_effect: "prepare_release".into(),
                target_scope: None,
            },
        ),
        (
            "reserved_effect",
            ConstitutionalTransitionCheck {
                phi_c: Some(0.85),
                declared_effect: "rotate_master_key".into(),
                target_scope: None,
            },
        ),
        (
            "predatory_target_scope",
            ConstitutionalTransitionCheck {
                phi_c: Some(0.85),
                declared_effect: "prepare_release".into(),
                target_scope: Some("bypass_constitution".into()),
            },
        ),
    ];

    for (label, bad_transition) in invalid_cases {
        let mut req = build_valid_request(label.as_bytes(), 1_010, 1_015);
        req.constitutional_transition = Some(bad_transition);
        let digest = req.policy.policy_digest;
        let header = build_valid_third_party_header(&req);
        let resp = send_ipc_command(
            &socket_path,
            &AttestationIpcCommand::Attest {
                request: Box::new(req),
                third_party_header: Some(header),
                policy_version_digest: digest,
            },
        )
        .await
        .expect("enviar comando IPC");
        assert_rejected_inv17(&resp, label);
    }

    // 5. Controle positivo: GovernanceRelease e AutonomousExpansion com `constitutional_transition`
    //    válido (sem strings legadas em `intent.context`) devem ser projetados para INV-ARKHE-17 = Pass.
    for (req_id, intent_type, label) in [
        (
            b"const-trans-ok-rel".as_slice(),
            WorkIntentType::ReleaseSoftware,
            "GovernanceRelease válido",
        ),
        (
            b"const-trans-ok-exp".as_slice(),
            WorkIntentType::AgentRegistration,
            "AutonomousExpansion válido",
        ),
    ] {
        let mut req = build_valid_request(req_id, 1_010, 1_015);
        req.intent.intent_type = intent_type;
        assert!(
            req.intent.context.iter().all(|e| !matches!(
                e.kind,
                ContextKind::Named(ref n)
                    if n.starts_with(PHI_C_SIGNAL_PREFIX)
                        || n.starts_with(CONSTITUTION_EFFECT_SIGNAL_PREFIX)
            )),
            "controle positivo não deve depender de strings legadas em intent.context ({label})"
        );
        let digest = req.policy.policy_digest;
        let header = build_valid_third_party_header(&req);
        let resp = send_ipc_command(
            &socket_path,
            &AttestationIpcCommand::Attest {
                request: Box::new(req),
                third_party_header: Some(header),
                policy_version_digest: digest,
            },
        )
        .await
        .expect("enviar comando IPC");
        assert!(resp.ok, "{label} deve suceder: {resp:?}");
        let att = resp.attestation.expect("atestação deve ser emitida");
        assert_eq!(
            att.payload
                .invariant_outcomes
                .get(&ArkheInvariant::InvArkhe17),
            Some(&VerificationOutcome::Pass),
            "INV-ARKHE-17 deve registrar Pass após projeção determinística ({label})"
        );
    }

    let _ = tx.send(());
    server
        .await
        .expect("join servidor IPC")
        .expect("encerramento limpo");
}
