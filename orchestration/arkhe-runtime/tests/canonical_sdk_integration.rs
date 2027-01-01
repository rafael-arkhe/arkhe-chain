//! Testes de integração validando `CanonicalPipelineClient` (usado pelos binários em `src/bin/`)
//! e `ArkheRuntimeClient` contra os contratos canônicos fail-closed de `arkhe-runtime`.

use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_core::evidence::EvidenceEnvelope;
use arkhe_runtime::canonical_submission::{
    CanonicalPipelineClient, CanonicalRuntimeSubmissionConfig, ProtectedActionSubmission,
};
use arkhe_runtime_client::{
    build_scoped_dispatch_envelope, validate_adapter_manifest_id, AgiProtocolRejectionCode,
    AgiProtocolVerifier, ArkheRuntimeClient, IdentityLifecycleState, ProposedWork,
    RuntimeClientError, StatefulAgiProtocolVerifier, TauEpistemicLabel,
};
use axum::{
    extract::Path,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

#[tokio::test]
async fn canonical_pipeline_client_enforces_envelope_tau_manifest_and_forbids_synthetic_telemetry()
{
    let work_requests_seen = Arc::new(AtomicUsize::new(0));
    let seen_for_handler = Arc::clone(&work_requests_seen);
    let verifier = Arc::new(StatefulAgiProtocolVerifier::new());

    let app = Router::new()
        .route(
            "/v1/work",
            post(
                move |headers: HeaderMap, Json(work): Json<ProposedWork>| {
                    let seen = Arc::clone(&seen_for_handler);
                    let verifier = Arc::clone(&verifier);
                    async move {
                        seen.fetch_add(1, Ordering::SeqCst);
                        let auth = headers
                            .get(axum::http::header::AUTHORIZATION)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or_default();
                        if auth != "Bearer segredo-canonico" {
                            return (
                                StatusCode::UNAUTHORIZED,
                                Json(json!({ "code": "UNAUTHORIZED" })),
                            );
                        }

                        // Fronteira protegida fail-closed: exige AgiProtocolDispatchEnvelope verificado.
                        let Some(envelope) = work.agi_protocol_envelope.as_ref() else {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(json!({
                                    "code": AgiProtocolRejectionCode::UnverifiedIdentityScope.as_str(),
                                    "reason": "FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: efeito externo protegido exige AgiProtocolDispatchEnvelope verificado"
                                })),
                            );
                        };

                        let observed_physical_ms = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .map(|d| d.as_millis() as u64)
                            .unwrap_or(0);
                        if let Err(err) = verifier.verify_chain(envelope, observed_physical_ms) {
                            return (
                                StatusCode::FORBIDDEN,
                                Json(json!({
                                    "code": err.code().as_str(),
                                    "reason": err.to_string(),
                                })),
                            );
                        }

                        // Exige rótulo epistêmico τ não auto-autorizante.
                        if work.tau_epistemic_label.is_none() {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({ "code": "MISSING_TAU_EPISTEMIC_LABEL" })),
                            );
                        }

                        // Exige adapter_manifest_id válido sob contrato P9.
                        match work.adapter_manifest_id.as_deref() {
                            Some(id) if validate_adapter_manifest_id(id).is_ok() => {}
                            _ => {
                                return (
                                    StatusCode::BAD_REQUEST,
                                    Json(json!({ "code": "INVALID_ADAPTER_MANIFEST_ID" })),
                                );
                            }
                        }

                        // Bloqueia telemetria sintética não solicitada.
                        if work.telemetry.is_some() {
                            return (
                                StatusCode::BAD_REQUEST,
                                Json(json!({
                                    "code": "UNEXPECTED_SYNTHETIC_TELEMETRY",
                                    "reason": "telemetria sintética não permitida sem fornecimento explícito"
                                })),
                            );
                        }

                        assert_eq!(work.intent.requested_by, "arkhe-capability-broker");
                        let intent_hex = work.intent.digest().to_hex();
                        let worker_hex = work
                            .worker_record
                            .as_ref()
                            .map(|w| w.output_digest.to_hex())
                            .unwrap_or_else(|| "11".repeat(32));
                        (
                            StatusCode::OK,
                            Json(json!({
                                "record_hash": "aa".repeat(32),
                                "intent_digest": intent_hex,
                                "worker_digest": worker_hex,
                                "formal_verdict": "OK",
                            })),
                        )
                    }
                },
            ),
        )
        .route(
            "/v1/evidence/{digest}",
            get(|Path(digest): Path<String>| async move {
                let payload_digest = arkhe_core::Digest32::from_hex(&digest)
                    .unwrap_or(arkhe_core::Digest32([0xaa; 32]));
                let envelope = EvidenceEnvelope {
                    record_hash: payload_digest,
                    kind: "ExecutionReceipt".into(),
                    subject: payload_digest,
                    payload_digest,
                    policy_digest: Some(arkhe_core::Digest32([0x11; 32])),
                    causal_parents: Vec::new(),
                };
                (StatusCode::OK, Json(envelope))
            }),
        )
        .route(
            "/v1/objects/{kind}/{digest}",
            get(|Path((kind, digest)): Path<(String, String)>| async move {
                (
                    StatusCode::OK,
                    Json(json!({
                        "kind": kind,
                        "digest": digest,
                        "verified": true
                    })),
                )
            }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let sdk =
        ArkheRuntimeClient::new(format!("http://{addr}"), Some("segredo-canonico".into())).unwrap();

    // 1. ProposedWork::from_prompt não fabrica telemetria sintética e sem envelope falha fechado com 403.
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let naked_work = ProposedWork::from_prompt(
        "arkhe-capability-broker",
        "liquidar pagamento AP2 sem envelope",
        "payment",
        Some("policy:ap2-v1"),
        now_secs,
    );
    assert!(
        naked_work.telemetry.is_none(),
        "ProposedWork::from_prompt não deve injetar TelemetryInput::default()"
    );
    assert!(naked_work.agi_protocol_envelope.is_none());
    let naked_err = sdk
        .submit_work(&naked_work)
        .await
        .expect_err("submissão protegida sem envelope deve ser rejeitada com 403");
    match naked_err {
        RuntimeClientError::HttpStatus { status: 403, body } => {
            assert!(
                body.contains("UNVERIFIED_IDENTITY_SCOPE"),
                "esperado UNVERIFIED_IDENTITY_SCOPE, obtido: {body}"
            );
        }
        other => panic!("esperado RuntimeClientError::HttpStatus 403, obtido: {other:?}"),
    }
    assert_eq!(work_requests_seen.load(Ordering::SeqCst), 1);

    // 2. Carregamento CLI/env falha fechado se envelope, tau_label ou adapter_manifest_id estiverem ausentes.
    let missing_envelope_err = ProtectedActionSubmission::from_cli_or_env(
        "payment",
        "liquidar pagamento AP2 verificado",
        Some("policy:ap2-v1".into()),
        Some("HIPÓTESE".into()),
        Some("AOS.UCF.ADAPTER:ARKHE-CAPABILITY-BROKER-01".into()),
        None,
        None,
    )
    .expect_err("ausência de --agi-protocol-envelope-file deve falhar fechado");
    assert!(missing_envelope_err.contains("FAIL_CLOSED"));

    let cfg = CanonicalRuntimeSubmissionConfig::from_cli_or_env(
        Some(format!("http://{addr}")),
        Some("segredo-canonico".into()),
        "arkhe-capability-broker",
    )
    .expect("configuração canônica válida");
    let pipeline_client: CanonicalPipelineClient = cfg.build_client().unwrap();

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);

    // 3. Envelope fora de VERIFIED_IN_SCOPE é rejeitado localmente antes de qualquer envio HTTP.
    let mut unverified_envelope = build_scoped_dispatch_envelope(
        "arkhe-capability-broker",
        "auth-dec-broker-bad",
        "ap2-payment-rail",
        "payment",
        "tenant-ap2",
        now_ms,
        1,
        5,
    );
    unverified_envelope.identity_binding.binding_lifecycle_state =
        IdentityLifecycleState::Authenticated;
    let bad_envelope_submission = ProtectedActionSubmission {
        capability: "payment".into(),
        action_summary: "liquidar pagamento AP2 não verificado".into(),
        trust_anchor: Some("policy:ap2-v1".into()),
        tau_epistemic_label: TauEpistemicLabel::Hipotese,
        adapter_manifest_id: "AOS.UCF.ADAPTER:ARKHE-CAPABILITY-BROKER-01".into(),
        agi_protocol_envelope: unverified_envelope,
        telemetry: None,
    };
    let bad_env_err = pipeline_client
        .submit_protected_action(&bad_envelope_submission)
        .await
        .expect_err("envelope P8 não verificado deve falhar fechado antes do envio HTTP");
    assert!(
        matches!(
            bad_env_err,
            RuntimeClientError::InvalidAgiProtocolEnvelope(ref err)
                if err.code() == AgiProtocolRejectionCode::UnverifiedIdentityScope
        ),
        "esperado InvalidAgiProtocolEnvelope(UnverifiedIdentityScope), obtido: {bad_env_err:?}"
    );
    assert_eq!(
        work_requests_seen.load(Ordering::SeqCst),
        1,
        "envelope inválido não deve disparar requisição HTTP"
    );

    // 4. adapter_manifest_id inválido é rejeitado localmente antes do envio HTTP.
    let valid_envelope = build_scoped_dispatch_envelope(
        "arkhe-capability-broker",
        "auth-dec-broker-ok",
        "ap2-payment-rail",
        "payment",
        "tenant-ap2",
        now_ms,
        2,
        5,
    );
    let bad_manifest_submission = ProtectedActionSubmission {
        capability: "payment".into(),
        action_summary: "liquidar pagamento AP2 verificado".into(),
        trust_anchor: Some("policy:ap2-v1".into()),
        tau_epistemic_label: TauEpistemicLabel::Hipotese,
        adapter_manifest_id: "../escape".into(),
        agi_protocol_envelope: valid_envelope.clone(),
        telemetry: None,
    };
    let bad_manifest_err = pipeline_client
        .submit_protected_action(&bad_manifest_submission)
        .await
        .expect_err("adapter_manifest_id inválido deve falhar fechado antes do envio HTTP");
    assert!(matches!(
        bad_manifest_err,
        RuntimeClientError::InvalidAdapterManifestId(_)
    ));
    assert_eq!(
        work_requests_seen.load(Ordering::SeqCst),
        1,
        "adapter_manifest_id inválido não deve disparar requisição HTTP"
    );

    // 5. Submissão completa e válida com envelope P8->P7-HLC->P6, tau e manifest sem telemetria sintética.
    let valid_submission = ProtectedActionSubmission {
        capability: "payment".into(),
        action_summary: "liquidar pagamento AP2 verificado".into(),
        trust_anchor: Some("policy:ap2-v1".into()),
        tau_epistemic_label: TauEpistemicLabel::Hipotese,
        adapter_manifest_id: "AOS.UCF.ADAPTER:ARKHE-CAPABILITY-BROKER-01".into(),
        agi_protocol_envelope: valid_envelope,
        telemetry: None,
    };
    let resp = pipeline_client
        .submit_protected_action(&valid_submission)
        .await
        .expect("submissão protegida com envelope válido deve ter sucesso");
    assert_eq!(work_requests_seen.load(Ordering::SeqCst), 2);
    assert_eq!(resp.record_hash, "aa".repeat(32));
    assert_eq!(resp.formal_verdict.as_deref(), Some("OK"));
    let evidence = sdk
        .get_evidence(&resp.record_hash)
        .await
        .expect("GET /v1/evidence/{digest} deve retornar EvidenceEnvelope");
    assert_eq!(evidence.record_hash.to_hex(), resp.record_hash);

    let raw_obj = sdk
        .get_object("receipt", &resp.record_hash)
        .await
        .expect("GET /v1/objects/{kind}/{digest} deve retornar payload");
    let obj: Value = serde_json::from_slice(&raw_obj).unwrap();
    assert_eq!(obj["kind"], "receipt");
    assert_eq!(obj["digest"], resp.record_hash);

    server.abort();
}
