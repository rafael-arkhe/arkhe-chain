//! Testes de integração validando `CanonicalPipelineClient` (usado pelos binários em `src/bin/`)
//! e `ArkheRuntimeClient` contra os contratos canônicos fail-closed de `arkhe-runtime`.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_core::evidence::EvidenceEnvelope;
use arkhe_runtime::canonical_submission::{
    CanonicalPipelineClient, CanonicalRuntimeSubmissionConfig,
};
use arkhe_runtime_client::{
    build_scoped_dispatch_envelope, validate_adapter_manifest_id, AgiProtocolRejectionCode,
    AgiProtocolVerifier, ArkheRuntimeClient, ProposedWork, RuntimeClientError,
    StatefulAgiProtocolVerifier, TauEpistemicLabel,
};
use axum::{
    extract::Path,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

#[tokio::test]
async fn canonical_pipeline_client_uses_protected_prompt_with_envelope_and_no_synthetic_telemetry()
{
    let verifier = Arc::new(StatefulAgiProtocolVerifier::new());
    let work_verifier = Arc::clone(&verifier);

    let app = Router::new()
        .route(
            "/v1/work",
            post(
                move |headers: HeaderMap, Json(work): Json<ProposedWork>| {
                    let verifier = Arc::clone(&work_verifier);
                    async move {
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
                                    "reason": "FAIL_CLOSED [UNVERIFIED_IDENTITY_SCOPE]: agi_protocol_envelope ausente"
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

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1_735_689_600_000);
    let envelope = build_scoped_dispatch_envelope(
        "arkhe-capability-broker",
        "auth-dec-sdk-001",
        "payment-gateway",
        "payment",
        "tenant-prod",
        now_ms,
        1,
        1,
    );

    let cfg = CanonicalRuntimeSubmissionConfig::from_cli_or_env(
        Some(format!("http://{addr}")),
        Some("segredo-canonico".into()),
        "arkhe-capability-broker",
    )
    .expect("configuração canônica válida");
    let pipeline_client: CanonicalPipelineClient = cfg.build_client().unwrap();

    let resp = pipeline_client
        .submit_protected_action(
            "payment",
            "liquidar pagamento AP2 verificado",
            Some("policy:ap2-v1"),
            TauEpistemicLabel::Derivado,
            "AOS.UCF.ADAPTER:ARKHE-CAPABILITY-BROKER-01",
            envelope,
            None,
        )
        .await
        .expect("submissão protegida canônica deve ser aceita sem telemetria sintética");
    assert_eq!(resp.record_hash, "aa".repeat(32));
    assert_eq!(resp.formal_verdict.as_deref(), Some("OK"));

    // ProposedWork::from_prompt (observacional) não injeta telemetria sintética
    // e falha fechado na fronteira protegida por ausência de AgiProtocolDispatchEnvelope.
    let observational_work = ProposedWork::from_prompt(
        "arkhe-capability-broker",
        "simular pagamento",
        "simulate",
        None,
        (now_ms / 1000) as i64,
    );
    assert!(
        observational_work.telemetry.is_none(),
        "ProposedWork::from_prompt não pode injetar TelemetryInput::default()"
    );
    let sdk =
        ArkheRuntimeClient::new(format!("http://{addr}"), Some("segredo-canonico".into())).unwrap();
    let rejected = sdk
        .submit_work(&observational_work)
        .await
        .expect_err("from_prompt sem envelope protegido deve ser rejeitado com 403");
    assert!(
        matches!(
            rejected,
            RuntimeClientError::HttpStatus { status: 403, ref body }
                if body.contains("UNVERIFIED_IDENTITY_SCOPE")
        ),
        "esperado 403 UNVERIFIED_IDENTITY_SCOPE, obtido: {rejected:?}"
    );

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
