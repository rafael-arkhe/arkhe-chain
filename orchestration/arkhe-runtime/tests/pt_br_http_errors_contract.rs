//! Testes de contrato de mensagens de erro HTTP em pt-BR para `arkhe-runtime`.
//!
//! Garante que as rotas HTTP de `arkhe-runtime` retornam erros em português do
//! Brasil (`pt-BR`), preservam códigos HTTP e envelopes existentes, e não
//! regridem para literais em inglês ou exposições `{e:?}`/`{err:?}` sem contexto.

use arkhe_core::{work::WorkIntentType, worker::WorkerExecutionRecord, Digest32};
use arkhe_exec_adapter::{invariants::NoDirectIdentifier, InvariantProfile, Registry};
use arkhe_governance::policy_bundle::TrustStore;
use arkhe_runtime::{
    ap2_role_connector::b64url_decode,
    control_plane::{
        self, BrokerDispatchEnqueue, ControlPlaneAdmission, ControlPlaneEndpoint,
        DispatchStatusView, EnqueuedDispatch, FencedDispatchJob,
    },
    run_report::{self, RunEndpoint, VerifiedWorkerCommitter},
    task_admission::{self, TaskEndpoint},
};
use arkhe_wormgraph::WormGraph;
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use std::sync::Arc;
use tower::ServiceExt;

const TOKEN: &str = "synthetic-ptbr-contract-token-0001";

#[derive(Default)]
struct FailingWorkerStore;

#[async_trait]
impl VerifiedWorkerCommitter for FailingWorkerStore {
    async fn commit_verified_worker(
        &self,
        _worker: &WorkerExecutionRecord,
    ) -> Result<Digest32, String> {
        Err("simulated database outage".into())
    }
}

struct FailingQueue;

#[async_trait]
impl BrokerDispatchEnqueue for FailingQueue {
    async fn enqueue(&self, _job: &FencedDispatchJob) -> Result<EnqueuedDispatch, String> {
        Err("queue offline".into())
    }

    async fn status(
        &self,
        _requested_by: &str,
        _operation_id: Digest32,
    ) -> Result<Option<DispatchStatusView>, String> {
        Err("queue offline".into())
    }
}

async fn send(
    app: axum::Router,
    method: &str,
    uri: &str,
    auth: Option<&str>,
    body: &str,
) -> (StatusCode, String) {
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("content-type", "application/json");
    if let Some(a) = auth {
        req = req.header("authorization", a);
    }
    let res = app
        .oneshot(req.body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = to_bytes(res.into_body(), 1 << 16).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

#[tokio::test]
async fn run_report_returns_pt_br_errors() {
    let app = || {
        run_report::router(Arc::new(RunEndpoint {
            store: Arc::new(FailingWorkerStore),
            token: TOKEN.into(),
            actor: "ops".into(),
        }))
    };

    // 401
    let valid_run = r#"{"module_id":"m1","module_version":"1","execution_id":"run-1"}"#;
    let (status, body) = send(app(), "POST", "/v1/runs", None, valid_run).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, "autenticação obrigatória");

    // 400
    let invalid_exec = r#"{"module_id":"m1","module_version":"1","execution_id":"bad id"}"#;
    let (status, body) = send(
        app(),
        "POST",
        "/v1/runs",
        Some(&format!("Bearer {TOKEN}")),
        invalid_exec,
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body, "execution_id inválido");

    // 503
    let (status, body) = send(
        app(),
        "POST",
        "/v1/runs",
        Some(&format!("Bearer {TOKEN}")),
        valid_run,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body, "falha ao gravar evidência");
}

#[tokio::test]
async fn task_admission_returns_pt_br_errors() {
    let app = || {
        task_admission::router(Arc::new(TaskEndpoint {
            store: Arc::new(WormGraph::new()),
            token: TOKEN.into(),
            actor: "ops".into(),
            registry: Registry::new().with(Box::new(NoDirectIdentifier)),
            profile: InvariantProfile {
                policy_id: "test-profile".into(),
                version: 1,
                allowed: vec![(
                    WorkIntentType::Publish,
                    "invariant.no-direct-identifier".into(),
                )],
            },
            capability_gate: arkhe_kernel::CapabilityGate {
                capabilities: Vec::new(),
            },
            capability_checker: None,
        }))
    };

    let valid_task = serde_json::json!({
        "intent_type": "Publish",
        "target": "ab".repeat(32),
        "invariant_id": "invariant.no-direct-identifier",
        "request_key": "req-1",
        "claimed_created_at": 1700000000,
        "module_id": "m1",
        "module_version": "1",
        "execution_id": "exec-1",
        "output": hex::encode(b"ok")
    })
    .to_string();
    let (status, body) = send(app(), "POST", "/v1/tasks", None, &valid_task).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body, "autenticação obrigatória");
}

#[tokio::test]
async fn control_plane_returns_pt_br_errors() {
    let app = || {
        control_plane::router(Arc::new(ControlPlaneEndpoint {
            admission: ControlPlaneAdmission {
                tenant_id: "tenant-1".into(),
                trust_store: TrustStore::new(),
                min_policy_version: 1,
                evidence: Arc::new(WormGraph::new()),
                queue: Arc::new(FailingQueue),
                telemetry_verifying_key: None,
                agi_protocol_verifier: Arc::new(
                    arkhe_runtime_client::StatefulAgiProtocolVerifier::new(),
                ),
            },
            token: TOKEN.into(),
            actor: "ops".into(),
        }))
    };

    // 401
    let (status, body) = send(app(), "GET", "/v1/dispatch/not-hex", None, "").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("autenticação obrigatória"), "obtido: {body}");

    // 400 invalid operation_id
    let (status, body) = send(
        app(),
        "GET",
        "/v1/dispatch/not-hex",
        Some(&format!("Bearer {TOKEN}")),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("digest inválido"), "obtido: {body}");

    // 503 wrapped delegated queue error
    let op_hex = "ab".repeat(32);
    let (status, body) = send(
        app(),
        "GET",
        &format!("/v1/dispatch/{op_hex}"),
        Some(&format!("Bearer {TOKEN}")),
        "",
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        body.contains("falha ao consultar status do despacho"),
        "esperado prefixo pt-BR envolvendo erro delegado, obtido: {body}"
    );
}

#[test]
fn ap2_role_connector_returns_pt_br_errors() {
    let err = b64url_decode("!!!").unwrap_err();
    assert!(
        err.contains("base64url") && err.contains("inválid"),
        "esperado erro em pt-BR do ap2_role_connector, obtido: {err}"
    );
}

#[test]
fn dispatch_executor_unavailable_error_is_localized_in_pt_br() {
    let msg = arkhe_l10n::t_for(
        arkhe_l10n::Locale::PtBr,
        "http.error.DISPATCH_EXECUTOR_UNAVAILABLE",
    );
    assert!(
        msg.contains("AsyncDaemon") && msg.contains("fail-closed"),
        "mensagem pt-BR esperada com AsyncDaemon e fail-closed, obtido: {msg}"
    );
    let msg_en = arkhe_l10n::t_for(
        arkhe_l10n::Locale::EnUs,
        "http.error.DISPATCH_EXECUTOR_UNAVAILABLE",
    );
    assert!(
        msg_en.contains("AsyncDaemon") && msg_en.contains("fail-closed"),
        "expected en-US message with AsyncDaemon and fail-closed, got: {msg_en}"
    );
}

#[test]
fn runtime_http_modules_have_no_english_error_regressions_or_raw_debug_leaks() {
    let files: &[(&str, &str)] = &[
        ("server.rs", include_str!("../src/server.rs")),
        ("run_report.rs", include_str!("../src/run_report.rs")),
        (
            "task_admission.rs",
            include_str!("../src/task_admission.rs"),
        ),
        ("control_plane.rs", include_str!("../src/control_plane.rs")),
        (
            "ap2_role_connector.rs",
            include_str!("../src/ap2_role_connector.rs"),
        ),
        (
            "governed_gateway.rs",
            include_str!("../src/governed_gateway.rs"),
        ),
        (
            "solana_swap_gateway.rs",
            include_str!("../src/solana_swap_gateway.rs"),
        ),
    ];

    let forbidden_english = [
        "\"missing or invalid authorization\"",
        "\"invalid module_id\"",
        "\"invalid execution_id\"",
        "\"invalid module_version\"",
        "\"evidence commit failed\"",
        "\"target is not a 32-byte digest\"",
        "\"output is not hex\"",
        "\"malformed run:",
        "\"store unavailable\"",
        "\"dispatch broker not mounted\"",
        "\"policy bundle rejected\"",
    ];

    for (name, src) in files {
        for needle in forbidden_english {
            assert!(
                !src.contains(needle),
                "regressão de literal de erro em inglês em {name}: {needle}"
            );
        }
        // Nenhum termo pt-PT proibido em literais
        for pt_pt in ["ficheiro", "registo", "artefacto", "controlo", "utilizador"] {
            assert!(
                !src.to_lowercase().contains(pt_pt),
                "termo pt-PT proibido encontrado em {name}: {pt_pt}"
            );
        }
    }

    // Garantir que governed_gateway.rs não expõe raw `{e:?}` / `{err:?}` sem prefixo pt-BR
    let gg = include_str!("../src/governed_gateway.rs");
    assert!(
        !gg.contains("format!(\"{e:?}\")") && !gg.contains("format!(\"{err:?}\")"),
        "governed_gateway.rs não deve expor format!(\"{{e:?}}\") ou format!(\"{{err:?}}\") cru"
    );
}
