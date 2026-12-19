//! Run reports from schedulers that cannot build canonical WERs themselves
//! (Laravel `schedule:run`, cron wrappers). The authenticated runtime builds
//! the WER, so the report proves only that a bearer of the API token said the
//! run succeeded; the admission time is the store's, not the reporter's.
use crate::http_auth::{authenticate_delegated_bearer, DelegatedAuthPolicy, HttpAuthConfig};
use crate::http_error::{resolve_locale, HttpApiError};
use arkhe_core::{canonical::encode_value, worker::WorkerExecutionRecord, Digest32};
use async_trait::async_trait;
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::post,
    Json, Router,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

/// Commits a WER the runtime built itself; see `PgWormGraph::commit_verified_worker`.
#[async_trait]
pub trait VerifiedWorkerCommitter: Send + Sync {
    async fn commit_verified_worker(
        &self,
        worker: &WorkerExecutionRecord,
    ) -> Result<Digest32, String>;
}

#[async_trait]
impl VerifiedWorkerCommitter for arkhe_wormgraph::postgres::PgWormGraph {
    async fn commit_verified_worker(
        &self,
        worker: &WorkerExecutionRecord,
    ) -> Result<Digest32, String> {
        arkhe_wormgraph::postgres::PgWormGraph::commit_verified_worker(self, worker).await
    }
}

pub struct RunEndpoint {
    pub store: Arc<dyn VerifiedWorkerCommitter>,
    pub token: String,
    pub actor: String,
}

/// Monta `POST /v1/runs` aplicando a política de autenticação delegada compartilhada (`HttpAuthConfig`).
pub fn router_with_auth(endpoint: Arc<RunEndpoint>, auth_config: Arc<HttpAuthConfig>) -> Router {
    Router::new()
        .route("/v1/runs", post(post_run_report))
        .with_state((endpoint, auth_config))
}

/// `POST /v1/runs` com política estática de desenvolvimento/teste (`HttpAuthConfig::static_dev`).
pub fn router(endpoint: Arc<RunEndpoint>) -> Router {
    let auth_config = Arc::new(HttpAuthConfig::static_dev(
        endpoint.token.clone(),
        endpoint.actor.clone(),
    ));
    router_with_auth(endpoint, auth_config)
}

async fn post_run_report(
    State((e, auth_config)): State<(Arc<RunEndpoint>, Arc<HttpAuthConfig>)>,
    headers: HeaderMap,
    Json(report): Json<RunReport>,
) -> Result<Json<Value>, HttpApiError> {
    let locale = resolve_locale(&headers);
    let auth = authenticate_delegated_bearer(
        &headers,
        DelegatedAuthPolicy {
            delegation_key: auth_config.delegation_key.as_deref(),
            allow_static_dev_token: auth_config.allow_static_dev_token,
            static_token: &auth_config.static_token,
            static_actor: &auth_config.static_actor,
            jti_replay_cache: &auth_config.jti_replay_cache,
            fencing_epoch_guard: &auth_config.fencing_epoch_guard,
            require_fencing_epoch: true,
        },
        locale,
    )?;
    auth.require_scope(arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT, locale)?;
    let worker = report.worker_record(&auth.actor).map_err(|m| match m {
        "invalid module_id" => HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_MODULE_ID",
            "http.error.INVALID_MODULE_ID",
        ),
        "invalid module_version" => HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_MODULE_VERSION",
            "http.error.INVALID_MODULE_VERSION",
        ),
        _ => HttpApiError::new(
            StatusCode::BAD_REQUEST,
            locale,
            "INVALID_EXECUTION_ID",
            "http.error.INVALID_EXECUTION_ID",
        ),
    })?;
    let hash = e.store.commit_verified_worker(&worker).await.map_err(|_| {
        HttpApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            locale,
            "EVIDENCE_COMMIT_FAILED",
            "http.error.EVIDENCE_COMMIT_FAILED",
        )
    })?;
    Ok(Json(
        json!({"record_hash":hash.to_hex(),"module_id":worker.module_id}),
    ))
}

const MAX_ID_BYTES: usize = 128;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunReport {
    pub module_id: String,
    pub module_version: String,
    /// Unique per run; retries of the same run must reuse it.
    pub execution_id: String,
}

impl RunReport {
    /// The WER this report is admitted as. Identical reports yield the same
    /// WER, so retries keep the first admission time.
    pub fn worker_record(&self, actor: &str) -> Result<WorkerExecutionRecord, &'static str> {
        for (field, value) in [
            ("module_id", &self.module_id),
            ("module_version", &self.module_version),
            ("execution_id", &self.execution_id),
        ] {
            if !is_id(value) {
                return Err(match field {
                    "module_id" => "invalid module_id",
                    "module_version" => "invalid module_version",
                    _ => "invalid execution_id",
                });
            }
        }
        let report = encode_value(&json!({
            "actor": actor, "module_id": self.module_id,
            "module_version": self.module_version, "execution_id": self.execution_id,
        }));
        Ok(WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: self.module_id.clone(),
            module_version: self.module_version.clone(),
            input_digest: Digest32::blake3(b"AKG:RUN-REPORT:v1\0", &report),
            output_digest: Digest32::ZERO,
            evidence_refs: vec![],
            confidence_bps: None,
            uncertainty_note: None,
            execution_id: self.execution_id.clone(),
            formal_invariant_proof: None,
        })
    }
}

fn is_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_BYTES
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._@+-/:".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_auth::{FencingEpochGuard, JtiReplayCache};
    use axum::{
        body::{to_bytes, Body},
        http::Request,
    };
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tower::ServiceExt;

    #[derive(Default)]
    struct MemoryCommitter {
        committed: Mutex<Vec<WorkerExecutionRecord>>,
    }

    #[async_trait]
    impl VerifiedWorkerCommitter for MemoryCommitter {
        async fn commit_verified_worker(
            &self,
            worker: &WorkerExecutionRecord,
        ) -> Result<Digest32, String> {
            self.committed.lock().unwrap().push(worker.clone());
            Ok(worker.digest())
        }
    }

    const STATIC_TOKEN: &str = "static-dev-token-for-run-report-tests";
    const VALID_BODY: &str =
        r#"{"module_id":"billing-cron","module_version":"1.0.0","execution_id":"run-001"}"#;

    fn now_unix() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    }

    fn sign_token(key: &[u8], tenant_id: &str, scope: &str, jti: &str) -> String {
        let now = now_unix();
        let claims = arkhe_runtime_client::DelegatedRuntimeTokenClaims {
            tenant_id: tenant_id.into(),
            iss: "arkhe-provenance-mcp".into(),
            aud: arkhe_runtime_client::RUNTIME_TOKEN_AUDIENCE.into(),
            scope: scope.into(),
            iat: now - 5,
            exp: now + 60,
            jti: jti.into(),
        };
        arkhe_runtime_client::sign_delegated_runtime_token(&claims, key).unwrap()
    }

    #[tokio::test]
    async fn post_run_report_rejects_static_token_when_dev_token_disabled() {
        let store = Arc::new(MemoryCommitter::default());
        let delegation_key = b"run-report-test-delegation-key-32b".to_vec();
        let auth_config = Arc::new(HttpAuthConfig {
            static_token: STATIC_TOKEN.into(),
            static_actor: "ops".into(),
            allow_static_dev_token: false,
            delegation_key: Some(delegation_key),
            jti_replay_cache: Arc::new(JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
        });
        let app = router_with_auth(
            Arc::new(RunEndpoint {
                store: store.clone(),
                token: STATIC_TOKEN.into(),
                actor: "ops".into(),
            }),
            auth_config,
        );

        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {STATIC_TOKEN}"))
                    .body(Body::from(VALID_BODY))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
        assert_eq!(body["code"], "AUTH_REQUIRED");
        assert!(store.committed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn post_run_report_enforces_work_submit_scope_and_delegated_jti_replay() {
        let store = Arc::new(MemoryCommitter::default());
        let delegation_key = b"run-report-scope-test-key-32bytes!".to_vec();
        let auth_config = Arc::new(HttpAuthConfig {
            static_token: STATIC_TOKEN.into(),
            static_actor: "ops".into(),
            allow_static_dev_token: false,
            delegation_key: Some(delegation_key.clone()),
            jti_replay_cache: Arc::new(JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
        });
        let app = router_with_auth(
            Arc::new(RunEndpoint {
                store: store.clone(),
                token: STATIC_TOKEN.into(),
                actor: "ops".into(),
            }),
            auth_config,
        );

        // 1. Token delegado sem escopo work:submit (somente evidence:read) é rejeitado com 403.
        let read_only = sign_token(
            &delegation_key,
            "tenant-delegated-01",
            arkhe_runtime_client::RUNTIME_SCOPE_EVIDENCE_READ,
            "jti-run-report-readonly-1",
        );
        let forbidden_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {read_only}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "1")
                    .body(Body::from(VALID_BODY))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden_resp.status(), StatusCode::FORBIDDEN);
        let forbidden_body: Value =
            serde_json::from_slice(&to_bytes(forbidden_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(forbidden_body["code"], "INSUFFICIENT_SCOPE");
        assert_eq!(forbidden_body["required_scope"], "work:submit");
        assert!(store.committed.lock().unwrap().is_empty());

        // 2. Token delegado válido com escopo work:submit é admitido usando tenant_id como ator.
        let submit_token = sign_token(
            &delegation_key,
            "tenant-delegated-01",
            arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT,
            "jti-run-report-submit-1",
        );
        let ok_resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {submit_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .body(Body::from(VALID_BODY))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok_resp.status(), StatusCode::OK);
        {
            let committed = store.committed.lock().unwrap();
            assert_eq!(committed.len(), 1);
            let expected_wer = serde_json::from_str::<RunReport>(VALID_BODY)
                .unwrap()
                .worker_record("tenant-delegated-01")
                .unwrap();
            assert_eq!(committed[0].digest(), expected_wer.digest());
        }

        // 3. Replay do mesmo jti é rejeitado com 401 AUTH_REQUIRED.
        let replay_resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {submit_token}"))
                    .header(crate::http_auth::HEADER_FENCING_EPOCH, "2")
                    .body(Body::from(VALID_BODY))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(replay_resp.status(), StatusCode::UNAUTHORIZED);
        let replay_body: Value =
            serde_json::from_slice(&to_bytes(replay_resp.into_body(), 4096).await.unwrap())
                .unwrap();
        assert_eq!(replay_body["code"], "AUTH_REQUIRED");
        assert_eq!(store.committed.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn post_run_report_fails_closed_without_delegation_key() {
        let store = Arc::new(MemoryCommitter::default());
        let auth_config = Arc::new(HttpAuthConfig {
            static_token: STATIC_TOKEN.into(),
            static_actor: "ops".into(),
            allow_static_dev_token: false,
            delegation_key: None,
            jti_replay_cache: Arc::new(JtiReplayCache::default()),
            fencing_epoch_guard: Arc::new(FencingEpochGuard::default()),
        });
        let app = router_with_auth(
            Arc::new(RunEndpoint {
                store: store.clone(),
                token: STATIC_TOKEN.into(),
                actor: "ops".into(),
            }),
            auth_config,
        );

        let token = sign_token(
            b"unconfigured-key-32-bytes-length",
            "tenant-delegated-01",
            arkhe_runtime_client::RUNTIME_SCOPE_WORK_SUBMIT,
            "jti-run-report-nokey-1",
        );
        let resp = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/v1/runs")
                    .header("content-type", "application/json")
                    .header("authorization", format!("Bearer {token}"))
                    .body(Body::from(VALID_BODY))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(store.committed.lock().unwrap().is_empty());
    }
}
