//! Teste consumidor/integração da guarda anti-replay de `jti` + `fencing_epoch` monotônico
//! nas rotas HTTP mutáveis do `arkhe-runtime`.

use arkhe_core::{worker::WorkerExecutionRecord, Digest32};
use arkhe_runtime::{
    http_auth::{
        auth_middleware, AuthenticatedActor, FencingEpochGuard, HttpAuthConfig, JtiReplayCache,
        HEADER_FENCING_EPOCH,
    },
    run_report::{self, RunEndpoint, VerifiedWorkerCommitter},
};
use arkhe_runtime_client::{
    sign_delegated_runtime_token, DelegatedRuntimeTokenClaims, RUNTIME_SCOPE_WORK_SUBMIT,
    RUNTIME_TOKEN_AUDIENCE,
};
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    extract::Extension,
    http::{header, Method, Request, StatusCode},
    middleware::from_fn_with_state,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};
use std::{
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};
use tower::ServiceExt;

#[derive(Default)]
struct InMemoryCommitter {
    committed: Mutex<Vec<WorkerExecutionRecord>>,
}

#[async_trait]
impl VerifiedWorkerCommitter for InMemoryCommitter {
    async fn commit_verified_worker(
        &self,
        worker: &WorkerExecutionRecord,
    ) -> Result<Digest32, String> {
        let digest = worker.digest();
        self.committed.lock().unwrap().push(worker.clone());
        Ok(digest)
    }
}

fn sign_token(key: &[u8], tenant_id: &str, scope: &str, jti: &str) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = DelegatedRuntimeTokenClaims {
        tenant_id: tenant_id.into(),
        iss: "arkhe-control-plane".into(),
        aud: RUNTIME_TOKEN_AUDIENCE.into(),
        scope: scope.into(),
        iat: now - 5,
        exp: now + 120,
        jti: jti.into(),
    };
    sign_delegated_runtime_token(&claims, key).expect("assinatura HMAC delegada deve suceder")
}

async fn read_json_body(resp: axum::response::Response) -> Value {
    let bytes = to_bytes(resp.into_body(), 16 * 1024).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn rejects_stale_fencing_epoch_and_replayed_mutating_token() {
    let delegation_key = b"fencing-replay-guard-test-key-32b!".to_vec();
    let shared_jti_cache = Arc::new(JtiReplayCache::default());
    let shared_fencing_guard = Arc::new(FencingEpochGuard::default());

    let auth_config = Arc::new(HttpAuthConfig {
        static_token: "unused-static-dev".into(),
        static_actor: "dev-actor".into(),
        allow_static_dev_token: false,
        delegation_key: Some(delegation_key.clone()),
        jti_replay_cache: Arc::clone(&shared_jti_cache),
        fencing_epoch_guard: Arc::clone(&shared_fencing_guard),
    });

    let committer = Arc::new(InMemoryCommitter::default());
    let runs_router = run_report::router_with_auth(
        Arc::new(RunEndpoint {
            store: Arc::clone(&committer) as Arc<dyn VerifiedWorkerCommitter>,
            token: "unused-static-dev".into(),
            actor: "dev-actor".into(),
        }),
        Arc::clone(&auth_config),
    );

    let app = Router::new()
        .route(
            "/v1/work/mutate",
            post(
                |Extension(auth): Extension<AuthenticatedActor>| async move {
                    Json(json!({
                        "actor": auth.actor,
                        "jti": auth.jti,
                        "fencing_epoch": auth.fencing_epoch,
                    }))
                },
            ),
        )
        .route(
            "/v1/work/status",
            get(
                |Extension(auth): Extension<AuthenticatedActor>| async move {
                    Json(json!({
                        "actor": auth.actor,
                        "jti": auth.jti,
                    }))
                },
            ),
        )
        .layer(from_fn_with_state(
            Arc::clone(&auth_config),
            auth_middleware,
        ))
        .merge(runs_router);

    // 1. Rota mutável sem cabeçalho X-Arkhe-Fencing-Epoch deve falhar fechado (401 FENCING_EPOCH_REQUIRED).
    let tok_missing_epoch = sign_token(
        &delegation_key,
        "tenant-fencing",
        RUNTIME_SCOPE_WORK_SUBMIT,
        "jti-missing-epoch-1",
    );
    let resp_missing = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_missing_epoch}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_missing.status(), StatusCode::UNAUTHORIZED);
    let body_missing = read_json_body(resp_missing).await;
    assert_eq!(body_missing["code"], "FENCING_EPOCH_REQUIRED");

    // 2. Cabeçalho X-Arkhe-Fencing-Epoch zero, malformado ou duplicado deve falhar fechado.
    let tok_zero_epoch = sign_token(
        &delegation_key,
        "tenant-fencing",
        RUNTIME_SCOPE_WORK_SUBMIT,
        "jti-zero-epoch-1",
    );
    let resp_zero = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_zero_epoch}"))
                .header(HEADER_FENCING_EPOCH, "0")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_zero.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_json_body(resp_zero).await["code"],
        "FENCING_EPOCH_REQUIRED"
    );

    let resp_dup = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_zero_epoch}"))
                .header(HEADER_FENCING_EPOCH, "5")
                .header(HEADER_FENCING_EPOCH, "6")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_dup.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_json_body(resp_dup).await["code"],
        "FENCING_EPOCH_REQUIRED"
    );

    // 3. Requisição mutável válida com jti inédito e fencing_epoch=10 é aceita.
    let tok_epoch_10 = sign_token(
        &delegation_key,
        "tenant-fencing",
        RUNTIME_SCOPE_WORK_SUBMIT,
        "jti-mut-10",
    );
    let resp_ok_10 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_epoch_10}"))
                .header(HEADER_FENCING_EPOCH, "10")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_ok_10.status(), StatusCode::OK);
    let body_ok_10 = read_json_body(resp_ok_10).await;
    assert_eq!(body_ok_10["actor"], "tenant-fencing");
    assert_eq!(body_ok_10["fencing_epoch"], 10);
    assert_eq!(shared_fencing_guard.last_epoch("tenant-fencing"), Some(10));

    // 4. Replay do mesmo token mutável (mesmo jti) é rejeitado mesmo com época maior (99)
    //    e NÃO pode avançar/envenenar o fencing_epoch armazenado na guarda.
    let resp_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_epoch_10}"))
                .header(HEADER_FENCING_EPOCH, "99")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(read_json_body(resp_replay).await["code"], "AUTH_REQUIRED");
    assert_eq!(
        shared_fencing_guard.last_epoch("tenant-fencing"),
        Some(10),
        "replay de token não pode avançar o fencing_epoch da guarda"
    );

    // 5. Token inédito com fencing_epoch obsoleto (9 < 10) é rejeitado com 409 STALE_FENCING_EPOCH.
    let tok_stale_9 = sign_token(
        &delegation_key,
        "tenant-fencing",
        RUNTIME_SCOPE_WORK_SUBMIT,
        "jti-mut-stale-9",
    );
    let resp_stale = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_stale_9}"))
                .header(HEADER_FENCING_EPOCH, "9")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_stale.status(), StatusCode::CONFLICT);
    let body_stale = read_json_body(resp_stale).await;
    assert_eq!(body_stale["code"], "STALE_FENCING_EPOCH");
    assert_eq!(body_stale["presented_fencing_epoch"], 9);
    assert_eq!(body_stale["last_accepted_fencing_epoch"], 10);

    // 6. Rota mutável /v1/runs compartilha a mesma guarda: época 12 é aceita e avança para 12.
    let tok_runs_12 = sign_token(
        &delegation_key,
        "tenant-fencing",
        RUNTIME_SCOPE_WORK_SUBMIT,
        "jti-runs-12",
    );
    let valid_run_body = json!({
        "module_id": "cron-nightly",
        "module_version": "1.0.0",
        "execution_id": "exec-fencing-12"
    });
    let resp_runs = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/runs")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {tok_runs_12}"))
                .header(HEADER_FENCING_EPOCH, "12")
                .body(Body::from(serde_json::to_vec(&valid_run_body).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_runs.status(), StatusCode::OK);
    assert_eq!(shared_fencing_guard.last_epoch("tenant-fencing"), Some(12));
    assert_eq!(committer.committed.lock().unwrap().len(), 1);

    // 7. Cross-route: replay de jti-runs-12 e época obsoleta 11 (< 12) são bloqueados em /v1/work/mutate.
    let resp_cross_replay = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_runs_12}"))
                .header(HEADER_FENCING_EPOCH, "12")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cross_replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_json_body(resp_cross_replay).await["code"],
        "AUTH_REQUIRED"
    );

    let tok_stale_11 = sign_token(
        &delegation_key,
        "tenant-fencing",
        RUNTIME_SCOPE_WORK_SUBMIT,
        "jti-mut-stale-11",
    );
    let resp_cross_stale = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_stale_11}"))
                .header(HEADER_FENCING_EPOCH, "11")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_cross_stale.status(), StatusCode::CONFLICT);
    assert_eq!(
        read_json_body(resp_cross_stale).await["code"],
        "STALE_FENCING_EPOCH"
    );

    // 8. Isolamento por tenant: outro ator pode iniciar na época 1 sem colisão com tenant-fencing.
    let tok_other = sign_token(
        &delegation_key,
        "tenant-other",
        RUNTIME_SCOPE_WORK_SUBMIT,
        "jti-other-1",
    );
    let resp_other = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/v1/work/mutate")
                .header(header::AUTHORIZATION, format!("Bearer {tok_other}"))
                .header(HEADER_FENCING_EPOCH, "1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_other.status(), StatusCode::OK);

    // 9. Rota somente leitura (GET) não exige X-Arkhe-Fencing-Epoch, mas continua bloqueando replay de jti.
    let tok_get = sign_token(
        &delegation_key,
        "tenant-fencing",
        RUNTIME_SCOPE_WORK_SUBMIT,
        "jti-get-1",
    );
    let resp_get = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/work/status")
                .header(header::AUTHORIZATION, format!("Bearer {tok_get}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_get.status(), StatusCode::OK);

    let resp_get_replay = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/v1/work/status")
                .header(header::AUTHORIZATION, format!("Bearer {tok_get}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_get_replay.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        read_json_body(resp_get_replay).await["code"],
        "AUTH_REQUIRED"
    );
}
