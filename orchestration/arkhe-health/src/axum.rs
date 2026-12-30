//! Adaptador HTTP nativo para Axum expondo `/healthz` e `/readyz`.

use crate::HealthRegistry;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use std::net::SocketAddr;
use std::sync::Arc;

/// Monta um [`Router`] com as rotas não autenticadas `GET /healthz` e `GET /readyz`.
pub fn router(registry: Arc<HealthRegistry>) -> Router {
    Router::new()
        .route("/healthz", get(healthz_handler))
        .route("/readyz", get(readyz_handler))
        .with_state(registry)
}

/// Monta um [`Router`] com `GET /healthz` retornando um snapshot tipado customizado
/// em JSON e `GET /readyz` padrão do [`HealthRegistry`].
pub fn router_with_liveness<T, F>(registry: Arc<HealthRegistry>, liveness_fn: F) -> Router
where
    T: serde::Serialize + Send + 'static,
    F: Fn() -> T + Clone + Send + Sync + 'static,
{
    Router::new()
        .route(
            "/healthz",
            get(move || {
                let liveness_fn = liveness_fn.clone();
                async move { (StatusCode::OK, Json(liveness_fn())).into_response() }
            }),
        )
        .route("/readyz", get(readyz_handler))
        .with_state(registry)
}

/// Handler de vivacidade: sempre retorna HTTP 200 enquanto o processo responder.
pub async fn healthz_handler(State(registry): State<Arc<HealthRegistry>>) -> Response {
    (StatusCode::OK, Json(registry.liveness())).into_response()
}

/// Handler de prontidão: retorna HTTP 200 quando todas as sondas estão prontas
/// ou HTTP 503 quando alguma dependência crítica falha ou excede o timeout.
pub async fn readyz_handler(State(registry): State<Arc<HealthRegistry>>) -> Response {
    let report = registry.readiness().await;
    let status = if report.ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(report)).into_response()
}

/// Inicia um servidor HTTP administrativo em loopback (`127.0.0.1` ou `::1`)
/// servindo um [`Router`] já montado (por exemplo, instrumentado com `/metrics`).
///
/// Rejeita endereços que não sejam loopback para preservar o isolamento de nós P2P.
pub async fn spawn_loopback_router(
    bind_addr: SocketAddr,
    app: Router,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    if !bind_addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "o listener administrativo de saúde deve escutar apenas em endereço loopback",
        ));
    }
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    Ok((local_addr, handle))
}

/// Inicia um servidor HTTP administrativo em loopback (`127.0.0.1` ou `::1`)
/// servindo apenas `/healthz` e `/readyz`.
///
/// Rejeita endereços que não sejam loopback para preservar o isolamento de nós P2P.
pub async fn spawn_loopback_server(
    bind_addr: SocketAddr,
    registry: Arc<HealthRegistry>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    spawn_loopback_router(bind_addr, router(registry)).await
}

/// Handler Prometheus `/metrics` usando a exposição canônica de `arkhe-observability`.
pub async fn metrics_handler() -> Response {
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            arkhe_observability::PROMETHEUS_CONTENT_TYPE,
        )],
        arkhe_observability::render_metrics(),
    )
        .into_response()
}

/// Monta um [`Router`] administrativo com `/healthz`, `/readyz` e `/metrics`,
/// instrumentado por [`arkhe_telemetry::http::instrument`].
pub fn admin_router(registry: Arc<HealthRegistry>) -> Router {
    let _ = arkhe_observability::prometheus_handle();
    let app = router(registry).route("/metrics", get(metrics_handler));
    arkhe_telemetry::http::instrument(app)
}

/// Inicia um servidor HTTP administrativo em loopback (`127.0.0.1` ou `::1`)
/// servindo `/healthz`, `/readyz` e `/metrics` com encerramento gracioso via `watch::Receiver<bool>`.
///
/// Rejeita endereços que não sejam loopback.
pub async fn spawn_loopback_admin_server(
    bind_addr: SocketAddr,
    registry: Arc<HealthRegistry>,
    mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    if !bind_addr.ip().is_loopback() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "o listener administrativo deve escutar apenas em endereço loopback",
        ));
    }
    let listener = tokio::net::TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let app = admin_router(registry);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                if *shutdown_rx.borrow() {
                    return;
                }
                while shutdown_rx.changed().await.is_ok() {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
            })
            .await;
    });
    Ok((local_addr, handle))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyncHealthCheck;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tower::ServiceExt;

    async fn http_get(addr: SocketAddr, path: &str) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let status = raw
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        let body = raw
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (status, body)
    }

    #[tokio::test]
    async fn healthz_and_readyz_reflect_dependency_state() {
        let healthy = Arc::new(AtomicBool::new(true));
        let flag = Arc::clone(&healthy);
        let registry = Arc::new(
            HealthRegistry::new("http-svc").with_check(SyncHealthCheck::new("db", move || {
                flag.load(Ordering::SeqCst)
            })),
        );
        let app = router(registry);

        let resp = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .clone()
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        healthy.store(false, Ordering::SeqCst);

        let resp = app
            .clone()
            .oneshot(Request::get("/healthz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let resp = app
            .oneshot(Request::get("/readyz").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["ready"], false);
        assert_eq!(payload["components"]["db"], "unavailable");
    }

    #[tokio::test]
    async fn loopback_server_rejects_non_loopback_address() {
        let registry = Arc::new(HealthRegistry::new("p2p-node"));
        let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let err = spawn_loopback_server(addr, registry).await.unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn admin_server_serves_healthz_readyz_and_metrics_on_loopback() {
        let ready = Arc::new(AtomicBool::new(true));
        let ready_flag = Arc::clone(&ready);
        let registry = Arc::new(
            HealthRegistry::new("admin-svc")
                .with_check(SyncHealthCheck::new("worker", move || {
                    ready_flag.load(Ordering::SeqCst)
                })),
        );

        // Non-loopback must be rejected fail-closed.
        let (_non_loopback_tx, non_loopback_rx) = tokio::sync::watch::channel(false);
        let err = spawn_loopback_admin_server(
            "0.0.0.0:0".parse().unwrap(),
            Arc::clone(&registry),
            non_loopback_rx,
        )
        .await
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (addr, handle) =
            spawn_loopback_admin_server("127.0.0.1:0".parse().unwrap(), registry, shutdown_rx)
                .await
                .unwrap();

        arkhe_observability::record_rpc_request(
            "admin-svc",
            "probe_tick",
            "ok",
            std::time::Duration::from_millis(5),
        );

        let (health_status, health_body) = http_get(addr, "/healthz").await;
        assert_eq!(health_status, 200);
        let health_json: serde_json::Value = serde_json::from_str(&health_body).unwrap();
        assert_eq!(health_json["alive"], true);

        let (ready_status, ready_body) = http_get(addr, "/readyz").await;
        assert_eq!(ready_status, 200);
        let ready_json: serde_json::Value = serde_json::from_str(&ready_body).unwrap();
        assert_eq!(ready_json["ready"], true);

        let (metrics_status, metrics_body) = http_get(addr, "/metrics").await;
        assert_eq!(
            metrics_status, 200,
            "admin server must expose /metrics with HTTP 200"
        );
        assert!(
            metrics_body.contains("rpc_requests_total"),
            "Prometheus exposition must include rpc_requests_total, got: {metrics_body}"
        );

        ready.store(false, Ordering::SeqCst);
        let (degraded_status, _) = http_get(addr, "/readyz").await;
        assert_eq!(degraded_status, 503);

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("admin server must shut down gracefully on watch signal")
            .unwrap();
    }

    #[tokio::test]
    async fn admin_server_records_metrics_before_first_scrape() {
        let registry = Arc::new(HealthRegistry::new("admin-eager-svc"));
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (addr, handle) =
            spawn_loopback_admin_server("127.0.0.1:0".parse().unwrap(), registry, shutdown_rx)
                .await
                .unwrap();

        // Emite contador diretamente via `metrics::counter!` antes do primeiro scrape `/metrics`.
        // Sem a instalação eager de `prometheus_handle()` em `admin_router`, este contador seria
        // descartado pelo recorder no-op padrão e ausente no primeiro scrape.
        metrics::counter!(
            "arkhe_admin_startup_before_first_scrape_total",
            "service" => "admin-eager-svc"
        )
        .increment(1);

        let (metrics_status, metrics_body) = http_get(addr, "/metrics").await;
        assert_eq!(
            metrics_status, 200,
            "admin server deve expor /metrics com HTTP 200"
        );
        assert!(
            metrics_body.contains("arkhe_admin_startup_before_first_scrape_total"),
            "primeiro scrape /metrics deve conter métricas emitidas antes do scrape, obtido: {metrics_body}"
        );

        let _ = shutdown_tx.send(true);
        tokio::time::timeout(std::time::Duration::from_secs(2), handle)
            .await
            .expect("admin server deve encerrar graciosamente")
            .unwrap();
    }
}
