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
/// servindo um [`Router`] arbitrário (por exemplo, `router(registry)` instrumentado
/// com `arkhe_observability::instrument_router`).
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SyncHealthCheck;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tower::ServiceExt;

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
}
