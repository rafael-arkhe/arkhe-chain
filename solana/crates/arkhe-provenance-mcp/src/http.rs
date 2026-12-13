//! Roteador HTTP com sondas `/healthz`, `/health` e `/readyz` para o servidor MCP.

use axum::{
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use serde_json::json;
use sqlx::PgPool;
use std::time::Duration;

/// Timeout padrão das verificações de conectividade com PostgreSQL no `/readyz`.
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone)]
pub struct ProbeState {
    pool: Option<PgPool>,
    timeout: Duration,
}

impl ProbeState {
    pub fn new(pool: Option<PgPool>) -> Self {
        Self {
            pool,
            timeout: DEFAULT_PROBE_TIMEOUT,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }
}

async fn healthz() -> Response {
    (
        StatusCode::OK,
        Json(json!({
            "status": "ok",
            "service": "arkhe-provenance-mcp",
        })),
    )
        .into_response()
}

async fn readyz(State(state): State<ProbeState>) -> Response {
    if let Some(pool) = &state.pool {
        let check =
            tokio::time::timeout(state.timeout, sqlx::query("SELECT 1").execute(pool)).await;
        if !matches!(check, Ok(Ok(_))) {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({
                    "ready": false,
                    "service": "arkhe-provenance-mcp",
                    "postgres": "unavailable",
                })),
            )
                .into_response();
        }
    }
    (
        StatusCode::OK,
        Json(json!({
            "ready": true,
            "service": "arkhe-provenance-mcp",
            "postgres": if state.pool.is_some() { "ready" } else { "absent" },
        })),
    )
        .into_response()
}

/// Constrói as rotas de sondas `/healthz`, `/health` e `/readyz`.
pub fn probe_router(state: ProbeState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/health", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn get_http(addr: std::net::SocketAddr, path: &str) -> (u16, serde_json::Value) {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        let mut raw = String::new();
        stream.read_to_string(&mut raw).await.unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        let status: u16 = head
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let json: serde_json::Value = serde_json::from_str(body.trim()).unwrap();
        (status, json)
    }

    #[tokio::test]
    async fn healthz_and_readyz_handle_healthy_and_unavailable_postgres() {
        // Healthy without DB dependency configured.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = probe_router(ProbeState::new(None));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (status, body) = get_http(addr, "/healthz").await;
        assert_eq!(status, 200);
        assert_eq!(body["status"], "ok");

        let (status, body) = get_http(addr, "/readyz").await;
        assert_eq!(status, 200);
        assert_eq!(body["ready"], true);
        server.abort();

        // Unavailable PostgreSQL must return HTTP 503 without leaking credentials.
        let bad_pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(150))
            .connect_lazy("postgres://postgres:topsecret@127.0.0.1:1/arkhe")
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app =
            probe_router(ProbeState::new(Some(bad_pool)).with_timeout(Duration::from_millis(300)));
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let (status, body) = get_http(addr, "/readyz").await;
        assert_eq!(status, 503);
        assert_eq!(body["ready"], false);
        assert_eq!(body["postgres"], "unavailable");
        assert!(!body.to_string().contains("topsecret"));
        server.abort();
    }
}
