use anyhow::Context;
use arkhe_provenance_mcp::{ArkheMcp, ArkheMcpConfig};
use axum::{
    extract::{MatchedPath, Request},
    http::HeaderMap,
    middleware::{self, Next},
    response::Response,
    routing::get,
    Router,
};
use rmcp::transport::streamable_http_server::{
    session::local::LocalSessionManager, StreamableHttpServerConfig, StreamableHttpService,
};
use sqlx::postgres::PgPoolOptions;
use std::net::SocketAddr;
use tokio_util::sync::CancellationToken;
use tracing::Instrument;

fn parse_traceparent(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get("traceparent")?.to_str().ok()?.trim();
    let mut parts = raw.split('-');
    let version = parts.next()?;
    let trace_id = parts.next()?;
    let parent_span_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let is_hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    if !is_hex(version, 2)
        || version.eq_ignore_ascii_case("ff")
        || !is_hex(trace_id, 32)
        || !is_hex(parent_span_id, 16)
        || !is_hex(flags, 2)
        || trace_id.bytes().all(|b| b == b'0')
        || parent_span_id.bytes().all(|b| b == b'0')
    {
        return None;
    }
    Some((
        trace_id.to_ascii_lowercase(),
        parent_span_id.to_ascii_lowercase(),
    ))
}

async fn http_trace_middleware(request: Request, next: Next) -> Response {
    let method = request.method().as_str().to_owned();
    let route = request
        .extensions()
        .get::<MatchedPath>()
        .map(|m| m.as_str().to_owned())
        .unwrap_or_else(|| request.uri().path().to_owned());
    let parsed = parse_traceparent(request.headers());
    let trace_id = parsed.as_ref().map(|(t, _)| t.as_str());
    let parent_span_id = parsed.as_ref().map(|(_, p)| p.as_str());

    let span = tracing::info_span!(
        "http_request",
        http.method = %method,
        http.route = %route,
        trace_id = trace_id,
        parent_span_id = parent_span_id,
    );
    let response = next.run(request).instrument(span.clone()).await;
    let status = response.status().as_u16();
    span.in_scope(|| {
        tracing::info!(
            http.method = %method,
            http.route = %route,
            http.status_code = status,
            trace_id = trace_id,
            parent_span_id = parent_span_id,
            "http request completed"
        );
    });
    response
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,arkhe_provenance_mcp=info".into()),
        )
        .init();

    let database_url = std::env::var("DATABASE_URL").context("DATABASE_URL is required")?;
    let preflight_url =
        std::env::var("ARKHE_PREFLIGHT_URL").context("ARKHE_PREFLIGHT_URL is required")?;
    let price_book_version =
        std::env::var("ARKHE_PRICE_BOOK_VERSION").unwrap_or_else(|_| "phase-a-free-v1".into());
    let port: u16 = std::env::var("PORT")
        .unwrap_or_else(|_| "8080".into())
        .parse()
        .context("PORT must be u16")?;

    let pool = PgPoolOptions::new()
        .max_connections(10)
        .connect(&database_url)
        .await
        .context("failed to connect to PostgreSQL")?;

    // Startup invariant: metering schema must exist before accepting tool calls.
    sqlx::query("SELECT 1 FROM usage_events LIMIT 1")
        .fetch_optional(&pool)
        .await
        .context("usage_events missing; run database migrations first")?;

    let probe_pool = pool.clone();
    let health_registry = std::sync::Arc::new(
        arkhe_health::HealthRegistry::new("arkhe-provenance-mcp").with_check(
            arkhe_health::AsyncHealthCheck::new("postgres", move || {
                let pool = probe_pool.clone();
                async move {
                    arkhe_health::ComponentStatus::from_ready(
                        sqlx::query("SELECT 1").execute(&pool).await.is_ok(),
                    )
                }
            }),
        ),
    );

    let shared = ArkheMcp::new(
        pool,
        preflight_url,
        price_book_version,
        ArkheMcpConfig::from_env(),
    )?;

    let cancellation = CancellationToken::new();
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_cancellation_token(cancellation.child_token());

    let service = StreamableHttpService::new(
        move || Ok(shared.clone()),
        LocalSessionManager::default().into(),
        config,
    );

    let app = Router::new()
        .route("/health", get(|| async { "ok" }))
        .merge(arkhe_health::axum::router(health_registry))
        .nest_service("/mcp", service)
        .layer(middleware::from_fn(http_trace_middleware));

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr).await?;
    tracing::info!(%addr, "Arkhe metered MCP server listening");

    axum::serve(listener, app)
        .with_graceful_shutdown(async move {
            let _ = tokio::signal::ctrl_c().await;
            cancellation.cancel();
        })
        .await?;

    Ok(())
}
