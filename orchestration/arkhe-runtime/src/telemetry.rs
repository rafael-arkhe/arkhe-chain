//! Inicialização leve de logs JSON estruturados e correlação W3C `traceparent` para `arkhe-runtime`.
//!
//! Query strings, corpos de requisição, JWTs e tokens secretos nunca são registrados nos campos de log.

use axum::{
    extract::{MatchedPath, Request},
    http::HeaderMap,
    middleware::Next,
    response::Response,
};
use tracing::Instrument;
use tracing_subscriber::EnvFilter;

/// Inicializa o subscriber `tracing` em formato JSON delimitado por nova linha em `stdout`.
pub fn init_json_logging(default_filter: &str) {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter));
    let _ = tracing_subscriber::fmt()
        .json()
        .flatten_event(true)
        .with_current_span(true)
        .with_span_list(false)
        .with_env_filter(filter)
        .try_init();
}

/// Extrai `(trace_id, parent_span_id)` de um cabeçalho W3C `traceparent` válido.
pub fn parse_traceparent(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get("traceparent")?.to_str().ok()?.trim();
    parse_traceparent_str(raw)
}

/// Analisa uma string W3C `traceparent` (`00-<32hex>-<16hex>-<2hex>`).
pub fn parse_traceparent_str(raw: &str) -> Option<(String, String)> {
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
    {
        return None;
    }
    if trace_id.bytes().all(|b| b == b'0') || parent_span_id.bytes().all(|b| b == b'0') {
        return None;
    }

    Some((
        trace_id.to_ascii_lowercase(),
        parent_span_id.to_ascii_lowercase(),
    ))
}

/// Middleware Axum que anexa `trace_id` e `parent_span_id` ao span raiz da requisição HTTP.
pub async fn http_trace_middleware(request: Request, next: Next) -> Response {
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
