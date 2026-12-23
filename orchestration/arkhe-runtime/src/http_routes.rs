//! Versioned aliases reuse the exact MethodRouter, including handlers/auth.
use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::MethodRouter,
    Router,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

/// Política de cache privado imutável para objetos, evidências e provas endereçados por digest.
pub const CACHE_CONTROL_IMMUTABLE: &str = "private, max-age=31536000, immutable";
/// Política de cache público com revalidação curta para `/public-keys` e `/policy`.
pub const CACHE_CONTROL_PUBLIC_REVALIDATE: &str = "public, max-age=60, must-revalidate";
/// Política de cache privado com revalidação imediata para recibos ainda pendentes.
pub const CACHE_CONTROL_PRIVATE_REVALIDATE: &str = "private, max-age=0, must-revalidate";

/// Calcula um ETag forte entre aspas (`"<sha256_hex>"`) a partir dos bytes exatos da representação.
pub fn strong_etag_from_bytes(bytes: &[u8]) -> String {
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

/// Constrói um ETag forte entre aspas a partir de um digest hexadecimal já calculado (ex.: `policyDigest`).
pub fn strong_etag_from_digest_hex(digest_hex: &str) -> String {
    format!("\"{digest_hex}\"")
}

/// Avalia `If-None-Match` seguindo a comparação fraca definida na RFC 9110 §13.1.2.
pub fn if_none_match_matches(headers: &HeaderMap, strong_etag: &str) -> bool {
    let target = strong_etag.trim();
    if target.is_empty() {
        return false;
    }
    for value in headers.get_all(header::IF_NONE_MATCH) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for candidate in raw.split(',') {
            let trimmed = candidate.trim();
            if trimmed == "*" {
                return true;
            }
            let normalized = trimmed.strip_prefix("W/").unwrap_or(trimmed).trim();
            if normalized == target {
                return true;
            }
        }
    }
    false
}

/// Constrói resposta condicional (`200 OK` ou `304 Not Modified`) com `ETag` e `Cache-Control`.
pub fn conditional_response(
    req_headers: &HeaderMap,
    etag: &str,
    cache_control: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
) -> Response {
    let mut response = if if_none_match_matches(req_headers, etag) {
        (StatusCode::NOT_MODIFIED, Body::empty()).into_response()
    } else {
        let mut ok_resp = (StatusCode::OK, body).into_response();
        ok_resp
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
        ok_resp
    };
    if let Ok(etag_val) = HeaderValue::from_str(etag) {
        response.headers_mut().insert(header::ETAG, etag_val);
    }
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    response
}

/// Serializa payload JSON e constrói resposta condicional (`200 OK` ou `304 Not Modified`)
/// com `ETag` forte (explícito ou SHA-256 dos bytes JSON) e `Cache-Control`.
pub fn conditional_json_response<T: Serialize>(
    req_headers: &HeaderMap,
    explicit_etag: Option<&str>,
    cache_control: &'static str,
    value: &T,
) -> Result<Response, serde_json::Error> {
    let body = serde_json::to_vec(value)?;
    let computed_etag;
    let etag = match explicit_etag {
        Some(tag) => tag,
        None => {
            computed_etag = strong_etag_from_bytes(&body);
            &computed_etag
        }
    };
    Ok(conditional_response(
        req_headers,
        etag,
        cache_control,
        "application/json",
        body,
    ))
}

pub(crate) fn versioned_routes_raw<S: Clone + Send + Sync + 'static>(
    health: MethodRouter<S>,
    work: MethodRouter<S>,
    evidence: MethodRouter<S>,
    objects: MethodRouter<S>,
    retention: MethodRouter<S>,
) -> Router<S> {
    Router::new()
        .route("/health", health.clone())
        .route("/work", work.clone())
        .route("/evidence/{digest}", evidence.clone())
        .route("/objects/{kind}/{digest}", objects.clone())
        .route("/v1/health", health)
        .route("/v1/work", work)
        .route("/v1/evidence/{digest}", evidence)
        .route("/v1/objects/{kind}/{digest}", objects)
        .route("/v1/retention", retention)
}

fn instrument_runtime_routes<S: Clone + Send + Sync + 'static>(
    router: Router<S>,
    service: &'static str,
) -> Router<S> {
    arkhe_telemetry::trace_layer(arkhe_observability::instrument_router(router, service))
}

pub fn versioned_routes<S: Clone + Send + Sync + 'static>(
    health: MethodRouter<S>,
    work: MethodRouter<S>,
    evidence: MethodRouter<S>,
    objects: MethodRouter<S>,
    retention: MethodRouter<S>,
) -> Router<S> {
    instrument_runtime_routes(
        versioned_routes_raw(health, work, evidence, objects, retention),
        "arkhe-runtime",
    )
}

pub(crate) fn calibration_routes_raw<S: Clone + Send + Sync + 'static>(
    predictions: MethodRouter<S>,
    outcomes: MethodRouter<S>,
    pairs: MethodRouter<S>,
    snapshot: MethodRouter<S>,
    assess: MethodRouter<S>,
) -> Router<S> {
    Router::new()
        .route("/v1/calibration/predictions", predictions)
        .route("/v1/calibration/outcomes", outcomes)
        .route("/v1/calibration/pairs", pairs)
        .route("/v1/calibration/cohorts/{cohort}/snapshot", snapshot)
        .route("/v1/calibration/assess", assess)
}

pub fn calibration_routes<S: Clone + Send + Sync + 'static>(
    predictions: MethodRouter<S>,
    outcomes: MethodRouter<S>,
    pairs: MethodRouter<S>,
    snapshot: MethodRouter<S>,
    assess: MethodRouter<S>,
) -> Router<S> {
    instrument_runtime_routes(
        calibration_routes_raw(predictions, outcomes, pairs, snapshot, assess),
        "arkhe-runtime",
    )
}

pub(crate) fn edge_adapter_routes_raw<S: Clone + Send + Sync + 'static>(
    work_simple: MethodRouter<S>,
    cognition_handoff: MethodRouter<S>,
) -> Router<S> {
    Router::new()
        .route("/v1/work/simple", work_simple)
        .route("/v1/cognition/handoff", cognition_handoff)
}

/// Rotas de adaptador de borda (`/v1/work/simple`) e ingestão assíncrona (`/v1/cognition/handoff`).
pub fn edge_adapter_routes<S: Clone + Send + Sync + 'static>(
    work_simple: MethodRouter<S>,
    cognition_handoff: MethodRouter<S>,
) -> Router<S> {
    instrument_runtime_routes(
        edge_adapter_routes_raw(work_simple, cognition_handoff),
        "arkhe-runtime",
    )
}

pub(crate) fn cognition_routes_raw<S: Clone + Send + Sync + 'static>(
    simulate: MethodRouter<S>,
    plan: MethodRouter<S>,
    shadow_rsi: MethodRouter<S>,
    rag_ground: MethodRouter<S>,
) -> Router<S> {
    Router::new()
        .route("/v1/cognition/simulate", simulate)
        .route("/v1/cognition/plan", plan)
        .route("/v1/cognition/shadow-rsi", shadow_rsi)
        .route("/v1/cognition/rag/ground", rag_ground)
}

/// Rotas versionadas e autenticadas dos motores cognitivos determinísticos no `arkhe-runtime`.
pub fn cognition_routes<S: Clone + Send + Sync + 'static>(
    simulate: MethodRouter<S>,
    plan: MethodRouter<S>,
    shadow_rsi: MethodRouter<S>,
    rag_ground: MethodRouter<S>,
) -> Router<S> {
    instrument_runtime_routes(
        cognition_routes_raw(simulate, plan, shadow_rsi, rag_ground),
        "arkhe-runtime",
    )
}

/// Instrumenta um `Router` Axum finalizado com o endpoint `/metrics` (Prometheus)
/// e a camada de spans HTTP/OTLP com propagação de `trace_id` e `workload_id` operacional.
pub fn instrument_with_metrics(router: Router, service: &'static str) -> Router {
    instrument_runtime_routes(router, service)
}
