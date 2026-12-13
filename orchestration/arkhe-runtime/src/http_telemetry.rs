//! Low-cardinality HTTP Prometheus metrics for `arkhe-runtime` routers.
//! Uses matched Axum route templates (`unmatched` fallback) to keep cardinality bounded.

use axum::{
    extract::{MatchedPath, Request, State},
    middleware::{self, Next},
    response::Response,
    routing::get,
    Router,
};
use axum_prometheus::{EndpointLabel, PrometheusMetricLayerBuilder};
use metrics_exporter_prometheus::{Matcher, PrometheusBuilder, PrometheusHandle};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    sync::{Arc, Mutex, OnceLock},
    time::Instant,
};

pub const HTTP_DURATION_BUCKETS: &[f64] = &[
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
];

fn normalize_method(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => "_OTHER",
    }
}

fn metrics_handle() -> &'static PrometheusHandle {
    static HANDLE: OnceLock<PrometheusHandle> = OnceLock::new();
    HANDLE.get_or_init(|| {
        PrometheusBuilder::new()
            .set_buckets_for_metric(
                Matcher::Full("axum_http_requests_duration_seconds".into()),
                HTTP_DURATION_BUCKETS,
            )
            .expect("valid axum histogram buckets")
            .set_buckets_for_metric(
                Matcher::Full("http_request_duration_seconds".into()),
                HTTP_DURATION_BUCKETS,
            )
            .expect("valid http histogram buckets")
            .install_recorder()
            .expect("metrics recorder already installed")
    })
}

async fn record_http_slo_metrics(request: Request, next: Next) -> Response {
    let endpoint = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("unmatched")
        .to_string();
    let method = normalize_method(request.method().as_str());
    let start = Instant::now();
    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();
    let elapsed_secs = start.elapsed().as_secs_f64();

    metrics::counter!(
        "http_requests_total",
        "method" => method,
        "endpoint" => endpoint.clone(),
        "status" => status.clone(),
    )
    .increment(1);
    metrics::histogram!(
        "http_request_duration_seconds",
        "method" => method,
        "endpoint" => endpoint,
        "status" => status,
    )
    .record(elapsed_secs);

    response
}

/// Attach Axum Prometheus middleware and `GET /metrics` exposition to a router.
/// Matches the `apps/arkhe-ask/src/telemetry.rs` pattern with `unmatched` fallback.
pub fn instrument<S: Clone + Send + Sync + 'static>(app: Router<S>) -> Router<S> {
    let handle = metrics_handle().clone();
    let layer = PrometheusMetricLayerBuilder::new()
        .with_endpoint_label_type(EndpointLabel::MatchedPathWithFallbackFn(|_| {
            "unmatched".into()
        }))
        .build();
    app.route(
        "/metrics",
        get(move || {
            let handle = handle.clone();
            async move {
                handle.run_upkeep();
                (
                    [(
                        axum::http::header::CONTENT_TYPE,
                        "text/plain; version=0.0.4; charset=utf-8",
                    )],
                    handle.render(),
                )
            }
        }),
    )
    .layer(layer)
    .layer(middleware::from_fn(record_http_slo_metrics))
}

#[derive(Debug, Default)]
struct LatencyHistogram {
    buckets: [u64; 12],
    count: u64,
    sum_secs: f64,
}

impl LatencyHistogram {
    fn observe(&mut self, secs: f64) {
        self.count += 1;
        self.sum_secs += secs;
        for (idx, bound) in HTTP_DURATION_BUCKETS.iter().enumerate() {
            if secs <= *bound {
                self.buckets[idx] += 1;
            }
        }
    }
}

#[derive(Debug, Default)]
struct HttpMetricsInner {
    requests: BTreeMap<(&'static str, String, u16), u64>,
    durations: BTreeMap<(&'static str, String), LatencyHistogram>,
}

/// Scoped, bounded-cardinality HTTP metrics registry for services that render
/// their own Prometheus text exposition (such as authenticated `/v1/solana/swap/metrics`).
#[derive(Debug, Default)]
pub struct HttpMetrics {
    inner: Mutex<HttpMetricsInner>,
}

fn escape_label_value(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

impl HttpMetrics {
    pub fn record(&self, method: &str, endpoint: &str, status: u16, duration_secs: f64) {
        let method = normalize_method(method);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *guard
            .requests
            .entry((method, endpoint.to_string(), status))
            .or_insert(0) += 1;
        guard
            .durations
            .entry((method, endpoint.to_string()))
            .or_default()
            .observe(duration_secs);
    }

    pub fn render_prometheus(&self) -> String {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = String::new();
        out.push_str(
            "# HELP http_requests_total Total HTTP requests handled by method, matched endpoint, and status.\n\
             # TYPE http_requests_total counter\n",
        );
        for ((method, endpoint, status), count) in &guard.requests {
            let ep = escape_label_value(endpoint);
            let _ = writeln!(
                out,
                "http_requests_total{{method=\"{method}\",endpoint=\"{ep}\",status=\"{status}\"}} {count}"
            );
        }
        out.push_str(
            "# HELP http_request_duration_seconds HTTP request latency in seconds by method and matched endpoint.\n\
             # TYPE http_request_duration_seconds histogram\n",
        );
        for ((method, endpoint), hist) in &guard.durations {
            let ep = escape_label_value(endpoint);
            for (idx, bound) in HTTP_DURATION_BUCKETS.iter().enumerate() {
                let _ = writeln!(
                    out,
                    "http_request_duration_seconds_bucket{{method=\"{method}\",endpoint=\"{ep}\",le=\"{bound}\"}} {}",
                    hist.buckets[idx]
                );
            }
            let _ = writeln!(
                out,
                "http_request_duration_seconds_bucket{{method=\"{method}\",endpoint=\"{ep}\",le=\"+Inf\"}} {}",
                hist.count
            );
            let _ = writeln!(
                out,
                "http_request_duration_seconds_sum{{method=\"{method}\",endpoint=\"{ep}\"}} {:.6}",
                hist.sum_secs
            );
            let _ = writeln!(
                out,
                "http_request_duration_seconds_count{{method=\"{method}\",endpoint=\"{ep}\"}} {}",
                hist.count
            );
        }
        out
    }
}

/// Axum middleware recording bounded-cardinality HTTP counters and latency histograms
/// into a scoped [`HttpMetrics`] registry.
pub async fn scoped_http_metrics_middleware(
    State(metrics): State<Arc<HttpMetrics>>,
    request: Request,
    next: Next,
) -> Response {
    let endpoint = request
        .extensions()
        .get::<MatchedPath>()
        .map(MatchedPath::as_str)
        .unwrap_or("unmatched")
        .to_string();
    let method = request.method().as_str().to_string();
    let start = Instant::now();
    let response = next.run(request).await;
    metrics.record(
        &method,
        &endpoint,
        response.status().as_u16(),
        start.elapsed().as_secs_f64(),
    );
    response
}
