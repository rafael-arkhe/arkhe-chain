//! Exchanges a Creem license key for an offline `arkhe/entitlement/v1` token.
//! Holds the Creem secret API key and the Ed25519 signing key; neither ever
//! reaches the CLI. Creem enforces activation limits; this service only signs.

use anyhow::Context;
use arkhe_verify_core::{
    entitlement::{self, Entitlement, PROFILE},
    parse_json_value_no_duplicate_keys, StrictJsonParseError,
};
use axum::{
    body::Bytes,
    extract::{FromRequest, MatchedPath, Request, State},
    http::{header, HeaderMap, StatusCode},
    middleware::{self, Next},
    response::Response,
    routing::{get, post},
    Json, Router,
};
use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use serde::{de::DeserializeOwned, Deserialize};
use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tracing::Instrument;

#[derive(Parser)]
#[command(name = "arkhe-license-issuer")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print a new signing seed (keep secret) and its public key (bake into the CLI).
    Keygen,
    /// Serve POST /v1/activate using the environment configuration.
    Serve,
    /// Sign an entitlement by hand for an air-gapped customer.
    Sign {
        #[arg(long)]
        product: String,
        #[arg(long)]
        tier: String,
        #[arg(long)]
        license_id: String,
        #[arg(long, default_value = "manual")]
        instance_id: String,
        #[arg(long, default_value = "prod")]
        mode: String,
        /// Unix seconds; omit for no expiry.
        #[arg(long)]
        expires_at: Option<u64>,
    },
}

const MAX_CREEM_RESPONSE_BYTES: usize = 64 * 1024;
const CREEM_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CREEM_REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

fn is_loopback_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<std::net::IpAddr>()
        .is_ok_and(arkhe_core::egress::is_loopback_ip)
}

fn validate_creem_base(raw: &str) -> anyhow::Result<String> {
    let trimmed = raw.trim();
    anyhow::ensure!(!trimmed.is_empty(), "CREEM_API_BASE must not be empty");
    let url = reqwest::Url::parse(trimmed).context("invalid CREEM_API_BASE URL")?;
    anyhow::ensure!(
        url.username().is_empty() && url.password().is_none(),
        "CREEM_API_BASE must not contain embedded credentials"
    );
    anyhow::ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "CREEM_API_BASE must not contain query or fragment"
    );
    let host = url
        .host_str()
        .context("CREEM_API_BASE must include a host")?;
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    let lower = bare.trim_end_matches('.').to_ascii_lowercase();
    anyhow::ensure!(
        !lower.is_empty() && !arkhe_core::egress::is_metadata_hostname(&lower),
        "CREEM_API_BASE targets forbidden metadata host"
    );
    if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        arkhe_core::egress::validate_outbound_ip(ip, true)
            .map_err(|reason| anyhow::anyhow!("CREEM_API_BASE targets forbidden IP: {reason}"))?;
    }
    match url.scheme() {
        "https" => {}
        "http" => {
            anyhow::ensure!(
                is_loopback_host(host),
                "CREEM_API_BASE requires https:// (http:// is allowed only for local loopback)"
            );
        }
        scheme => anyhow::bail!("unsupported CREEM_API_BASE scheme: {scheme}"),
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

pub struct Config {
    pub creem_base: String,
    pub creem_key: String,
    pub signing: SigningKey,
    /// Creem product id -> (product, tier).
    pub products: HashMap<String, (String, String)>,
}

impl Config {
    fn from_env() -> anyhow::Result<Self> {
        let products = std::env::var("ARKHE_LICENSE_PRODUCTS")
            .context("ARKHE_LICENSE_PRODUCTS (prod_x=p1:personal,...)")?;
        let creem_base = validate_creem_base(
            &std::env::var("CREEM_API_BASE").unwrap_or_else(|_| "https://api.creem.io".into()),
        )?;
        Ok(Self {
            creem_base,
            creem_key: std::env::var("CREEM_API_KEY").context("CREEM_API_KEY")?,
            signing: signing_key_from_env()?,
            products: parse_products(&products)?,
        })
    }
}

fn signing_key_from_env() -> anyhow::Result<SigningKey> {
    let seed: [u8; 32] = hex::decode(
        std::env::var("ARKHE_LICENSE_SIGNING_KEY").context("ARKHE_LICENSE_SIGNING_KEY")?,
    )?
    .try_into()
    .map_err(|_| anyhow::anyhow!("ARKHE_LICENSE_SIGNING_KEY must be 32 bytes hex"))?;
    Ok(SigningKey::from_bytes(&seed))
}

pub fn parse_products(spec: &str) -> anyhow::Result<HashMap<String, (String, String)>> {
    spec.split(',')
        .filter(|s| !s.trim().is_empty())
        .map(|entry| {
            let (id, rest) = entry
                .trim()
                .split_once('=')
                .context("expected id=product:tier")?;
            let (product, tier) = rest.split_once(':').context("expected product:tier")?;
            anyhow::ensure!(entitlement::TIERS.contains(&tier), "unknown tier {tier}");
            Ok((id.into(), (product.into(), tier.into())))
        })
        .collect()
}

/// Subset of Creem's `LicenseEntity` the issuer relies on.
#[derive(Deserialize)]
pub struct CreemLicense {
    pub id: String,
    pub mode: String,
    pub product_id: String,
    pub status: String,
    pub expires_at: Option<String>,
    pub instance: Option<CreemInstance>,
}
#[derive(Deserialize)]
pub struct CreemInstance {
    pub id: String,
    pub status: String,
}

/// Pure mapping from an activated Creem license to a signed token.
pub fn issue(
    license: &CreemLicense,
    cfg: &Config,
    now: u64,
) -> Result<entitlement::Token, &'static str> {
    let instance = license
        .instance
        .as_ref()
        .filter(|i| i.status == "active")
        .ok_or("license has no active instance")?;
    if license.status != "active" {
        return Err("license is not active");
    }
    let (product, tier) = cfg
        .products
        .get(&license.product_id)
        .ok_or("license product is not sold as an Arkhe kit")?;
    let expires_at = match &license.expires_at {
        None => None,
        Some(s) => Some(
            chrono::DateTime::parse_from_rfc3339(s)
                .map_err(|_| "unparseable license expiry")?
                .timestamp()
                .try_into()
                .map_err(|_| "license expiry before epoch")?,
        ),
    };
    if now == 0 {
        return Err("clock unavailable");
    }
    let e = Entitlement {
        profile: PROFILE.into(),
        product: product.clone(),
        tier: tier.clone(),
        mode: if license.mode == "prod" {
            "prod"
        } else {
            "test"
        }
        .into(),
        license_id: license.id.clone(),
        instance_id: instance.id.clone(),
        issued_at: now,
        expires_at,
        key_id: hex::encode(cfg.signing.verifying_key().to_bytes()),
    };
    entitlement::sign(&e, &cfg.signing)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivateRequest {
    key: String,
    instance_name: String,
}

/// Faz parsing JSON estrito (F0.1, sem chaves duplicadas) da resposta `CreemLicense`.
fn parse_creem_license(body: &[u8]) -> Result<CreemLicense, &'static str> {
    let value = parse_json_value_no_duplicate_keys(body).map_err(|err| match err {
        StrictJsonParseError::DuplicateKey(_) => "duplicate JSON key in provider response",
        StrictJsonParseError::MaxDepthExceeded { .. } => {
            "provider response JSON exceeds maximum depth"
        }
        StrictJsonParseError::TrailingData(_) => "trailing data in provider response JSON",
        StrictJsonParseError::Syntax(_) => "invalid JSON in provider response",
    })?;
    serde_json::from_value(value).map_err(|_| "unexpected provider response")
}

type Reply = (StatusCode, Json<serde_json::Value>);

fn refuse(code: StatusCode, msg: &str) -> Reply {
    (code, Json(serde_json::json!({ "error": msg })))
}

/// Extrator Axum JSON estrito que exige `Content-Type: application/json`,
/// respeita `DefaultBodyLimit` e rejeita chaves duplicadas em qualquer nível
/// via [`arkhe_verify_core::parse_json_value_no_duplicate_keys`].
pub struct StrictJson<T>(pub T);

fn is_json_content_type(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers.get(header::CONTENT_TYPE) else {
        return false;
    };
    let Ok(raw) = content_type.to_str() else {
        return false;
    };
    let essence = raw.split(';').next().unwrap_or("").trim();
    if essence.eq_ignore_ascii_case("application/json") {
        return true;
    }
    if let Some((ty, sub)) = essence.split_once('/') {
        ty.eq_ignore_ascii_case("application")
            && sub.rsplit_once('+').is_some_and(|(prefix, suffix)| {
                !prefix.is_empty() && suffix.eq_ignore_ascii_case("json")
            })
    } else {
        false
    }
}

impl<S, T> FromRequest<S> for StrictJson<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = Reply;

    async fn from_request(req: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !is_json_content_type(req.headers()) {
            return Err(refuse(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "Content-Type must be application/json",
            ));
        }

        let bytes = Bytes::from_request(req, state)
            .await
            .map_err(|rejection| refuse(rejection.status(), "invalid request body"))?;

        let value = parse_json_value_no_duplicate_keys(&bytes).map_err(|err| match err {
            StrictJsonParseError::DuplicateKey(_) => {
                refuse(StatusCode::BAD_REQUEST, "duplicate JSON key")
            }
            StrictJsonParseError::MaxDepthExceeded { .. } => {
                refuse(StatusCode::BAD_REQUEST, "JSON nesting depth exceeded")
            }
            StrictJsonParseError::TrailingData(_) => {
                refuse(StatusCode::BAD_REQUEST, "trailing data in JSON payload")
            }
            StrictJsonParseError::Syntax(_) => {
                refuse(StatusCode::BAD_REQUEST, "invalid JSON payload")
            }
        })?;

        let parsed = serde_json::from_value::<T>(value).map_err(|err| {
            let status = if err.is_data() {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::BAD_REQUEST
            };
            refuse(status, "invalid JSON payload")
        })?;

        Ok(Self(parsed))
    }
}

fn current_unix_secs_from(now: SystemTime) -> Result<u64, &'static str> {
    let secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock before unix epoch")?;
    if secs == 0 {
        return Err("clock unavailable");
    }
    Ok(secs)
}

/// Retorna o timestamp Unix atual em segundos ou erro fail-closed se o relógio
/// do sistema estiver anterior à época Unix ou igual a zero.
pub fn current_unix_secs() -> Result<u64, &'static str> {
    current_unix_secs_from(SystemTime::now())
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, &'static str> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err("provider response exceeds size limit");
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|_| "failed to read provider response body")?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err("provider response exceeds size limit");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn activate(
    State((cfg, http)): State<(Arc<Config>, reqwest::Client)>,
    StrictJson(req): StrictJson<ActivateRequest>,
) -> Reply {
    let key = req.key.trim();
    let name: String = req.instance_name.chars().take(64).collect();
    if key.is_empty() || key.len() > 128 || name.trim().is_empty() {
        return refuse(
            StatusCode::BAD_REQUEST,
            "key and instance_name are required",
        );
    }
    let resp = http
        .post(format!("{}/v1/licenses/activate", cfg.creem_base))
        .header("x-api-key", &cfg.creem_key)
        .json(&serde_json::json!({ "key": key, "instance_name": name }))
        .send()
        .await;
    let resp = match resp {
        Ok(r) => r,
        Err(_) => return refuse(StatusCode::BAD_GATEWAY, "checkout provider unreachable"),
    };
    match resp.status().as_u16() {
        200..=299 => {}
        400 | 404 => return refuse(StatusCode::FORBIDDEN, "license key not accepted"),
        // Includes activation-limit refusals; the provider's text is not echoed.
        403 | 409 | 422 => return refuse(StatusCode::FORBIDDEN, "license cannot be activated"),
        s => {
            tracing::warn!(status = s, "creem activate returned unexpected status");
            return refuse(StatusCode::BAD_GATEWAY, "checkout provider error");
        }
    }
    let body = match read_bounded_body(resp, MAX_CREEM_RESPONSE_BYTES).await {
        Ok(b) => b,
        Err(reason) => {
            tracing::warn!(reason, "creem activate response rejected");
            return refuse(StatusCode::BAD_GATEWAY, "unexpected provider response");
        }
    };
    let license = match parse_creem_license(&body) {
        Ok(l) => l,
        Err(reason) => {
            tracing::warn!(reason, "creem activate response rejected");
            return refuse(StatusCode::BAD_GATEWAY, "unexpected provider response");
        }
    };
    let now = match current_unix_secs() {
        Ok(ts) => ts,
        Err(msg) => {
            tracing::error!(reason = msg, "system clock unavailable");
            return refuse(StatusCode::SERVICE_UNAVAILABLE, msg);
        }
    };
    match issue(&license, &cfg, now) {
        Ok(token) => (StatusCode::OK, Json(serde_json::to_value(token).unwrap())),
        Err(msg) => refuse(StatusCode::FORBIDDEN, msg),
    }
}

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

async fn healthz() -> Reply {
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "status": "ok",
            "service": "arkhe-license-issuer",
        })),
    )
}

async fn readyz(State((cfg, _http)): State<(Arc<Config>, reqwest::Client)>) -> Reply {
    let probe = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        !cfg.products.is_empty()
            && !cfg.creem_key.trim().is_empty()
            && validate_creem_base(&cfg.creem_base).is_ok()
            && cfg.signing.verifying_key().to_bytes() != [0u8; 32]
    })
    .await;

    match probe {
        Ok(true) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ready": true,
                "service": "arkhe-license-issuer",
                "products_count": cfg.products.len(),
            })),
        ),
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ready": false,
                "service": "arkhe-license-issuer",
                "config": "unavailable",
            })),
        ),
    }
}

pub fn router(cfg: Arc<Config>) -> anyhow::Result<Router> {
    let allow_loopback = reqwest::Url::parse(&cfg.creem_base)
        .ok()
        .and_then(|u| u.host_str().map(is_loopback_host))
        .unwrap_or(false);
    let http = arkhe_core::egress::build_hardened_http_client(
        CREEM_REQUEST_TIMEOUT,
        CREEM_CONNECT_TIMEOUT,
        allow_loopback,
    )
    .context("failed to build hardened Creem HTTP client")?;
    let app = Router::new()
        .route("/v1/activate", post(activate))
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .layer(axum::extract::DefaultBodyLimit::max(4096))
        .layer(middleware::from_fn(http_trace_middleware))
        .with_state((cfg, http));
    Ok(arkhe_observability::instrument_router(
        app,
        "arkhe-license-issuer",
    ))
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Keygen => {
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).map_err(|e| anyhow::anyhow!("{e}"))?;
            let key = SigningKey::from_bytes(&seed);
            println!("ARKHE_LICENSE_SIGNING_KEY={}", hex::encode(seed));
            println!(
                "ARKHE_LICENSE_PUBKEYS={}",
                hex::encode(key.verifying_key().to_bytes())
            );
        }
        Command::Sign {
            product,
            tier,
            license_id,
            instance_id,
            mode,
            expires_at,
        } => {
            let signing = signing_key_from_env()?;
            let e = Entitlement {
                profile: PROFILE.into(),
                product,
                tier,
                mode,
                license_id,
                instance_id,
                issued_at: current_unix_secs().map_err(anyhow::Error::msg)?,
                expires_at,
                key_id: hex::encode(signing.verifying_key().to_bytes()),
            };
            let token = entitlement::sign(&e, &signing).map_err(anyhow::Error::msg)?;
            println!("{}", serde_json::to_string(&token)?);
        }
        Command::Serve => {
            let telemetry =
                arkhe_telemetry::init("arkhe-license-issuer", "info,arkhe_license_issuer=info")
                    .await
                    .map_err(anyhow::Error::msg)?;
            let cfg = Arc::new(Config::from_env()?);
            let listen =
                std::env::var("ARKHE_ISSUER_LISTEN").unwrap_or_else(|_| "127.0.0.1:8790".into());
            let listener = tokio::net::TcpListener::bind(&listen).await?;
            tracing::info!(
                %listen,
                creem_base = %cfg.creem_base,
                "arkhe-license-issuer listening"
            );
            axum::serve(listener, arkhe_telemetry::instrument(router(cfg)?))
                .with_graceful_shutdown(arkhe_telemetry::shutdown_signal())
                .await?;
            telemetry.shutdown().await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use reqwest::redirect::Policy;

    fn cfg(base: String) -> Config {
        Config {
            creem_base: base,
            creem_key: "creem_test_mock".into(),
            signing: SigningKey::from_bytes(&[5; 32]),
            products: parse_products("prod_team=p1:team").unwrap(),
        }
    }
    fn license(product: &str, status: &str, instance: Option<&str>) -> CreemLicense {
        CreemLicense {
            id: "lic_1".into(),
            mode: "test".into(),
            product_id: product.into(),
            status: status.into(),
            expires_at: Some("2030-01-01T00:00:00.000Z".into()),
            instance: instance.map(|s| CreemInstance {
                id: "ins_1".into(),
                status: s.into(),
            }),
        }
    }

    #[test]
    fn maps_active_license_to_verifiable_token() {
        let c = cfg(String::new());
        let t = issue(
            &license("prod_team", "active", Some("active")),
            &c,
            1_800_000_000,
        )
        .unwrap();
        let pk = c.signing.verifying_key().to_bytes();
        let e = entitlement::verify(&serde_json::to_vec(&t).unwrap(), &[pk], 1_800_000_000, true)
            .unwrap();
        assert_eq!((e.tier.as_str(), e.mode.as_str()), ("team", "test"));
        assert_eq!(e.expires_at, Some(1_893_456_000));
    }

    #[test]
    fn refuses_unknown_products_and_inactive_licenses() {
        let c = cfg(String::new());
        assert!(issue(&license("prod_other", "active", Some("active")), &c, 0).is_err());
        assert!(issue(&license("prod_team", "disabled", Some("active")), &c, 0).is_err());
        assert!(issue(&license("prod_team", "active", Some("deactivated")), &c, 0).is_err());
        assert!(issue(&license("prod_team", "active", None), &c, 0).is_err());
        assert!(parse_products("prod_x=p1:enterprise").is_err());
    }

    /// Full HTTP path against a mock Creem that checks the secret header.
    #[tokio::test]
    async fn activate_endpoint_round_trip_with_mock_creem() {
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicBool, Ordering};

        fn active_license_json(instance_name: serde_json::Value) -> serde_json::Value {
            serde_json::json!({
                "id": "lic_1", "mode": "test", "object": "license", "product_id": "prod_team",
                "status": "active", "key": "GOOD-KEY", "activation": 1, "activation_limit": 3,
                "expires_at": null, "created_at": "2026-10-29T00:00:00.000Z",
                "instance": { "id": "ins_9", "mode": "test", "object": "license-instance",
                    "name": instance_name, "status": "active",
                    "created_at": "2026-10-29T00:00:00.000Z" }
            })
        }

        async fn mock(
            headers: axum::http::HeaderMap,
            Json(b): Json<serde_json::Value>,
        ) -> Response {
            if headers.get("x-api-key").map(|v| v.as_bytes()) != Some(b"creem_test_mock") {
                return (StatusCode::UNAUTHORIZED, Json(serde_json::json!({}))).into_response();
            }
            if b["key"] == "REDIRECT-KEY" {
                return (
                    StatusCode::FOUND,
                    [(axum::http::header::LOCATION, "/v1/licenses/redirected")],
                    Json(serde_json::json!({})),
                )
                    .into_response();
            }
            if b["key"] != "GOOD-KEY" {
                return (StatusCode::NOT_FOUND, Json(serde_json::json!({}))).into_response();
            }
            (
                StatusCode::OK,
                Json(active_license_json(b["instance_name"].clone())),
            )
                .into_response()
        }

        let redirect_followed = Arc::new(AtomicBool::new(false));
        let redirect_flag = Arc::clone(&redirect_followed);
        let redirect_target = move || {
            let flag = Arc::clone(&redirect_flag);
            async move {
                flag.store(true, Ordering::SeqCst);
                (
                    StatusCode::OK,
                    Json(active_license_json(serde_json::json!("redirected"))),
                )
            }
        };

        let creem = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let creem_addr = creem.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                creem,
                Router::new()
                    .route("/v1/licenses/activate", post(mock))
                    .route(
                        "/v1/licenses/redirected",
                        get(redirect_target.clone()).post(redirect_target),
                    ),
            )
            .await
            .unwrap()
        });
        let creem_base = validate_creem_base(&format!("http://{creem_addr}")).unwrap();
        let c = Arc::new(cfg(creem_base));
        let pk = c.signing.verifying_key().to_bytes();
        let issuer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer_addr = issuer.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(issuer, router(c).unwrap()).await.unwrap() });

        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap();
        let call = |key: &'static str| {
            http.post(format!("http://{issuer_addr}/v1/activate"))
                .json(&serde_json::json!({ "key": key, "instance_name": "ci" }))
                .send()
        };
        let ok = call("GOOD-KEY").await.unwrap();
        assert_eq!(ok.status(), 200);
        let e =
            entitlement::verify(&ok.bytes().await.unwrap(), &[pk], 1_900_000_000, true).unwrap();
        assert_eq!((e.instance_id.as_str(), e.expires_at), ("ins_9", None));
        assert_eq!(call("BAD-KEY").await.unwrap().status(), 403);

        let redirected = call("REDIRECT-KEY").await.unwrap();
        assert_eq!(redirected.status(), StatusCode::BAD_GATEWAY);
        assert!(
            !redirect_followed.load(Ordering::SeqCst),
            "issuer HTTP client must not follow 302 redirects"
        );

        let unknown_field = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .json(&serde_json::json!({
                "key": "GOOD-KEY",
                "instance_name": "ci",
                "unexpected_field": true
            }))
            .send()
            .await
            .unwrap();
        assert_ne!(unknown_field.status(), StatusCode::OK);
        assert_eq!(unknown_field.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn rejects_creem_redirect_oversized_body_and_unknown_fields() {
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicBool, Ordering};

        // 1. Validação de CREEM_API_BASE (rejeita HTTP não-loopback, SSRF/IPs privados/metadata e credenciais embutidas).
        assert!(validate_creem_base("http://169.254.169.254").is_err());
        assert!(validate_creem_base("https://169.254.169.254").is_err());
        assert!(validate_creem_base("https://10.0.0.1").is_err());
        assert!(validate_creem_base("https://172.16.0.1").is_err());
        assert!(validate_creem_base("https://192.168.1.1").is_err());
        assert!(validate_creem_base("https://100.64.0.1").is_err());
        assert!(validate_creem_base("https://[fe80::1]").is_err());
        assert!(validate_creem_base("https://[fc00::1]").is_err());
        assert!(validate_creem_base("https://[fd00:ec2::254]").is_err());
        assert!(validate_creem_base("https://[::ffff:169.254.169.254]").is_err());
        assert!(validate_creem_base("https://metadata.google.internal").is_err());
        assert!(validate_creem_base("https://metadata.aws.internal").is_err());
        assert!(validate_creem_base("https://user:pass@api.creem.io").is_err());
        assert!(validate_creem_base("https://user@api.creem.io").is_err());
        assert!(validate_creem_base("ftp://api.creem.io").is_err());
        assert!(validate_creem_base("https://api.creem.io/?q=1").is_err());
        assert_eq!(
            validate_creem_base("https://api.creem.io/").unwrap(),
            "https://api.creem.io"
        );
        assert_eq!(
            validate_creem_base("http://127.0.0.1:8790/").unwrap(),
            "http://127.0.0.1:8790"
        );
        assert_eq!(
            validate_creem_base("http://localhost:8790").unwrap(),
            "http://localhost:8790"
        );

        // 2. Destino de redirect que detecta qualquer vazamento de x-api-key ou seguimento 302.
        let redirect_target_hit = Arc::new(AtomicBool::new(false));
        let sink_flag = redirect_target_hit.clone();
        let sink = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let sink_addr = sink.local_addr().unwrap();
        let sink_server = tokio::spawn(async move {
            let app = Router::new().route(
                "/steal",
                get({
                    let f = sink_flag.clone();
                    move || {
                        let f = f.clone();
                        async move {
                            f.store(true, Ordering::SeqCst);
                            StatusCode::OK
                        }
                    }
                })
                .post({
                    let f = sink_flag.clone();
                    move || {
                        let f = f.clone();
                        async move {
                            f.store(true, Ordering::SeqCst);
                            StatusCode::OK
                        }
                    }
                }),
            );
            let _ = axum::serve(sink, app).await;
        });

        let redirect_url = format!("http://{sink_addr}/steal");
        let creem = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let creem_addr = creem.local_addr().unwrap();
        let creem_server = tokio::spawn(async move {
            let app = Router::new().route(
                "/v1/licenses/activate",
                post({
                    let redirect_url = redirect_url.clone();
                    move |Json(b): Json<serde_json::Value>| {
                        let redirect_url = redirect_url.clone();
                        async move {
                            match b["key"].as_str() {
                                Some("REDIRECT-KEY") => (
                                    StatusCode::FOUND,
                                    [(axum::http::header::LOCATION, redirect_url)],
                                )
                                    .into_response(),
                                Some("OVERSIZED-KEY") => {
                                    let padding = "A".repeat(MAX_CREEM_RESPONSE_BYTES + 1024);
                                    (
                                        StatusCode::OK,
                                        Json(serde_json::json!({
                                            "id": "lic_big",
                                            "mode": "test",
                                            "product_id": "prod_team",
                                            "status": "active",
                                            "expires_at": null,
                                            "instance": { "id": "ins_big", "status": "active" },
                                            "padding": padding,
                                        })),
                                    )
                                        .into_response()
                                }
                                Some("GOOD-KEY") => (
                                    StatusCode::OK,
                                    Json(serde_json::json!({
                                        "id": "lic_1",
                                        "mode": "test",
                                        "product_id": "prod_team",
                                        "status": "active",
                                        "expires_at": null,
                                        "instance": { "id": "ins_1", "status": "active" }
                                    })),
                                )
                                    .into_response(),
                                _ => StatusCode::NOT_FOUND.into_response(),
                            }
                        }
                    }
                }),
            );
            let _ = axum::serve(creem, app).await;
        });

        let creem_base = validate_creem_base(&format!("http://{creem_addr}")).unwrap();
        let c = Arc::new(cfg(creem_base));
        let issuer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer_addr = issuer.local_addr().unwrap();
        let issuer_server = tokio::spawn(async move {
            let _ = axum::serve(issuer, router(c).unwrap()).await;
        });

        let http = arkhe_core::egress::build_hardened_http_client(
            CREEM_REQUEST_TIMEOUT,
            CREEM_CONNECT_TIMEOUT,
            true,
        )
        .unwrap();

        // 1b. SafeEgressResolver com allow_loopback=false bloqueia resolução DNS para localhost.
        let strict_http = arkhe_core::egress::build_hardened_http_client(
            CREEM_REQUEST_TIMEOUT,
            CREEM_CONNECT_TIMEOUT,
            false,
        )
        .unwrap();
        assert!(
            strict_http
                .get(format!("http://localhost:{}/healthz", issuer_addr.port()))
                .send()
                .await
                .is_err(),
            "build_hardened_http_client(..., false) deve bloquear localhost via SafeEgressResolver"
        );

        // 2a. Redirect 302 não pode ser seguido nem vazar x-api-key.
        let redir_resp = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .json(&serde_json::json!({ "key": "REDIRECT-KEY", "instance_name": "ci" }))
            .send()
            .await
            .unwrap();
        assert_eq!(redir_resp.status(), StatusCode::BAD_GATEWAY);
        assert!(
            !redirect_target_hit.load(Ordering::SeqCst),
            "issuer não deve seguir redirect 302 do provedor Creem"
        );

        // 3. Corpo Creem > 64 KiB deve ser rejeitado fail-closed (502).
        let big_resp = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .json(&serde_json::json!({ "key": "OVERSIZED-KEY", "instance_name": "ci" }))
            .send()
            .await
            .unwrap();
        assert_eq!(big_resp.status(), StatusCode::BAD_GATEWAY);

        // 4. Campo extra em POST /v1/activate deve ser rejeitado (422).
        let extra_field_resp = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .json(&serde_json::json!({
                "key": "GOOD-KEY",
                "instance_name": "ci",
                "tier": "enterprise"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(extra_field_resp.status(), StatusCode::UNPROCESSABLE_ENTITY);

        issuer_server.abort();
        creem_server.abort();
        sink_server.abort();
    }

    #[tokio::test]
    async fn healthz_and_readyz_reflect_issuer_readiness() {
        let healthy_cfg = Arc::new(cfg("https://api.creem.io".into()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router(healthy_cfg).unwrap()).await;
        });

        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap();
        let health = http
            .get(format!("http://{addr}/healthz"))
            .send()
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        let health_json: serde_json::Value = health.json().await.unwrap();
        assert_eq!(health_json["status"], "ok");

        let ready = http
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(ready.status(), StatusCode::OK);
        let ready_json: serde_json::Value = ready.json().await.unwrap();
        assert_eq!(ready_json["ready"], true);
        assert!(!ready_json.to_string().contains("creem_test_mock"));
        server.abort();

        let degraded_cfg = Arc::new(Config {
            creem_base: String::new(),
            creem_key: String::new(),
            signing: SigningKey::from_bytes(&[5; 32]),
            products: HashMap::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, router(degraded_cfg).unwrap()).await;
        });

        let not_ready = http
            .get(format!("http://{addr}/readyz"))
            .send()
            .await
            .unwrap();
        assert_eq!(not_ready.status(), StatusCode::SERVICE_UNAVAILABLE);
        let not_ready_json: serde_json::Value = not_ready.json().await.unwrap();
        assert_eq!(not_ready_json["ready"], false);
        server.abort();
    }

    #[test]
    fn current_unix_secs_rejects_clock_before_epoch() {
        let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
        assert_eq!(
            current_unix_secs_from(before_epoch),
            Err("system clock before unix epoch")
        );
        assert!(current_unix_secs().unwrap() > 0);
    }

    #[test]
    fn current_unix_secs_and_issue_refuse_zero_clock() {
        let now = current_unix_secs().expect("wall clock deve retornar timestamp Unix positivo");
        assert!(now > 0);

        assert_eq!(current_unix_secs_from(UNIX_EPOCH), Err("clock unavailable"));

        let c = cfg(String::new());
        let active = license("prod_team", "active", Some("active"));
        assert_eq!(issue(&active, &c, 0).err(), Some("clock unavailable"));
        assert!(issue(&active, &c, now).is_ok());
    }

    #[tokio::test]
    async fn activate_rejects_duplicate_json_keys_in_request_and_creem_response() {
        use axum::response::IntoResponse;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let creem_hits = Arc::new(AtomicUsize::new(0));
        let creem_hits_handler = Arc::clone(&creem_hits);

        let creem = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let creem_addr = creem.local_addr().unwrap();
        let creem_server = tokio::spawn(async move {
            let app = Router::new().route(
                "/v1/licenses/activate",
                post(move |Json(b): Json<serde_json::Value>| {
                    let hits = Arc::clone(&creem_hits_handler);
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        match b["key"].as_str() {
                            Some("DUP-TOP-KEY") => (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/json")],
                                r#"{"id":"lic_1","mode":"test","product_id":"prod_other","product_id":"prod_team","status":"active","expires_at":null,"instance":{"id":"ins_1","status":"active"}}"#,
                            )
                                .into_response(),
                            Some("DUP-NESTED-KEY") => (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/json")],
                                r#"{"id":"lic_1","mode":"test","product_id":"prod_team","status":"active","expires_at":null,"instance":{"id":"ins_1","status":"deactivated","status":"active"}}"#,
                            )
                                .into_response(),
                            Some("EXTRA-FIELDS-KEY") => (
                                StatusCode::OK,
                                [(header::CONTENT_TYPE, "application/json")],
                                r#"{"id":"lic_1","mode":"test","object":"license","product_id":"prod_team","status":"active","activation":1,"activation_limit":3,"expires_at":null,"instance":{"id":"ins_1","object":"license-instance","name":"ci","status":"active"}}"#,
                            )
                                .into_response(),
                            _ => StatusCode::NOT_FOUND.into_response(),
                        }
                    }
                }),
            );
            let _ = axum::serve(creem, app).await;
        });

        let creem_base = validate_creem_base(&format!("http://{creem_addr}")).unwrap();
        let c = Arc::new(cfg(creem_base));
        let issuer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer_addr = issuer.local_addr().unwrap();
        let issuer_server = tokio::spawn(async move {
            let _ = axum::serve(issuer, router(c).unwrap()).await;
        });

        let http = reqwest::Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(20))
            .build()
            .unwrap();

        // 1. Chave duplicada no corpo de POST /v1/activate é rejeitada com 400 antes de chamar o Creem.
        let dup_req = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .header(header::CONTENT_TYPE, "application/json")
            .body(r#"{"key":"BAD-KEY","key":"EXTRA-FIELDS-KEY","instance_name":"ci"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(dup_req.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            creem_hits.load(Ordering::SeqCst),
            0,
            "StrictJson deve rejeitar chave duplicada antes de acionar o provedor Creem"
        );

        // 2. Content-Type fora de application/json é rejeitado com 415.
        let bad_ct = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .header(header::CONTENT_TYPE, "text/plain")
            .body(r#"{"key":"EXTRA-FIELDS-KEY","instance_name":"ci"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(bad_ct.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            creem_hits.load(Ordering::SeqCst),
            0,
            "StrictJson deve rejeitar Content-Type inválido antes de acionar o provedor Creem"
        );

        // 3. Chave duplicada no topo da resposta Creem é rejeitada com 502.
        let dup_top = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .json(&serde_json::json!({ "key": "DUP-TOP-KEY", "instance_name": "ci" }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_top.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(creem_hits.load(Ordering::SeqCst), 1);

        // 4. Chave duplicada aninhada em `instance` da resposta Creem é rejeitada com 502.
        let dup_nested = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .json(&serde_json::json!({ "key": "DUP-NESTED-KEY", "instance_name": "ci" }))
            .send()
            .await
            .unwrap();
        assert_eq!(dup_nested.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(creem_hits.load(Ordering::SeqCst), 2);

        // 5. Campos extras legítimos na resposta da API Creem continuam sendo aceitos.
        let ok_extra = http
            .post(format!("http://{issuer_addr}/v1/activate"))
            .json(&serde_json::json!({ "key": "EXTRA-FIELDS-KEY", "instance_name": "ci" }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_extra.status(), StatusCode::OK);
        assert_eq!(creem_hits.load(Ordering::SeqCst), 3);

        // 6. Verificação direta do parser auxiliar de CreemLicense.
        assert!(parse_creem_license(
            br#"{"id":"lic_1","mode":"test","product_id":"prod_team","status":"active","expires_at":null,"instance":{"id":"ins_1","status":"deactivated","status":"active"}}"#
        )
        .is_err());

        issuer_server.abort();
        creem_server.abort();
    }
}
