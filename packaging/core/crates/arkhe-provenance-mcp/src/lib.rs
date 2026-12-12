//! Verification endpoint for portable receipts.
//!
//! `verify` never reads DATABASE_URL. `serve` records an observation only when
//! DATABASE_URL is set, and that row does not change the verdict. The crate
//! builds without a database because the SQL is a runtime string, not a
//! compile-time query.

pub mod cloud;
pub use cloud::{CloudState, MetricsRegistry};

use arkhe_flow::{
    verify, AnchorCheckpoint, AnchorInclusionProof, Receipt, Trust, Verdict, VerifyInput,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::{extract::State, routing::{get, post}, Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

pub const TENANT_ROSTERS_SCHEMA: &str = "arkhe-tenant-rosters/v1";

/// Per-tenant trust rosters (P-05).
///
/// Each tenant maps to one or more allowed [`Trust`] rosters so key rotation
/// can keep older rosters addressable when explicitly named by an auditor,
/// while refusing any cross-tenant trust or receipt mismatch. Never inferred
/// from `X-Arkhe-Seat`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantRosters {
    pub schema: String,
    pub tenants: BTreeMap<String, Vec<Trust>>,
}

impl TenantRosters {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let parsed: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        if parsed.schema != TENANT_ROSTERS_SCHEMA {
            anyhow::bail!("tenant rosters schema is not {TENANT_ROSTERS_SCHEMA}");
        }
        Ok(parsed)
    }

    /// Check whether `supplied` matches one of the configured rosters for `tenant`.
    pub fn contains_trust(&self, tenant: &str, supplied: &Trust) -> bool {
        let Some(allowed) = self.tenants.get(tenant) else {
            return false;
        };
        allowed.iter().any(|t| {
            t.schema == supplied.schema && t.purpose == supplied.purpose && t.keys == supplied.keys
        })
    }
}

const MIGRATION: &str = "\
CREATE TABLE IF NOT EXISTS provenance_observations (\
  id bigserial PRIMARY KEY,\
  observed_at timestamptz NOT NULL DEFAULT now(),\
  receipt_id text NOT NULL,\
  receipt_kind text NOT NULL,\
  overall text NOT NULL,\
  receipt_sha256 text NOT NULL\
);";

#[derive(Clone, Default)]
pub struct AppState {
    pub pool: Option<PgPool>,
    pub platform: Option<arkhe_platform::Platform>,
    pub caller_auth: Option<arkhe_platform::CallerAuthKey>,
    pub tenant_rosters: Option<TenantRosters>,
    pub cloud: CloudState,
}

pub fn router(pool: Option<PgPool>) -> Router {
    router_with(AppState {
        pool,
        ..AppState::default()
    })
}

pub fn router_with(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/readyz", get(cloud::readyz))
        .route("/metrics", get(cloud::metrics_http))
        .route("/v1/verify", post(verify_http))
        .route("/v1/auth/revoke", post(cloud::revoke_token_http))
        .route("/v1/billing/plans", get(cloud::billing_plans_http))
        .route("/v1/billing/portal", get(cloud::billing_portal_http))
        .route("/v1/billing/webhooks/stripe", post(cloud::stripe_webhook_http))
        .with_state(state)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyRequest {
    pub receipt: Receipt,
    pub trust: Trust,
    pub expect_purpose: Option<String>,
    /// Optional explicit tenant identifier for multi-tenant roster lookup (P-05).
    /// Never inferred from `X-Arkhe-Seat`.
    #[serde(default)]
    pub tenant: Option<String>,
    pub subject_sha256: Option<String>,
    pub policy_sha256: Option<String>,
    pub admission_id: Option<String>,
    pub commit_id: Option<String>,
    pub artifact_sha256: Option<String>,
    pub model_sha256: Option<String>,
    pub data_sha256: Option<String>,
    pub pipeline_sha256: Option<String>,
    pub plan_sha256: Option<String>,
    pub output_sha256: Option<String>,
    pub action_id: Option<String>,
    /// A signed invariant verdict offered to discharge the axiom.
    pub invariant: Option<Receipt>,
    /// The invariant id the caller requires. Without it nothing discharges.
    pub expect_invariant: Option<String>,
    /// Optional exact `invariant_version` the caller requires (R-02).
    #[serde(default)]
    pub expect_invariant_version: Option<String>,
    /// Auditor-configured checkpoint for verifiable anchor inclusion (P-02).
    #[serde(default)]
    pub anchor_checkpoint: Option<AnchorCheckpoint>,
    /// RFC 6962 inclusion proof for an anchor receipt (P-02).
    #[serde(default)]
    pub anchor_inclusion: Option<AnchorInclusionProof>,
}

pub async fn connect_if_configured() -> anyhow::Result<Option<PgPool>> {
    let url = match std::env::var("DATABASE_URL") {
        Ok(url) if !url.is_empty() => url,
        _ => return Ok(None),
    };
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .map_err(|error| anyhow::anyhow!("DATABASE_URL is set but PostgreSQL did not connect: {error}"))?;
    sqlx::query(MIGRATION)
        .execute(&pool)
        .await
        .map_err(|error| anyhow::anyhow!("DATABASE_URL is set but provenance_observations was not created: {error}"))?;
    Ok(Some(pool))
}

pub fn handle_mcp_message(message: &Value) -> Option<Value> {
    let method = message.get("method").and_then(Value::as_str).unwrap_or("");
    let id = message.get("id").cloned()?;
    match method {
        "initialize" => Some(mcp_result(id, json!({
            "protocolVersion": "2024-11-05",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "arkhe-provenance-mcp", "version": "0.1.0" }
        }))),
        "tools/list" => Some(mcp_result(id, json!({
            "tools": [{
                "name": "verify_receipt",
                "description": "Recompute one arkhe-receipt/v1 against a caller-supplied trust file. A PASS does not authorize an effect and is not a payment.",
                "inputSchema": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["receipt", "trust", "expect_purpose"],
                    "properties": {
                        "receipt": { "type": "object" },
                        "trust": { "type": "object" },
                        "expect_purpose": { "type": "string" },
                        "subject_sha256": { "type": "string" },
                        "policy_sha256": { "type": "string" },
                        "admission_id": { "type": "string" },
                        "commit_id": { "type": "string" },
                        "artifact_sha256": { "type": "string" },
                        "model_sha256": { "type": "string" },
                        "data_sha256": { "type": "string" },
                        "pipeline_sha256": { "type": "string" },
                        "plan_sha256": { "type": "string" },
                        "output_sha256": { "type": "string" },
                        "action_id": { "type": "string" },
                        "tenant": { "type": "string" },
                        "invariant": { "type": "object" },
                        "expect_invariant": { "type": "string" },
                        "expect_invariant_version": { "type": "string" },
                        "anchor_checkpoint": { "type": "object" },
                        "anchor_inclusion": { "type": "object" }
                    }
                }
            }]
        }))),
        "tools/call" => Some(mcp_result(id, mcp_tool_call(message))),
        "ping" => Some(mcp_result(id, json!({}))),
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32601, "message": "method not found" }
        })),
    }
}

fn mcp_result(id: Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn mcp_tool_call(message: &Value) -> Value {
    let name = message
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or("");
    if name != "verify_receipt" {
        return json!({
            "content": [{ "type": "text", "text": "unknown tool" }],
            "isError": true
        });
    }
    let arguments = message.pointer("/params/arguments").cloned().unwrap_or(Value::Null);
    match serde_json::from_value::<VerifyRequest>(arguments) {
        Ok(request) => {
            let verdict = judge(&request);
            json!({
                "content": [{ "type": "text", "text": serde_json::to_string(&verdict).unwrap_or_else(|_| "{}".into()) }],
                "isError": false
            })
        }
        Err(error) => json!({
            "content": [{ "type": "text", "text": error.to_string() }],
            "isError": true
        }),
    }
}

pub fn serve_stdio() -> anyhow::Result<()> {
    use std::io::BufReader;
    let mut reader = BufReader::new(std::io::stdin().lock());
    let mut stdout = std::io::stdout().lock();
    loop {
        let Some(message) = read_frame(&mut reader)? else {
            break;
        };
        if let Some(response) = handle_mcp_message(&message) {
            write_frame(&mut stdout, &response)?;
        }
    }
    Ok(())
}

fn read_frame(reader: &mut impl std::io::BufRead) -> anyhow::Result<Option<Value>> {
    let mut content_length = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("Content-Length:") {
            content_length = Some(rest.trim().parse::<usize>()?);
        }
    }
    let length = content_length.ok_or_else(|| anyhow::anyhow!("mcp frame is missing Content-Length"))?;
    if length > 1_048_576 {
        anyhow::bail!("mcp frame is larger than 1 MiB");
    }
    let mut buffer = vec![0u8; length];
    reader.read_exact(&mut buffer)?;
    Ok(Some(serde_json::from_slice(&buffer)?))
}

fn write_frame(writer: &mut impl std::io::Write, message: &Value) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(message)?;
    write!(writer, "Content-Length: {}\r\n\r\n", bytes.len())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

pub fn judge(request: &VerifyRequest) -> Verdict {
    judge_with_rosters(request, None)
}

/// Evaluate a verification request, optionally enforcing multi-tenant trust
/// rosters (P-05). Never infers `tenant` from a seat header.
pub fn judge_with_rosters(
    request: &VerifyRequest,
    rosters: Option<&TenantRosters>,
) -> Verdict {
    let mut verdict = verify(VerifyInput {
        receipt: &request.receipt,
        trust: &request.trust,
        expect_purpose: request.expect_purpose.as_deref(),
        subject_sha256: request.subject_sha256.as_deref(),
        policy_sha256: request.policy_sha256.as_deref(),
        admission_id: request.admission_id.as_deref(),
        commit_id: request.commit_id.as_deref(),
        artifact_sha256: request.artifact_sha256.as_deref(),
        model_sha256: request.model_sha256.as_deref(),
        data_sha256: request.data_sha256.as_deref(),
        pipeline_sha256: request.pipeline_sha256.as_deref(),
        plan_sha256: request.plan_sha256.as_deref(),
        output_sha256: request.output_sha256.as_deref(),
        action_id: request.action_id.as_deref(),
        invariant: request.invariant.as_ref(),
        expect_invariant: request.expect_invariant.as_deref(),
        expect_invariant_version: request.expect_invariant_version.as_deref(),
        anchor_checkpoint: request.anchor_checkpoint.as_ref(),
        anchor_inclusion: request.anchor_inclusion.as_ref(),
    });

    // Enforce tenant-roster isolation when multi-tenant rosters or explicit tenant are supplied (P-05).
    let receipt_tenant = request
        .receipt
        .body
        .get("tenant")
        .and_then(Value::as_str);

    if let (Some(req_t), Some(rec_t)) = (request.tenant.as_deref(), receipt_tenant) {
        if req_t != rec_t {
            verdict.components.insert("signer".into(), "FAIL".into());
            verdict.overall = "FAIL".into();
            verdict.notes.push(format!(
                "admission receipt tenant '{rec_t}' does not match requested tenant '{req_t}'"
            ));
            return verdict;
        }
    }

    if let Some(tenant_rosters) = rosters {
        let resolved_tenant = request.tenant.as_deref().or(receipt_tenant);
        match resolved_tenant {
            Some(t) if tenant_rosters.contains_trust(t, &request.trust) => {}
            Some(t) => {
                verdict.components.insert("signer".into(), "FAIL".into());
                verdict.overall = "FAIL".into();
                verdict.notes.push(format!(
                    "supplied trust roster is not registered for tenant '{t}'"
                ));
            }
            None => {
                verdict.components.insert("signer".into(), "FAIL".into());
                verdict.overall = "FAIL".into();
                verdict.notes.push(
                    "multi-tenant roster mode requires a tenant on the request or admission receipt"
                        .into(),
                );
            }
        }
    }

    verdict
}

async fn health(State(state): State<AppState>) -> Json<Value> {
    let auth_mode = if state.cloud.oidc.is_some() {
        "oidc-jwt"
    } else if state.cloud.kms_keyring.is_some() {
        "kms-keyring"
    } else if state.caller_auth.is_some() {
        "operator-signed-token"
    } else {
        "absent"
    };
    Json(json!({
        "service": "arkhe-provenance-mcp",
        "verify": "ready",
        "auth": auth_mode,
        "postgres": if state.pool.is_some() { "ready" } else { "absent" },
        "seats": if state.platform.is_some() { "enforced" } else { "absent" },
        "meter": if state.cloud.billing_ledger.is_some() {
            "ledger"
        } else if state.platform.is_some() {
            "directory"
        } else {
            "absent"
        },
        "tenant_rosters": if state.tenant_rosters.is_some() { "enforced" } else { "absent" },
        "rate_limiter": if state.cloud.rate_limiter.is_some() { "enforced" } else { "absent" },
        "stripe_billing": if state.cloud.stripe_billing.is_some() { "configured" } else { "absent" }
    }))
}

#[derive(Debug, Clone)]
pub(crate) struct AuthenticatedCaller {
    pub seat: String,
    pub tenant: Option<String>,
}

pub(crate) fn authenticate_request(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Option<AuthenticatedCaller>, (StatusCode, &'static str)> {
    let auth_enabled = state.cloud.oidc.is_some()
        || state.cloud.kms_keyring.is_some()
        || state.caller_auth.is_some();
    if !auth_enabled {
        return Ok(None);
    }
    let Some(auth_header) = header_text(headers, "authorization") else {
        state
            .cloud
            .metrics
            .auth_rejected_missing
            .fetch_add(1, Ordering::Relaxed);
        return Err((StatusCode::UNAUTHORIZED, "caller authentication required"));
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    // 1. Try OIDC EdDSA JWT if configured and bearer looks like a 3-segment JWT.
    if let Some(oidc_cfg) = &state.cloud.oidc {
        if let Some(raw) = auth_header.strip_prefix("Bearer ").map(str::trim) {
            if raw.split('.').count() == 3 {
                let claims = arkhe_platform::verify_oidc_jwt(raw, oidc_cfg, now_unix).map_err(|_| {
                    state
                        .cloud
                        .metrics
                        .auth_rejected_invalid
                        .fetch_add(1, Ordering::Relaxed);
                    (StatusCode::UNAUTHORIZED, "oidc jwt verification failed")
                })?;
                if state
                    .cloud
                    .revocations
                    .as_ref()
                    .is_some_and(|r| r.is_revoked(&claims.jti, now_unix))
                {
                    state
                        .cloud
                        .metrics
                        .auth_rejected_revoked
                        .fetch_add(1, Ordering::Relaxed);
                    return Err((StatusCode::UNAUTHORIZED, "caller token has been revoked"));
                }
                return Ok(Some(AuthenticatedCaller {
                    seat: claims.seat,
                    tenant: Some(claims.tenant),
                }));
            }
        }
    }

    // 2. Operator-signed CallerToken verified via KMS KeyRing or legacy CallerAuthKey.
    if state.cloud.kms_keyring.is_none() && state.caller_auth.is_none() {
        state
            .cloud
            .metrics
            .auth_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return Err((StatusCode::UNAUTHORIZED, "invalid caller credential format"));
    }
    let token = arkhe_platform::parse_bearer_caller_token(&auth_header).map_err(|_| {
        state
            .cloud
            .metrics
            .auth_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        (StatusCode::UNAUTHORIZED, "invalid caller credential format")
    })?;
    if state
        .cloud
        .revocations
        .as_ref()
        .is_some_and(|r| r.is_revoked(&token.nonce, now_unix))
    {
        state
            .cloud
            .metrics
            .auth_rejected_revoked
            .fetch_add(1, Ordering::Relaxed);
        return Err((StatusCode::UNAUTHORIZED, "caller token has been revoked"));
    }
    let verified = if let Some(ring) = &state.cloud.kms_keyring {
        ring.verify_caller_token(&token, now_unix).is_ok()
    } else if let Some(auth_key) = &state.caller_auth {
        arkhe_platform::verify_caller_token(&token, auth_key, now_unix).is_ok()
    } else {
        false
    };
    if !verified {
        state
            .cloud
            .metrics
            .auth_rejected_invalid
            .fetch_add(1, Ordering::Relaxed);
        return Err((
            StatusCode::UNAUTHORIZED,
            "caller credential verification failed",
        ));
    }
    Ok(Some(AuthenticatedCaller {
        seat: token.seat,
        tenant: None,
    }))
}

async fn verify_http(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<VerifyRequest>,
) -> axum::response::Response {
    use axum::response::IntoResponse;

    let started = Instant::now();
    let traceparent = cloud::resolve_traceparent(&headers);

    // P-03 / Cloud IAM: Authenticate caller strictly BEFORE rate limit, seat checks, and verdict.
    let caller = match authenticate_request(&state, &headers) {
        Ok(c) => c,
        Err((status, msg)) => {
            let mut resp = (status, Json(json!({"error": msg}))).into_response();
            if let Ok(hv) = HeaderValue::from_str(&traceparent) {
                resp.headers_mut().insert("traceparent", hv);
            }
            return resp;
        }
    };

    // Enforce per-tenant token-bucket rate limiting BEFORE verdict or metering.
    let mut rate_limit_remaining: Option<u64> = None;
    if let Some(limiter) = &state.cloud.rate_limiter {
        let bucket_key = caller
            .as_ref()
            .and_then(|c| c.tenant.clone())
            .or_else(|| request.tenant.clone())
            .or_else(|| caller.as_ref().map(|c| c.seat.clone()))
            .or_else(|| header_text(&headers, "x-arkhe-seat"))
            .unwrap_or_else(|| "default".to_string());
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let decision = limiter.check_at(&bucket_key, now_ms);
        if !decision.allowed {
            state
                .cloud
                .metrics
                .rate_limit_rejected
                .fetch_add(1, Ordering::Relaxed);
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({
                    "error": "tenant rate limit exceeded",
                    "retry_after_seconds": decision.retry_after_seconds
                })),
            )
                .into_response();
            if let Ok(hv) = HeaderValue::from_str(&decision.retry_after_seconds.to_string()) {
                resp.headers_mut().insert("retry-after", hv);
            }
            if let Ok(hv) = HeaderValue::from_str("0") {
                resp.headers_mut().insert("x-ratelimit-remaining", hv);
            }
            if let Ok(hv) = HeaderValue::from_str(&traceparent) {
                resp.headers_mut().insert("traceparent", hv);
            }
            return resp;
        }
        rate_limit_remaining = Some(decision.remaining);
    }

    // OIDC tenant binding: if token carries a tenant claim, request tenant cannot spoof another tenant.
    if let (Some(token_tenant), Some(req_tenant)) = (
        caller.as_ref().and_then(|c| c.tenant.as_deref()),
        request.tenant.as_deref(),
    ) {
        if token_tenant != req_tenant {
            state
                .cloud
                .metrics
                .auth_rejected_cross_seat
                .fetch_add(1, Ordering::Relaxed);
            return (
                StatusCode::FORBIDDEN,
                Json(json!({"error": "caller credential tenant does not match requested tenant"})),
            )
                .into_response();
        }
    }

    let authenticated_seat = caller.as_ref().map(|c| c.seat.clone());
    if let Some(platform) = &state.platform {
        let seat = header_text(&headers, "x-arkhe-seat");
        if seat.is_none() || header_text(&headers, "idempotency-key").is_none() {
            return (StatusCode::BAD_REQUEST, Json(json!({"error": "seat and idempotency key are required"}))).into_response();
        }
        let seat = seat.unwrap();
        // P-03: Credential issued for seat A cannot meter against seat B.
        if let Some(token_seat) = &authenticated_seat {
            if token_seat != &seat {
                state
                    .cloud
                    .metrics
                    .auth_rejected_cross_seat
                    .fetch_add(1, Ordering::Relaxed);
                return (
                    StatusCode::FORBIDDEN,
                    Json(json!({"error": "caller credential seat does not match X-Arkhe-Seat"})),
                )
                    .into_response();
            }
        }
        if arkhe_platform::require_active(&platform.seats, &seat).is_err() {
            return (StatusCode::FORBIDDEN, Json(json!({"error": "seat is not active"}))).into_response();
        }
    }
    let mut verdict = judge_with_rosters(&request, state.tenant_rosters.as_ref());
    let digest = hex::encode(Sha256::digest(serde_json::to_vec(&request.receipt).unwrap_or_default()));
    verdict.persistence = match &state.pool {
        None => "NOT_PERFORMED".to_string(),
        Some(pool) => match record(pool, &verdict, &digest).await {
            Ok(()) => {
                state
                    .cloud
                    .metrics
                    .pg_obs_recorded
                    .fetch_add(1, Ordering::Relaxed);
                "RECORDED".to_string()
            }
            Err(_) => {
                state
                    .cloud
                    .metrics
                    .pg_obs_unavailable
                    .fetch_add(1, Ordering::Relaxed);
                "UNAVAILABLE".to_string()
            }
        },
    };
    if let Some(ledger) = &state.cloud.billing_ledger {
        let seat = header_text(&headers, "x-arkhe-seat")
            .or_else(|| authenticated_seat.clone())
            .unwrap_or_else(|| "default".to_string());
        let tenant_id = caller
            .as_ref()
            .and_then(|c| c.tenant.clone())
            .or_else(|| request.tenant.clone())
            .unwrap_or_else(|| seat.clone());
        if let Some(key) = header_text(&headers, "idempotency-key") {
            let ev = arkhe_platform::LedgerMeterEvent::new_now(
                tenant_id,
                seat,
                key,
                verdict.receipt_id.clone(),
                verdict.overall.clone(),
            );
            match ledger.record_event(ev) {
                Ok(arkhe_platform::MeterOutcome::Appended) => {
                    state
                        .cloud
                        .metrics
                        .meter_appended
                        .fetch_add(1, Ordering::Relaxed);
                }
                Ok(arkhe_platform::MeterOutcome::Replay) => {
                    state
                        .cloud
                        .metrics
                        .meter_replayed
                        .fetch_add(1, Ordering::Relaxed);
                }
                Err(error) => {
                    state
                        .cloud
                        .metrics
                        .meter_conflict
                        .fetch_add(1, Ordering::Relaxed);
                    let status = if error.to_string().contains("another receipt") {
                        StatusCode::CONFLICT
                    } else {
                        StatusCode::BAD_REQUEST
                    };
                    return (status, Json(json!({"error": error.to_string()}))).into_response();
                }
            }
        }
    }
    if let Some(platform) = &state.platform {
        let seat = header_text(&headers, "x-arkhe-seat").unwrap();
        let key = header_text(&headers, "idempotency-key").unwrap();
        let event = arkhe_platform::MeterEvent {
            schema: "arkhe-meter/v1".into(),
            idempotency_key: key,
            seat,
            receipt_id: verdict.receipt_id.clone(),
            overall: verdict.overall.clone(),
            units: 1,
        };
        match arkhe_platform::record(&platform.meter_dir, &event) {
            Ok(arkhe_platform::MeterOutcome::Appended) => {
                state
                    .cloud
                    .metrics
                    .meter_appended
                    .fetch_add(1, Ordering::Relaxed);
            }
            Ok(arkhe_platform::MeterOutcome::Replay) => {
                state
                    .cloud
                    .metrics
                    .meter_replayed
                    .fetch_add(1, Ordering::Relaxed);
            }
            Err(error) => {
                state
                    .cloud
                    .metrics
                    .meter_conflict
                    .fetch_add(1, Ordering::Relaxed);
                let status = if error.to_string().contains("another receipt") {
                    StatusCode::CONFLICT
                } else {
                    StatusCode::BAD_REQUEST
                };
                return (status, Json(json!({"error": error.to_string()}))).into_response();
            }
        }
    }
    let elapsed_us = started.elapsed().as_micros() as u64;
    state
        .cloud
        .metrics
        .record_verify(&verdict.overall, elapsed_us);
    tracing::info!(
        traceparent = %traceparent,
        receipt_id = %verdict.receipt_id,
        overall = %verdict.overall,
        elapsed_us,
        "verified receipt"
    );
    let mut resp = Json(verdict).into_response();
    if let Ok(hv) = HeaderValue::from_str(&traceparent) {
        resp.headers_mut().insert("traceparent", hv);
    }
    if let Some(rem) = rate_limit_remaining {
        if let Ok(hv) = HeaderValue::from_str(&rem.to_string()) {
            resp.headers_mut().insert("x-ratelimit-remaining", hv);
        }
    }
    resp
}

fn header_text(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name).and_then(|value| value.to_str().ok()).map(|value| value.to_string())
}

async fn record(pool: &PgPool, verdict: &Verdict, digest: &str) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO provenance_observations (receipt_id, receipt_kind, overall, receipt_sha256) VALUES ($1, $2, $3, $4)",
    )
    .bind(&verdict.receipt_id)
    .bind(&verdict.kind)
    .bind(&verdict.overall)
    .bind(digest)
    .execute(pool)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_flow::{emit_gate0, sha256_hex, GATE0_PURPOSE, GATE0_SUBJECT, policy_bytes};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn endpoint_logic_does_not_read_a_database() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-{stamp}"));
        emit_gate0(&dir).unwrap();
        let request = VerifyRequest {
            receipt: arkhe_flow::read_json(&dir.join("admission.json")).unwrap(),
            trust: arkhe_flow::read_json(&dir.join("trust.json")).unwrap(),
            expect_purpose: Some(GATE0_PURPOSE.to_string()),
            tenant: None,
            subject_sha256: Some(sha256_hex(GATE0_SUBJECT)),
            policy_sha256: Some(sha256_hex(&policy_bytes())),
            admission_id: None,
            commit_id: None,
            artifact_sha256: None,
            model_sha256: None,
            data_sha256: None,
            pipeline_sha256: None,
            plan_sha256: None,
            output_sha256: None,
            action_id: None,
            invariant: None,
            expect_invariant: None,
            expect_invariant_version: None,
            anchor_checkpoint: None,
            anchor_inclusion: None,
        };
        let verdict = judge(&request);
        assert_eq!(verdict.overall, "PASS");
        assert_eq!(verdict.persistence, "NOT_PERFORMED");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The discharge over the same entry point the HTTP route and the MCP tool
    /// use. The action alone is inconclusive; named, with its verdict beside
    /// it, it passes. No database is involved in either.
    #[test]
    fn judge_discharges_the_axiom_only_with_a_named_verdict() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-agent-{stamp}"));
        emit_gate0(&dir).unwrap();
        let trust: arkhe_flow::Trust = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let action: Receipt = arkhe_flow::read_json(&dir.join("action.json")).unwrap();
        let signed_verdict: Receipt = arkhe_flow::read_json(&dir.join("verdict.json")).unwrap();
        let artifact = sha256_hex(&std::fs::read(dir.join("artifact.bin")).unwrap());
        let plan = sha256_hex(&std::fs::read(dir.join("plan.json")).unwrap());
        let model = sha256_hex(&std::fs::read(dir.join("model.json")).unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        let request = |invariant: Option<Receipt>, expect: Option<&str>| VerifyRequest {
            receipt: action.clone(),
            trust: trust.clone(),
            expect_purpose: Some(GATE0_PURPOSE.to_string()),
            tenant: None,
            subject_sha256: None,
            policy_sha256: None,
            admission_id: None,
            commit_id: None,
            artifact_sha256: Some(artifact.clone()),
            model_sha256: Some(model.clone()),
            data_sha256: None,
            pipeline_sha256: None,
            plan_sha256: Some(plan.clone()),
            output_sha256: Some(artifact.clone()),
            action_id: None,
            invariant,
            expect_invariant: expect.map(str::to_owned),
            expect_invariant_version: None,
            anchor_checkpoint: None,
            anchor_inclusion: None,
        };

        let bare = judge(&request(None, None));
        assert_eq!(bare.components["llm_output"], "INCONCLUSIVE");
        assert_eq!(bare.overall, "INCONCLUSIVE");

        let named = judge(&request(
            Some(signed_verdict),
            Some(arkhe_flow::GATE0_INVARIANT_ID),
        ));
        assert_eq!(named.components["llm_output"], "PASS");
        assert_eq!(named.overall, "PASS");
        assert_eq!(named.persistence, "NOT_PERFORMED");
    }

    #[tokio::test]
    async fn health_serves_without_database_url() {
        let previous = std::env::var("DATABASE_URL").ok();
        std::env::remove_var("DATABASE_URL");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let pool = connect_if_configured().await.unwrap();
        assert!(pool.is_none());
        tokio::spawn(async move {
            axum::serve(listener, router(pool)).await.unwrap();
        });
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buffer = Vec::new();
        stream.read_to_end(&mut buffer).await.unwrap();
        let text = String::from_utf8(buffer).unwrap();
        assert!(text.contains("\"postgres\":\"absent\""), "{text}");
        assert!(text.contains("\"verify\":\"ready\""));
        if let Some(url) = previous {
            std::env::set_var("DATABASE_URL", url);
        }
    }

    #[test]
    fn mcp_tool_recomputes_the_lab_admission() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-stdio-{stamp}"));
        emit_gate0(&dir).unwrap();
        let receipt: serde_json::Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: serde_json::Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let response = handle_mcp_message(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "verify_receipt",
                "arguments": {
                    "receipt": receipt,
                    "trust": trust,
                    "expect_purpose": GATE0_PURPOSE,
                    "subject_sha256": sha256_hex(GATE0_SUBJECT),
                    "policy_sha256": sha256_hex(&policy_bytes())
                }
            }
        }))
        .unwrap();
        let text = response.pointer("/result/content/0/text").and_then(|value| value.as_str()).unwrap();
        let verdict: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(verdict["overall"], "PASS");
        assert_eq!(response["result"]["isError"], false);
        let _ = std::fs::remove_dir_all(dir);
    }

    async fn raw_http_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String) {
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
            body.len()
        );
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        stream.write_all(body).await.unwrap();
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8(buf).unwrap();
        let status = text
            .lines()
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse::<u16>()
            .unwrap();
        (status, text)
    }

    /// P-03: Caller authentication separated from `X-Arkhe-Seat`:
    /// - Missing credential -> 401 before verdict or metering
    /// - Valid credential for inactive seat -> 403
    /// - Valid credential for seat A attempting to meter seat B -> 403 and 0 meter lines
    /// - Valid credential for active seat A -> 200 PASS and 1 meter line
    /// - `/health` declares `"auth":"operator-signed-token"`
    #[tokio::test]
    async fn p03_caller_auth_enforces_401_and_prevents_cross_seat_metering() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-p03-http-{stamp}"));
        let meter_dir = dir.join("meter");
        emit_gate0(&dir).unwrap();

        let op_seed = [0x99u8; 32];
        let op_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&op_seed)
                .verifying_key()
                .to_bytes(),
        );
        let auth_key = arkhe_platform::CallerAuthKey {
            schema: arkhe_platform::CALLER_AUTH_KEY_SCHEMA.into(),
            public_key_hex: op_pub,
        };
        let seats = arkhe_platform::SeatFile {
            schema: "arkhe-seats/v1".into(),
            seat_limit: 5,
            seats: vec![
                arkhe_platform::Seat { id: "seat-a".into(), label: "Seat A".into(), active: true },
                arkhe_platform::Seat { id: "seat-b".into(), label: "Seat B".into(), active: true },
                arkhe_platform::Seat { id: "seat-off".into(), label: "Inactive".into(), active: false },
            ],
        };
        let state = AppState {
            pool: None,
            platform: Some(arkhe_platform::Platform {
                seats,
                meter_dir: meter_dir.clone(),
            }),
            caller_auth: Some(auth_key),
            tenant_rosters: None,
            cloud: CloudState::default(),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let (h_status, h_text) = raw_http_request(addr, "GET", "/health", &[], b"").await;
        assert_eq!(h_status, 200);
        assert!(h_text.contains("\"auth\":\"operator-signed-token\""), "{h_text}");

        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let tok_a = arkhe_platform::sign_caller_token("seat-a", "svc-a", now - 60, now + 600, "n1", op_seed).unwrap();
        let tok_off = arkhe_platform::sign_caller_token("seat-off", "svc-off", now - 60, now + 600, "n2", op_seed).unwrap();
        let auth_a = format!("Bearer {}", hex::encode(serde_json::to_vec(&tok_a).unwrap()));
        let auth_off = format!("Bearer {}", hex::encode(serde_json::to_vec(&tok_off).unwrap()));

        // 1. No credential -> 401 before verdict calculation or metering.
        let (s1, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("X-Arkhe-Seat", "seat-a"), ("Idempotency-Key", "k-unauth")],
            &payload,
        )
        .await;
        assert_eq!(s1, 401);

        // 2. Valid credential for inactive seat -> 403.
        let (s2, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Authorization", &auth_off),
                ("X-Arkhe-Seat", "seat-off"),
                ("Idempotency-Key", "k-inactive"),
            ],
            &payload,
        )
        .await;
        assert_eq!(s2, 403);

        // 3. Valid credential for seat-a attempting to meter seat-b -> 403 and 0 meter lines!
        let (s3, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Authorization", &auth_a),
                ("X-Arkhe-Seat", "seat-b"),
                ("Idempotency-Key", "k-cross-seat"),
            ],
            &payload,
        )
        .await;
        assert_eq!(s3, 403);
        assert!(
            !meter_dir.join("events.jsonl").exists(),
            "rejected cross-seat/unauth requests must write zero meter lines"
        );

        // 4. Valid credential matching active seat-a -> 200 PASS and exactly 1 meter line.
        let (s4, t4) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Authorization", &auth_a),
                ("X-Arkhe-Seat", "seat-a"),
                ("Idempotency-Key", "k-ok-1"),
            ],
            &payload,
        )
        .await;
        assert_eq!(s4, 200, "{t4}");
        assert!(t4.contains("\"overall\":\"PASS\""), "{t4}");
        let lines = std::fs::read_to_string(meter_dir.join("events.jsonl")).unwrap();
        assert_eq!(lines.lines().count(), 1);

        let _ = std::fs::remove_dir_all(dir);
    }

    /// P-05: Multi-tenant roster isolation and key-rotation continuity:
    /// - Receipt of tenant A verified against roster of tenant B -> `signer: FAIL`
    /// - Rotating tenant A's key does not invalidate old tenant A receipts when
    ///   verified against tenant A's named historical roster.
    #[test]
    fn p05_multi_tenant_rosters_isolate_tenants_and_preserve_rotation_history() {
        use arkhe_flow::{admission_body, secret_from_seed, sign_body, trust_from_secrets};

        let a_flow_v1 = secret_from_seed("flow", [0x11; 32]).unwrap();
        let a_stor_v1 = secret_from_seed("storage", [0x12; 32]).unwrap();
        let a_anch_v1 = secret_from_seed("anchor", [0x13; 32]).unwrap();
        let trust_a_v1 = trust_from_secrets("tenant-a-v1", &[a_flow_v1.clone(), a_stor_v1, a_anch_v1]).unwrap();

        let a_flow_v2 = secret_from_seed("flow", [0x21; 32]).unwrap();
        let a_stor_v2 = secret_from_seed("storage", [0x22; 32]).unwrap();
        let a_anch_v2 = secret_from_seed("anchor", [0x23; 32]).unwrap();
        let trust_a_v2 = trust_from_secrets("tenant-a-v2", &[a_flow_v2.clone(), a_stor_v2, a_anch_v2]).unwrap();

        let b_flow = secret_from_seed("flow", [0x31; 32]).unwrap();
        let b_stor = secret_from_seed("storage", [0x32; 32]).unwrap();
        let b_anch = secret_from_seed("anchor", [0x33; 32]).unwrap();
        let trust_b = trust_from_secrets("tenant-b-v1", &[b_flow, b_stor, b_anch]).unwrap();

        let mut tenants = BTreeMap::new();
        tenants.insert("tenant-a".into(), vec![trust_a_v1.clone(), trust_a_v2.clone()]);
        tenants.insert("tenant-b".into(), vec![trust_b.clone()]);
        let rosters = TenantRosters {
            schema: TENANT_ROSTERS_SCHEMA.into(),
            tenants,
        };

        let subj = sha256_hex(b"doc-a");
        let pol = sha256_hex(&policy_bytes());
        let receipt_a_v1 = sign_body(&a_flow_v1, &admission_body("tenant-a", "emit", &subj, &pol).unwrap()).unwrap();
        let receipt_a_v2 = sign_body(&a_flow_v2, &admission_body("tenant-a", "emit", &subj, &pol).unwrap()).unwrap();

        let make_req = |receipt: Receipt, trust: Trust, purpose: &str, tenant: Option<&str>| VerifyRequest {
            receipt,
            trust,
            expect_purpose: Some(purpose.into()),
            tenant: tenant.map(str::to_owned),
            subject_sha256: Some(subj.clone()),
            policy_sha256: Some(pol.clone()),
            admission_id: None,
            commit_id: None,
            artifact_sha256: None,
            model_sha256: None,
            data_sha256: None,
            pipeline_sha256: None,
            plan_sha256: None,
            output_sha256: None,
            action_id: None,
            invariant: None,
            expect_invariant: None,
            expect_invariant_version: None,
            anchor_checkpoint: None,
            anchor_inclusion: None,
        };

        // Cross-tenant attempt: tenant A receipt against tenant B roster -> signer: FAIL.
        let cross = judge_with_rosters(
            &make_req(receipt_a_v1.clone(), trust_b.clone(), "tenant-b-v1", Some("tenant-b")),
            Some(&rosters),
        );
        assert_eq!(cross.components["signer"], "FAIL");
        assert_eq!(cross.overall, "FAIL");

        // Cross-tenant attempt passing tenant-a receipt with tenant-b's trust under tenant-a -> signer: FAIL.
        let spoof = judge_with_rosters(
            &make_req(receipt_a_v1.clone(), trust_b, "tenant-b-v1", Some("tenant-a")),
            Some(&rosters),
        );
        assert_eq!(spoof.components["signer"], "FAIL");
        assert_eq!(spoof.overall, "FAIL");

        // Key rotation: old tenant-a receipt still verifies against named trust_a_v1,
        // and new tenant-a receipt verifies against named trust_a_v2.
        let old_ok = judge_with_rosters(
            &make_req(receipt_a_v1, trust_a_v1, "tenant-a-v1", Some("tenant-a")),
            Some(&rosters),
        );
        assert_eq!(old_ok.components["signer"], "PASS");
        assert_eq!(old_ok.overall, "PASS");

        let new_ok = judge_with_rosters(
            &make_req(receipt_a_v2, trust_a_v2, "tenant-a-v2", Some("tenant-a")),
            Some(&rosters),
        );
        assert_eq!(new_ok.components["signer"], "PASS");
        assert_eq!(new_ok.overall, "PASS");
    }

    #[test]
    fn r02_judge_and_mcp_enforce_expect_invariant_version() {
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-mcp-r02-{stamp}"));
        emit_gate0(&dir).unwrap();
        let trust: arkhe_flow::Trust = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let action: Receipt = arkhe_flow::read_json(&dir.join("action.json")).unwrap();
        let signed_verdict: Receipt = arkhe_flow::read_json(&dir.join("verdict.json")).unwrap();
        let artifact = sha256_hex(&std::fs::read(dir.join("artifact.bin")).unwrap());
        let plan = sha256_hex(&std::fs::read(dir.join("plan.json")).unwrap());
        let model = sha256_hex(&std::fs::read(dir.join("model.json")).unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        let make_req = |expect_version: Option<&str>| VerifyRequest {
            receipt: action.clone(),
            trust: trust.clone(),
            expect_purpose: Some(GATE0_PURPOSE.to_string()),
            tenant: None,
            subject_sha256: None,
            policy_sha256: None,
            admission_id: None,
            commit_id: None,
            artifact_sha256: Some(artifact.clone()),
            model_sha256: Some(model.clone()),
            data_sha256: None,
            pipeline_sha256: None,
            plan_sha256: Some(plan.clone()),
            output_sha256: Some(artifact.clone()),
            action_id: None,
            invariant: Some(signed_verdict.clone()),
            expect_invariant: Some(arkhe_flow::GATE0_INVARIANT_ID.to_string()),
            expect_invariant_version: expect_version.map(str::to_owned),
            anchor_checkpoint: None,
            anchor_inclusion: None,
        };

        let ok = judge(&make_req(Some(arkhe_flow::GATE0_INVARIANT_VERSION)));
        assert_eq!(ok.components["llm_output"], "PASS");
        assert_eq!(ok.overall, "PASS");

        let bad = judge(&make_req(Some("2.0.0")));
        assert_eq!(bad.components["llm_output"], "FAIL");
        assert_eq!(bad.overall, "FAIL");
        assert!(
            bad.notes
                .iter()
                .any(|n| n.contains("1.0.0") && n.contains("2.0.0")),
            "expected both versions in notes: {:?}",
            bad.notes
        );

        let mcp_call = |expect_version: &str| {
            let response = handle_mcp_message(&json!({
                "jsonrpc": "2.0",
                "id": 99,
                "method": "tools/call",
                "params": {
                    "name": "verify_receipt",
                    "arguments": {
                        "receipt": action,
                        "trust": trust,
                        "expect_purpose": GATE0_PURPOSE,
                        "artifact_sha256": artifact,
                        "model_sha256": model,
                        "plan_sha256": plan,
                        "output_sha256": artifact,
                        "invariant": signed_verdict,
                        "expect_invariant": arkhe_flow::GATE0_INVARIANT_ID,
                        "expect_invariant_version": expect_version
                    }
                }
            }))
            .unwrap();
            assert_eq!(response["result"]["isError"], false);
            let text = response.pointer("/result/content/0/text").and_then(Value::as_str).unwrap();
            serde_json::from_str::<Value>(text).unwrap()
        };

        let mcp_ok = mcp_call("1.0.0");
        assert_eq!(mcp_ok["overall"], "PASS");
        assert_eq!(mcp_ok["components"]["llm_output"], "PASS");

        let mcp_bad = mcp_call("2.0.0");
        assert_eq!(mcp_bad["overall"], "FAIL");
        assert_eq!(mcp_bad["components"]["llm_output"], "FAIL");
    }

    #[tokio::test]
    async fn cloud_oidc_revocation_rate_limit_stripe_webhook_and_prometheus_metrics() {
        use std::sync::Arc;

        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("arkhe-cloud-http-{stamp}"));
        emit_gate0(&dir).unwrap();

        let idp_seed = [0x55u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-1".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };
        let stripe_cfg = arkhe_platform::StripeBillingConfig {
            stripe_account_id: "acct_live_1".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_cloud_test_999".into(),
            currency: "USD".into(),
            unit_price_minor: 50,
            webhook_tolerance_seconds: 300,
            payment_links: BTreeMap::new(),
            customer_portal_url: None,
        };
        let state = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                kms_keyring: None,
                revocations: Some(Arc::new(arkhe_platform::RevocationList::new())),
                rate_limiter: Some(Arc::new(arkhe_platform::TenantRateLimiter::new(2, 1).unwrap())),
                stripe_billing: Some(stripe_cfg.clone()),
                billing_ledger: Some(Arc::new(arkhe_platform::BillingLedger::new())),
                metrics: Arc::new(MetricsRegistry::default()),
            },
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let claims_a = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "svc-acme".into(),
            jti: "jti-acme-1".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "acme".into(),
            seat: "acme-prod".into(),
            roles: vec!["verifier".into()],
        };
        let claims_b = arkhe_platform::OidcClaims {
            sub: "svc-beta".into(),
            jti: "jti-beta-1".into(),
            tenant: "beta".into(),
            seat: "beta-prod".into(),
            ..claims_a.clone()
        };
        let jwt_a = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims_a, idp_seed).unwrap()
        );
        let jwt_b = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims_b, idp_seed).unwrap()
        );

        let receipt: Value = arkhe_flow::read_json(&dir.join("admission.json")).unwrap();
        let trust: Value = arkhe_flow::read_json(&dir.join("trust.json")).unwrap();
        let payload = serde_json::to_vec(&json!({
            "receipt": receipt,
            "trust": trust,
            "expect_purpose": GATE0_PURPOSE,
            "subject_sha256": sha256_hex(GATE0_SUBJECT),
            "policy_sha256": sha256_hex(&policy_bytes()),
        }))
        .unwrap();

        // 1. Traceparent propagation + OIDC auth + metering (2 requests consume tenant A capacity).
        let incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (s1, t1) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[
                ("Authorization", &jwt_a),
                ("Idempotency-Key", "k-a-1"),
                ("traceparent", incoming_tp),
            ],
            &payload,
        )
        .await;
        assert_eq!(s1, 200, "{t1}");
        assert!(t1.contains(incoming_tp), "expected traceparent echo: {t1}");
        assert!(t1.contains("\"overall\":\"PASS\""));

        let (s2, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_a), ("Idempotency-Key", "k-a-2")],
            &payload,
        )
        .await;
        assert_eq!(s2, 200);

        // 2. Third burst request for tenant A -> 429 Too Many Requests.
        let (s3, t3) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_a), ("Idempotency-Key", "k-a-3")],
            &payload,
        )
        .await;
        assert_eq!(s3, 429, "{t3}");
        assert!(t3.to_ascii_lowercase().contains("retry-after:"));

        // Tenant B is NOT rate-limited by tenant A.
        let (sb, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_b), ("Idempotency-Key", "k-b-1")],
            &payload,
        )
        .await;
        assert_eq!(sb, 200);

        // 3. Revoke tenant B's token via POST /v1/auth/revoke -> subsequent request gets 401.
        let revoke_body = serde_json::to_vec(&json!({
            "token_id": "jti-beta-1",
            "expires_at": now + 600
        }))
        .unwrap();
        let (sr, tr) = raw_http_request(
            addr,
            "POST",
            "/v1/auth/revoke",
            &[("Authorization", &jwt_a)],
            &revoke_body,
        )
        .await;
        assert_eq!(sr, 200, "{tr}");

        let (sb_revoked, _) = raw_http_request(
            addr,
            "POST",
            "/v1/verify",
            &[("Authorization", &jwt_b), ("Idempotency-Key", "k-b-2")],
            &payload,
        )
        .await;
        assert_eq!(sb_revoked, 401);

        // 4. Stripe webhook settlement: 2 metered units for acme @ 50 minor = 100 minor.
        let wh_body = serde_json::to_vec(&json!({
            "id": "evt_live_paid_1",
            "type": "invoice.paid",
            "data": {
                "stripe_invoice_id": "in_live_1",
                "stripe_customer_id": "cus_acme",
                "stripe_payment_intent_id": "pi_live_1",
                "tenant_id": "acme",
                "currency": "USD",
                "amount_paid_minor": 100
            }
        }))
        .unwrap();
        // Bad signature -> 401.
        let (sw_bad, _) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", "t=1,v1=deadbeef")],
            &wh_body,
        )
        .await;
        assert_eq!(sw_bad, 401);

        // Valid signature -> 200 with collects_payment: true and status: paid.
        let sig = arkhe_platform::sign_stripe_webhook_payload(
            &stripe_cfg.webhook_secret,
            now,
            &wh_body,
        );
        let (sw_ok, tw_ok) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &sig)],
            &wh_body,
        )
        .await;
        assert_eq!(sw_ok, 200, "{tw_ok}");
        assert!(tw_ok.contains("\"collects_payment\":true"), "{tw_ok}");
        assert!(tw_ok.contains("\"status\":\"paid\""), "{tw_ok}");

        // 5. Prometheus /metrics & /readyz report live counters.
        let (sr_ready, tr_ready) = raw_http_request(addr, "GET", "/readyz", &[], b"").await;
        assert_eq!(sr_ready, 200);
        assert!(tr_ready.contains("\"ready\":true"));

        let (sm, tm) = raw_http_request(addr, "GET", "/metrics", &[], b"").await;
        assert_eq!(sm, 200);
        assert!(tm.contains("arkhe_verify_requests_total{overall=\"PASS\"} 3"), "{tm}");
        assert!(tm.contains("arkhe_rate_limit_rejections_total 1"), "{tm}");
        assert!(tm.contains("arkhe_auth_rejections_total{reason=\"revoked\"} 1"), "{tm}");
        assert!(tm.contains("arkhe_stripe_webhooks_total{status=\"accepted\"} 1"), "{tm}");

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn billing_payment_links_portal_and_checkout_webhook_sync_end_to_end() {
        use std::sync::Arc;

        let idp_seed = [0x66u8; 32];
        let idp_pub = hex::encode(
            ed25519_dalek::SigningKey::from_bytes(&idp_seed)
                .verifying_key()
                .to_bytes(),
        );
        let oidc = arkhe_platform::OidcConfig {
            schema: arkhe_platform::OIDC_CONFIG_SCHEMA.into(),
            issuer: "https://idp.arkhe.cloud".into(),
            audience: "arkhe-verify-api".into(),
            clock_skew_seconds: 30,
            jwks: vec![arkhe_platform::JwkEd25519 {
                kid: "idp-1".into(),
                public_key_hex: idp_pub,
                active: true,
            }],
        };
        let mut payment_links = BTreeMap::new();
        payment_links.insert(
            "starter".into(),
            "https://buy.stripe.com/test_starter".into(),
        );
        payment_links.insert(
            "pro".into(),
            "https://buy.stripe.com/test_pro?prefilled_promo_code=ARKHE".into(),
        );
        payment_links.insert(
            "enterprise".into(),
            "https://buy.stripe.com/test_enterprise".into(),
        );
        let stripe_cfg = arkhe_platform::StripeBillingConfig {
            stripe_account_id: "acct_live_1".into(),
            meter_event_name: "arkhe_verify_units".into(),
            webhook_secret: "whsec_payment_links_test".into(),
            currency: "USD".into(),
            unit_price_minor: 50,
            webhook_tolerance_seconds: 300,
            payment_links,
            customer_portal_url: Some("https://billing.stripe.com/p/login/test_portal".into()),
        };
        stripe_cfg.validate().unwrap();
        let ledger = Arc::new(arkhe_platform::BillingLedger::new());
        let state = AppState {
            pool: None,
            platform: None,
            caller_auth: None,
            tenant_rosters: None,
            cloud: CloudState {
                oidc: Some(oidc.clone()),
                kms_keyring: None,
                revocations: None,
                rate_limiter: None,
                stripe_billing: Some(stripe_cfg.clone()),
                billing_ledger: Some(ledger.clone()),
                metrics: Arc::new(MetricsRegistry::default()),
            },
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, router_with(state)).await.unwrap();
        });

        // 1. Unauthenticated calls to /v1/billing/plans and /v1/billing/portal return 401.
        let (s_unauth_plans, _) = raw_http_request(addr, "GET", "/v1/billing/plans", &[], b"").await;
        assert_eq!(s_unauth_plans, 401);
        let (s_unauth_portal, _) =
            raw_http_request(addr, "GET", "/v1/billing/portal", &[], b"").await;
        assert_eq!(s_unauth_portal, 401);

        // Also verify unauthenticated calls return 401 even when auth is absent on the server.
        let unauth_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unauth_addr = unauth_listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(unauth_listener, router(None)).await.unwrap();
        });
        let (s_noauth_plans, _) =
            raw_http_request(unauth_addr, "GET", "/v1/billing/plans", &[], b"").await;
        assert_eq!(s_noauth_plans, 401);
        let (s_noauth_portal, _) =
            raw_http_request(unauth_addr, "GET", "/v1/billing/portal", &[], b"").await;
        assert_eq!(s_noauth_portal, 401);

        // 2. Authenticated GET /v1/billing/plans returns configured tiers with client_reference_id.
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
        let claims = arkhe_platform::OidcClaims {
            iss: oidc.issuer.clone(),
            aud: oidc.audience.clone(),
            sub: "svc-acme".into(),
            jti: "jti-acme-billing".into(),
            iat: now - 10,
            nbf: Some(now - 10),
            exp: now + 600,
            tenant: "acme".into(),
            seat: "acme-prod".into(),
            roles: vec!["billing".into()],
        };
        let jwt = format!(
            "Bearer {}",
            arkhe_platform::sign_oidc_jwt("idp-1", &claims, idp_seed).unwrap()
        );

        let (s_plans, t_plans) = raw_http_request(
            addr,
            "GET",
            "/v1/billing/plans",
            &[("Authorization", &jwt)],
            b"",
        )
        .await;
        assert_eq!(s_plans, 200, "{t_plans}");
        let body_plans: Value =
            serde_json::from_str(t_plans.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body_plans["tenant_id"], "acme");
        let plans = body_plans["plans"].as_array().unwrap();
        assert_eq!(plans.len(), 3);
        assert_eq!(plans[0]["tier"], "starter");
        assert_eq!(
            plans[0]["checkout_url"],
            "https://buy.stripe.com/test_starter?client_reference_id=acme"
        );
        assert_eq!(plans[0]["client_reference_id"], "acme");
        assert_eq!(plans[1]["tier"], "pro");
        assert_eq!(
            plans[1]["checkout_url"],
            "https://buy.stripe.com/test_pro?prefilled_promo_code=ARKHE&client_reference_id=acme"
        );
        assert_eq!(plans[2]["tier"], "enterprise");
        assert_eq!(
            plans[2]["checkout_url"],
            "https://buy.stripe.com/test_enterprise?client_reference_id=acme"
        );

        // 3. Authenticated GET /v1/billing/portal returns configured Customer Portal URL.
        let (s_portal, t_portal) = raw_http_request(
            addr,
            "GET",
            "/v1/billing/portal",
            &[("Authorization", &jwt)],
            b"",
        )
        .await;
        assert_eq!(s_portal, 200, "{t_portal}");
        let body_portal: Value =
            serde_json::from_str(t_portal.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body_portal["tenant_id"], "acme");
        assert_eq!(
            body_portal["portal_url"],
            "https://billing.stripe.com/p/login/test_portal"
        );

        // 4. Signed checkout.session.completed binds tenant -> customer and activates plan.
        let cs_body = serde_json::to_vec(&json!({
            "id": "evt_cs_http_1",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "id": "cs_live_1",
                    "client_reference_id": "acme",
                    "customer": "cus_acme_1",
                    "subscription": "sub_acme_1",
                    "metadata": { "plan_tier": "pro" }
                }
            }
        }))
        .unwrap();
        let cs_sig = arkhe_platform::sign_stripe_webhook_payload(
            &stripe_cfg.webhook_secret,
            now,
            &cs_body,
        );
        let (s_cs, t_cs) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &cs_sig)],
            &cs_body,
        )
        .await;
        assert_eq!(s_cs, 200, "{t_cs}");
        assert!(t_cs.contains("\"tenant_id\":\"acme\""), "{t_cs}");
        assert!(t_cs.contains("\"stripe_customer_id\":\"cus_acme_1\""), "{t_cs}");
        assert!(t_cs.contains("\"status\":\"active\""), "{t_cs}");

        // Replay of the same checkout event remains idempotent (200 OK).
        let (s_cs_replay, t_cs_replay) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &cs_sig)],
            &cs_body,
        )
        .await;
        assert_eq!(s_cs_replay, 200, "{t_cs_replay}");
        assert!(t_cs_replay.contains("\"status\":\"active\""), "{t_cs_replay}");

        // 5. Missing client_reference_id -> 422 Unprocessable Entity + webhook_rejected.
        let missing_ref_body = serde_json::to_vec(&json!({
            "id": "evt_cs_http_missing",
            "type": "checkout.session.completed",
            "data": { "object": { "customer": "cus_orphan" } }
        }))
        .unwrap();
        let missing_sig = arkhe_platform::sign_stripe_webhook_payload(
            &stripe_cfg.webhook_secret,
            now,
            &missing_ref_body,
        );
        let (s_missing, _) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &missing_sig)],
            &missing_ref_body,
        )
        .await;
        assert_eq!(s_missing, 422);

        // 6. Conflicting stripe_customer_id for existing tenant -> 422 + webhook_rejected.
        let conflict_body = serde_json::to_vec(&json!({
            "id": "evt_cs_http_conflict",
            "type": "checkout.session.completed",
            "data": {
                "object": {
                    "client_reference_id": "acme",
                    "customer": "cus_evil_999"
                }
            }
        }))
        .unwrap();
        let conflict_sig = arkhe_platform::sign_stripe_webhook_payload(
            &stripe_cfg.webhook_secret,
            now,
            &conflict_body,
        );
        let (s_conflict, _) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &conflict_sig)],
            &conflict_body,
        )
        .await;
        assert_eq!(s_conflict, 422);
        assert_eq!(
            ledger.get_tenant_account("acme").unwrap().stripe_customer_id,
            "cus_acme_1"
        );

        // 7. customer.subscription.updated and customer.subscription.deleted sync status.
        let sub_upd_body = serde_json::to_vec(&json!({
            "id": "evt_sub_http_upd",
            "type": "customer.subscription.updated",
            "data": {
                "object": {
                    "id": "sub_acme_1",
                    "customer": "cus_acme_1",
                    "status": "past_due",
                    "metadata": { "plan_tier": "enterprise" }
                }
            }
        }))
        .unwrap();
        let sub_upd_sig = arkhe_platform::sign_stripe_webhook_payload(
            &stripe_cfg.webhook_secret,
            now,
            &sub_upd_body,
        );
        let (s_upd, t_upd) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &sub_upd_sig)],
            &sub_upd_body,
        )
        .await;
        assert_eq!(s_upd, 200, "{t_upd}");
        assert!(t_upd.contains("\"status\":\"past_due\""), "{t_upd}");

        let sub_del_body = serde_json::to_vec(&json!({
            "id": "evt_sub_http_del",
            "type": "customer.subscription.deleted",
            "data": {
                "object": {
                    "id": "sub_acme_1",
                    "customer": "cus_acme_1"
                }
            }
        }))
        .unwrap();
        let sub_del_sig = arkhe_platform::sign_stripe_webhook_payload(
            &stripe_cfg.webhook_secret,
            now,
            &sub_del_body,
        );
        let (s_del, t_del) = raw_http_request(
            addr,
            "POST",
            "/v1/billing/webhooks/stripe",
            &[("Stripe-Signature", &sub_del_sig)],
            &sub_del_body,
        )
        .await;
        assert_eq!(s_del, 200, "{t_del}");
        assert!(t_del.contains("\"status\":\"canceled\""), "{t_del}");

        // Verify Prometheus metrics reflect accepted (4) and rejected (2) webhooks.
        let (sm, tm) = raw_http_request(addr, "GET", "/metrics", &[], b"").await;
        assert_eq!(sm, 200);
        assert!(
            tm.contains("arkhe_stripe_webhooks_total{status=\"accepted\"} 4"),
            "{tm}"
        );
        assert!(
            tm.contains("arkhe_stripe_webhooks_total{status=\"rejected\"} 2"),
            "{tm}"
        );
    }
}
