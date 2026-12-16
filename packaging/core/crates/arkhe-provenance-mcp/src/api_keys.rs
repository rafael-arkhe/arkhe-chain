//! Tenant-scoped opaque API keys (`ark_live_*` / `ark_test_*`) backed by
//! PostgreSQL `FORCE ROW LEVEL SECURITY` (`SET LOCAL app.tenant_id`) and an
//! in-memory store fallback when PostgreSQL is not configured.
//!
//! Guardrails:
//! - Plaintext API keys are NEVER persisted in PostgreSQL or memory.
//! - Only the non-secret prefix and SHA-256 hex digest are stored.
//! - Verification uses constant-time digest comparison and uniform HTTP 401 errors.

use crate::{AppState, KeysManage, ScopedCaller};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::{PgPool, Row};
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::watch;

const DEFAULT_GRACE_SECONDS: i64 = 900;
const MAX_GRACE_SECONDS: i64 = 86_400;
const ALLOWED_SCOPES: &[&str] = &["verify:read", "billing:read", "keys:manage"];

/// Default interval between background `last_used_at` flush passes.
pub const DEFAULT_LAST_USED_FLUSH_INTERVAL: std::time::Duration =
    std::time::Duration::from_secs(30);

/// Default maximum number of pending `(tenant_id, key_id)` entries kept in memory
/// between background `last_used_at` flush passes.
pub const DEFAULT_MAX_PENDING_LAST_USED: usize = 10_000;

static KEY_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Constant-time byte slice equality check for SHA-256 secret digests.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_hex(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    let mut filled = false;
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            filled = true;
        }
    }
    if !filled {
        let count = KEY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let now = Utc::now().timestamp_nanos_opt().unwrap_or(0);
        let pid = std::process::id();
        let digest = Sha256::digest(format!("arkhe-key:{now}:{pid}:{count}").as_bytes());
        for (i, slot) in buf.iter_mut().enumerate() {
            *slot = digest[i % digest.len()];
        }
    }
    hex::encode(buf)
}

fn sha256_bytes(secret: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    hasher.finalize().into()
}

fn sha256_hex(secret: &str) -> String {
    hex::encode(sha256_bytes(secret))
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn resolve_requested_scopes(req_scopes: &Option<Vec<String>>) -> Result<Vec<String>, ApiKeyError> {
    match req_scopes {
        Some(list) if !list.is_empty() => {
            let mut deduped = Vec::new();
            for scope in list {
                let s = scope.trim();
                if !ALLOWED_SCOPES.contains(&s) {
                    return Err(ApiKeyError::BadRequest(format!(
                        "escopo '{s}' não é permitido"
                    )));
                }
                if !deduped.iter().any(|existing| existing == s) {
                    deduped.push(s.to_string());
                }
            }
            Ok(deduped)
        }
        Some(_) => Err(ApiKeyError::BadRequest(
            "informe pelo menos um escopo válido".into(),
        )),
        None => Ok(vec!["verify:read".to_string()]),
    }
}

fn insufficient_scope_response(
    locale: arkhe_l10n::Locale,
    pt_br: &'static str,
    en_us: &'static str,
    traceparent: &str,
) -> Response {
    let msg = match locale {
        arkhe_l10n::Locale::EnUs => en_us,
        arkhe_l10n::Locale::PtBr | arkhe_l10n::Locale::PtPt => pt_br,
    };
    crate::http_error::HttpApiError::with_message(
        StatusCode::FORBIDDEN,
        locale,
        "INSUFFICIENT_SCOPE",
        msg,
    )
    .with_header("traceparent", traceparent)
    .into_response()
}

fn generate_opaque_secret(environment: &str) -> (String, String, String) {
    let env_tag = if environment == "test" {
        "test"
    } else {
        "live"
    };
    let secret = format!("ark_{env_tag}_{}", random_hex(24));
    let prefix = secret.chars().take(13).collect::<String>();
    let hash = sha256_hex(&secret);
    (secret, prefix, hash)
}

#[derive(Debug, Clone)]
struct ApiKeyRecord {
    id: String,
    tenant_id: String,
    seat: String,
    display_name: String,
    key_prefix: String,
    secret_hash: String,
    scopes: Vec<String>,
    status: String,
    created_at: DateTime<Utc>,
    expires_at: Option<DateTime<Utc>>,
    grace_expires_at: Option<DateTime<Utc>>,
    revoked_at: Option<DateTime<Utc>>,
    last_used_at: Option<DateTime<Utc>>,
    rotated_to_key_id: Option<String>,
}

impl ApiKeyRecord {
    fn to_summary(&self) -> ApiKeySummary {
        ApiKeySummary {
            id: self.id.clone(),
            tenant_id: self.tenant_id.clone(),
            seat: self.seat.clone(),
            name: self.display_name.clone(),
            key_prefix: self.key_prefix.clone(),
            scopes: self.scopes.clone(),
            status: self.status.clone(),
            created_at: self.created_at,
            expires_at: self.expires_at,
            grace_expires_at: self.grace_expires_at,
            revoked_at: self.revoked_at,
            last_used_at: self.last_used_at,
            rotated_to_key_id: self.rotated_to_key_id.clone(),
        }
    }
}

/// Public API key metadata returned by create, list, and rotate endpoints.
/// Never contains `secret` or `secret_hash`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiKeySummary {
    pub id: String,
    pub tenant_id: String,
    pub seat: String,
    pub name: String,
    pub key_prefix: String,
    pub scopes: Vec<String>,
    pub status: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: Option<DateTime<Utc>>,
    pub grace_expires_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub rotated_to_key_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateApiKeyRequest {
    pub name: String,
    #[serde(default)]
    pub seat: Option<String>,
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
    #[serde(default)]
    pub environment: Option<String>,
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RotateApiKeyRequest {
    #[serde(default)]
    pub grace_seconds: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateApiKeyResponse {
    pub key: ApiKeySummary,
    pub secret: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RotateApiKeyResponse {
    pub rotated_key_id: String,
    pub grace_expires_at: DateTime<Utc>,
    pub key: ApiKeySummary,
    pub secret: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedApiKey {
    pub id: String,
    pub tenant_id: String,
    pub seat: String,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyKeyError {
    Invalid,
    Revoked,
    Expired,
}

#[derive(Debug)]
pub enum ApiKeyError {
    BadRequest(String),
    NotFound,
    Conflict(String),
    Database(String),
}

/// Multi-tenant opaque API key store supporting PostgreSQL `FORCE ROW LEVEL SECURITY`
/// (`SELECT set_config('app.tenant_id', $1, true)`) and in-memory fallback.
#[derive(Debug)]
pub struct ApiKeyStore {
    records: Mutex<BTreeMap<String, ApiKeyRecord>>,
    prefix_tenants: Mutex<BTreeMap<String, Vec<String>>>,
    pending_last_used: Mutex<BTreeMap<(String, String), DateTime<Utc>>>,
    max_pending_last_used: usize,
}

impl Default for ApiKeyStore {
    fn default() -> Self {
        Self {
            records: Mutex::new(BTreeMap::new()),
            prefix_tenants: Mutex::new(BTreeMap::new()),
            pending_last_used: Mutex::new(BTreeMap::new()),
            max_pending_last_used: DEFAULT_MAX_PENDING_LAST_USED,
        }
    }
}

impl ApiKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_max_pending_last_used(mut self, max_entries: usize) -> Self {
        self.max_pending_last_used = max_entries;
        self
    }

    pub fn pending_last_used_count(&self) -> usize {
        self.pending_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Record a dirty `(tenant_id, key_id) -> latest_seen_at` entry in the bounded
    /// in-memory coalescing map. Existing keys are updated monotonically; when the
    /// cap is reached, the entry with the oldest timestamp is evicted so memory
    /// stays bounded under key-spray load.
    pub fn record_last_used(&self, tenant_id: &str, key_id: &str, seen_at: DateTime<Utc>) {
        if self.max_pending_last_used == 0 {
            return;
        }
        let mut guard = self
            .pending_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let key = (tenant_id.to_string(), key_id.to_string());
        if let Some(existing) = guard.get_mut(&key) {
            if seen_at > *existing {
                *existing = seen_at;
            }
            return;
        }
        if guard.len() >= self.max_pending_last_used {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(key, seen_at);
    }

    /// Flush all dirty `last_used_at` timestamps grouped by `tenant_id`, running one
    /// transaction per tenant under `SET LOCAL app.tenant_id` with a batched `unnest`
    /// `UPDATE` that preserves monotonic timestamps.
    pub async fn flush_last_used_once(&self, pool: &PgPool) -> Result<usize, ApiKeyError> {
        let drained = {
            let mut guard = self
                .pending_last_used
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        if drained.is_empty() {
            return Ok(0);
        }

        let mut by_tenant: BTreeMap<String, (Vec<String>, Vec<DateTime<Utc>>)> = BTreeMap::new();
        for ((tenant_id, key_id), ts) in drained {
            let entry = by_tenant.entry(tenant_id).or_default();
            entry.0.push(key_id);
            entry.1.push(ts);
        }

        let mut total_flushed: usize = 0;
        let mut first_err: Option<ApiKeyError> = None;

        for (tenant_id, (key_ids, timestamps)) in by_tenant {
            let res: Result<u64, sqlx::Error> = async {
                let mut tx = pool.begin().await?;
                sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                    .bind(&tenant_id)
                    .execute(&mut *tx)
                    .await?;
                let done = sqlx::query(
                    "UPDATE api_keys AS ak \
                     SET last_used_at = GREATEST(COALESCE(ak.last_used_at, '-infinity'::timestamptz), v.ts) \
                     FROM unnest($1::text[], $2::timestamptz[]) AS v(id, ts) \
                     WHERE ak.id = v.id",
                )
                .bind(&key_ids)
                .bind(&timestamps)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(done.rows_affected())
            }
            .await;

            match res {
                Ok(rows) => {
                    total_flushed += rows as usize;
                }
                Err(err) => {
                    tracing::warn!(
                        tenant_id = %tenant_id,
                        key_count = key_ids.len(),
                        error = %err,
                        "failed to flush API key last_used_at batch; re-queueing entries"
                    );
                    for (key_id, ts) in key_ids.into_iter().zip(timestamps.into_iter()) {
                        self.record_last_used(&tenant_id, &key_id, ts);
                    }
                    if first_err.is_none() {
                        first_err = Some(ApiKeyError::Database(err.to_string()));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(total_flushed)
    }

    /// Spawn a background task that periodically flushes coalesced `last_used_at`
    /// timestamps to PostgreSQL and drains remaining dirty entries when `shutdown`
    /// receives `true`.
    pub fn spawn_last_used_flush_loop(
        self: Arc<Self>,
        pool: PgPool,
        interval: std::time::Duration,
        mut shutdown: watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate startup tick so the first flush happens after `interval`.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        match self.flush_last_used_once(&pool).await {
                            Ok(flushed) if flushed > 0 => {
                                tracing::debug!(flushed, "flushed coalesced API key last_used_at batch");
                            }
                            Ok(_) => {}
                            Err(err) => {
                                tracing::warn!(error = ?err, "API key last_used_at flush pass failed");
                            }
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
            // Final drain on graceful shutdown.
            match self.flush_last_used_once(&pool).await {
                Ok(flushed) if flushed > 0 => {
                    tracing::info!(
                        flushed,
                        "drained pending API key last_used_at updates during graceful shutdown"
                    );
                }
                Ok(_) => {}
                Err(err) => {
                    tracing::warn!(
                        error = ?err,
                        "final API key last_used_at drain failed during shutdown"
                    );
                }
            }
        })
    }

    pub fn has_any_keys(&self) -> bool {
        let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        !guard.is_empty()
    }

    fn index_prefix(&self, prefix: &str, tenant_id: &str) {
        let mut idx = self
            .prefix_tenants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = idx.entry(prefix.to_string()).or_default();
        if !entry.iter().any(|t| t == tenant_id) {
            entry.push(tenant_id.to_string());
        }
    }

    fn candidate_tenants_for_prefix(&self, prefix: &str) -> Vec<String> {
        let idx = self
            .prefix_tenants
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        idx.get(prefix).cloned().unwrap_or_default()
    }

    pub async fn create(
        &self,
        pool: Option<&PgPool>,
        tenant_id: &str,
        default_seat: &str,
        req: &CreateApiKeyRequest,
    ) -> Result<CreateApiKeyResponse, ApiKeyError> {
        let name = req.name.trim();
        if name.is_empty() || name.len() > 128 {
            return Err(ApiKeyError::BadRequest(
                "o nome da chave deve ter entre 1 e 128 caracteres".into(),
            ));
        }
        let seat = req
            .seat
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(default_seat);
        if !valid_identifier(seat) {
            return Err(ApiKeyError::BadRequest(
                "identificador de assento (seat) inválido".into(),
            ));
        }
        let env = match req.environment.as_deref().map(str::trim) {
            None | Some("") | Some("live") => "live",
            Some("test") => "test",
            Some(_) => {
                return Err(ApiKeyError::BadRequest(
                    "ambiente inválido; use 'live' ou 'test'".into(),
                ));
            }
        };
        let scopes = resolve_requested_scopes(&req.scopes)?;
        let now = Utc::now();
        let expires_at = if let Some(exp) = req.expires_at {
            if exp <= now {
                return Err(ApiKeyError::BadRequest(
                    "a data de expiração deve estar no futuro".into(),
                ));
            }
            Some(exp)
        } else if let Some(days) = req.expires_in_days {
            if !(1..=3650).contains(&days) {
                return Err(ApiKeyError::BadRequest(
                    "expires_in_days deve estar entre 1 e 3650".into(),
                ));
            }
            Some(now + Duration::days(days))
        } else {
            None
        };

        let id = format!("key_{}", random_hex(12));
        let (secret, key_prefix, secret_hash) = generate_opaque_secret(env);
        let record = ApiKeyRecord {
            id: id.clone(),
            tenant_id: tenant_id.to_string(),
            seat: seat.to_string(),
            display_name: name.to_string(),
            key_prefix: key_prefix.clone(),
            secret_hash: secret_hash.clone(),
            scopes: scopes.clone(),
            status: "active".to_string(),
            created_at: now,
            expires_at,
            grace_expires_at: None,
            revoked_at: None,
            last_used_at: None,
            rotated_to_key_id: None,
        };

        if let Some(pg) = pool {
            let mut tx = pg
                .begin()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(tenant_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            sqlx::query(
                "INSERT INTO api_keys \
                 (id, tenant_id, seat, display_name, key_prefix, secret_hash, scopes, status, created_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9)",
            )
            .bind(&record.id)
            .bind(&record.tenant_id)
            .bind(&record.seat)
            .bind(&record.display_name)
            .bind(&record.key_prefix)
            .bind(&record.secret_hash)
            .bind(&record.scopes)
            .bind(record.created_at)
            .bind(record.expires_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
        }

        self.index_prefix(&record.key_prefix, &record.tenant_id);
        let summary = record.to_summary();
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(id, record);
        Ok(CreateApiKeyResponse {
            key: summary,
            secret,
        })
    }

    pub async fn list(
        &self,
        pool: Option<&PgPool>,
        tenant_id: &str,
    ) -> Result<Vec<ApiKeySummary>, ApiKeyError> {
        if let Some(pg) = pool {
            let mut tx = pg
                .begin()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(tenant_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            let rows = sqlx::query(
                "SELECT id, tenant_id, seat, display_name, key_prefix, scopes, status, \
                        created_at, expires_at, grace_expires_at, revoked_at, last_used_at, rotated_to_key_id \
                 FROM api_keys \
                 ORDER BY created_at DESC",
            )
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            let mut out = Vec::with_capacity(rows.len());
            for row in rows {
                let prefix: String = row.get("key_prefix");
                let tid: String = row.get("tenant_id");
                self.index_prefix(&prefix, &tid);
                out.push(ApiKeySummary {
                    id: row.get("id"),
                    tenant_id: tid,
                    seat: row.get("seat"),
                    name: row.get("display_name"),
                    key_prefix: prefix,
                    scopes: row.get("scopes"),
                    status: row.get("status"),
                    created_at: row.get("created_at"),
                    expires_at: row.get("expires_at"),
                    grace_expires_at: row.get("grace_expires_at"),
                    revoked_at: row.get("revoked_at"),
                    last_used_at: row.get("last_used_at"),
                    rotated_to_key_id: row.get("rotated_to_key_id"),
                });
            }
            return Ok(out);
        }

        let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let mut items: Vec<ApiKeySummary> = guard
            .values()
            .filter(|rec| rec.tenant_id == tenant_id)
            .map(ApiKeyRecord::to_summary)
            .collect();
        items.sort_by_key(|a| std::cmp::Reverse(a.created_at));
        Ok(items)
    }

    pub async fn rotate(
        &self,
        pool: Option<&PgPool>,
        tenant_id: &str,
        key_id: &str,
        grace_seconds: Option<i64>,
    ) -> Result<RotateApiKeyResponse, ApiKeyError> {
        let grace = grace_seconds.unwrap_or(DEFAULT_GRACE_SECONDS);
        if !(0..=MAX_GRACE_SECONDS).contains(&grace) {
            return Err(ApiKeyError::BadRequest(format!(
                "grace_seconds deve estar entre 0 e {MAX_GRACE_SECONDS}"
            )));
        }
        let now = Utc::now();
        let grace_expires_at = now + Duration::seconds(grace);

        let existing = if let Some(pg) = pool {
            let mut tx = pg
                .begin()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(tenant_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            let row = sqlx::query(
                "SELECT id, tenant_id, seat, display_name, key_prefix, scopes, status, expires_at \
                 FROM api_keys WHERE id = $1",
            )
            .bind(key_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            let Some(row) = row else {
                return Err(ApiKeyError::NotFound);
            };
            let status: String = row.get("status");
            if status == "revoked" {
                return Err(ApiKeyError::Conflict(
                    "não é possível rotacionar uma chave revogada".into(),
                ));
            }
            let old_prefix: String = row.get("key_prefix");
            let env = if old_prefix.starts_with("ark_test_") {
                "test"
            } else {
                "live"
            };
            let new_id = format!("key_{}", random_hex(12));
            let (secret, new_prefix, secret_hash) = generate_opaque_secret(env);
            let seat: String = row.get("seat");
            let display_name: String = row.get("display_name");
            let scopes: Vec<String> = row.get("scopes");
            let expires_at: Option<DateTime<Utc>> = row.get("expires_at");

            sqlx::query(
                "INSERT INTO api_keys \
                 (id, tenant_id, seat, display_name, key_prefix, secret_hash, scopes, status, created_at, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, 'active', $8, $9)",
            )
            .bind(&new_id)
            .bind(tenant_id)
            .bind(&seat)
            .bind(&display_name)
            .bind(&new_prefix)
            .bind(&secret_hash)
            .bind(&scopes)
            .bind(now)
            .bind(expires_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiKeyError::Database(e.to_string()))?;

            sqlx::query(
                "UPDATE api_keys \
                 SET status = 'rotating', grace_expires_at = $2, rotated_to_key_id = $3 \
                 WHERE id = $1",
            )
            .bind(key_id)
            .bind(grace_expires_at)
            .bind(&new_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiKeyError::Database(e.to_string()))?;

            tx.commit()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;

            let new_record = ApiKeyRecord {
                id: new_id.clone(),
                tenant_id: tenant_id.to_string(),
                seat,
                display_name,
                key_prefix: new_prefix.clone(),
                secret_hash,
                scopes,
                status: "active".to_string(),
                created_at: now,
                expires_at,
                grace_expires_at: None,
                revoked_at: None,
                last_used_at: None,
                rotated_to_key_id: None,
            };
            self.index_prefix(&new_prefix, tenant_id);
            let summary = new_record.to_summary();
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old_rec) = guard.get_mut(key_id) {
                old_rec.status = "rotating".to_string();
                old_rec.grace_expires_at = Some(grace_expires_at);
                old_rec.rotated_to_key_id = Some(new_id.clone());
            }
            guard.insert(new_id, new_record);
            return Ok(RotateApiKeyResponse {
                rotated_key_id: key_id.to_string(),
                grace_expires_at,
                key: summary,
                secret,
            });
        } else {
            let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .get(key_id)
                .filter(|rec| rec.tenant_id == tenant_id)
                .cloned()
        };

        let Some(old) = existing else {
            return Err(ApiKeyError::NotFound);
        };
        if old.status == "revoked" {
            return Err(ApiKeyError::Conflict(
                "não é possível rotacionar uma chave revogada".into(),
            ));
        }
        let env = if old.key_prefix.starts_with("ark_test_") {
            "test"
        } else {
            "live"
        };
        let new_id = format!("key_{}", random_hex(12));
        let (secret, new_prefix, secret_hash) = generate_opaque_secret(env);
        let new_record = ApiKeyRecord {
            id: new_id.clone(),
            tenant_id: old.tenant_id.clone(),
            seat: old.seat.clone(),
            display_name: old.display_name.clone(),
            key_prefix: new_prefix.clone(),
            secret_hash,
            scopes: old.scopes.clone(),
            status: "active".to_string(),
            created_at: now,
            expires_at: old.expires_at,
            grace_expires_at: None,
            revoked_at: None,
            last_used_at: None,
            rotated_to_key_id: None,
        };
        self.index_prefix(&new_prefix, &old.tenant_id);
        let summary = new_record.to_summary();
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old_rec) = guard.get_mut(key_id) {
            old_rec.status = "rotating".to_string();
            old_rec.grace_expires_at = Some(grace_expires_at);
            old_rec.rotated_to_key_id = Some(new_id.clone());
        }
        guard.insert(new_id, new_record);
        Ok(RotateApiKeyResponse {
            rotated_key_id: key_id.to_string(),
            grace_expires_at,
            key: summary,
            secret,
        })
    }

    pub async fn revoke(
        &self,
        pool: Option<&PgPool>,
        tenant_id: &str,
        key_id: &str,
    ) -> Result<(), ApiKeyError> {
        let now = Utc::now();
        if let Some(pg) = pool {
            let mut tx = pg
                .begin()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(tenant_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            let done = sqlx::query(
                "UPDATE api_keys \
                 SET status = 'revoked', revoked_at = $2, grace_expires_at = NULL \
                 WHERE id = $1",
            )
            .bind(key_id)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            if done.rows_affected() == 0 {
                return Err(ApiKeyError::NotFound);
            }
            tx.commit()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(rec) = guard.get_mut(key_id) {
                rec.status = "revoked".to_string();
                rec.revoked_at = Some(now);
                rec.grace_expires_at = None;
            }
            return Ok(());
        }

        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let Some(rec) = guard
            .get_mut(key_id)
            .filter(|rec| rec.tenant_id == tenant_id)
        else {
            return Err(ApiKeyError::NotFound);
        };
        rec.status = "revoked".to_string();
        rec.revoked_at = Some(now);
        rec.grace_expires_at = None;
        Ok(())
    }

    pub async fn verify_secret(
        &self,
        pool: Option<&PgPool>,
        tenant_hint: Option<&str>,
        raw_secret: &str,
        now: DateTime<Utc>,
    ) -> Result<VerifiedApiKey, VerifyKeyError> {
        if !(raw_secret.starts_with("ark_live_") || raw_secret.starts_with("ark_test_"))
            || raw_secret.len() < 16
        {
            return Err(VerifyKeyError::Invalid);
        }
        let prefix = raw_secret.chars().take(13).collect::<String>();
        let candidate_digest = sha256_bytes(raw_secret);

        if let Some(pg) = pool {
            let mut tenants = Vec::new();
            if let Some(hint) = tenant_hint.map(str::trim).filter(|s| !s.is_empty()) {
                tenants.push(hint.to_string());
            } else {
                tenants = self.candidate_tenants_for_prefix(&prefix);
            }
            for tenant_id in tenants {
                let mut tx = match pg.begin().await {
                    Ok(tx) => tx,
                    Err(_) => return Err(VerifyKeyError::Invalid),
                };
                if sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                    .bind(&tenant_id)
                    .execute(&mut *tx)
                    .await
                    .is_err()
                {
                    continue;
                }
                let rows = match sqlx::query(
                    "SELECT id, tenant_id, seat, secret_hash, scopes, status, expires_at, grace_expires_at \
                     FROM api_keys WHERE key_prefix = $1",
                )
                .bind(&prefix)
                .fetch_all(&mut *tx)
                .await
                {
                    Ok(rows) => rows,
                    Err(_) => continue,
                };
                for row in rows {
                    let stored_hex: String = row.get("secret_hash");
                    let Ok(stored_bytes) = hex::decode(&stored_hex) else {
                        continue;
                    };
                    if !constant_time_eq(&candidate_digest, &stored_bytes) {
                        continue;
                    }
                    let status: String = row.get("status");
                    let expires_at: Option<DateTime<Utc>> = row.get("expires_at");
                    let grace_expires_at: Option<DateTime<Utc>> = row.get("grace_expires_at");
                    if status == "revoked" {
                        return Err(VerifyKeyError::Revoked);
                    }
                    if let Some(exp) = expires_at {
                        if now >= exp {
                            return Err(VerifyKeyError::Expired);
                        }
                    }
                    if status == "rotating" {
                        match grace_expires_at {
                            Some(grace_exp) if now < grace_exp => {}
                            _ => return Err(VerifyKeyError::Expired),
                        }
                    } else if status != "active" {
                        return Err(VerifyKeyError::Invalid);
                    }
                    let id: String = row.get("id");
                    let seat: String = row.get("seat");
                    let scopes: Vec<String> = row.get("scopes");
                    let _ = sqlx::query(
                        "UPDATE api_keys SET last_used_at = clock_timestamp() WHERE id = $1",
                    )
                    .bind(&id)
                    .execute(&mut *tx)
                    .await;
                    let _ = tx.commit().await;
                    let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(rec) = guard.get_mut(&id) {
                        rec.last_used_at = Some(now);
                    }
                    return Ok(VerifiedApiKey {
                        id,
                        tenant_id,
                        seat,
                        scopes,
                    });
                }
            }
            return Err(VerifyKeyError::Invalid);
        }

        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        let mut matched_id: Option<String> = None;
        for (id, rec) in guard.iter() {
            if rec.key_prefix != prefix {
                continue;
            }
            if let Some(hint) = tenant_hint.map(str::trim).filter(|s| !s.is_empty()) {
                if rec.tenant_id != hint {
                    continue;
                }
            }
            let Ok(stored_bytes) = hex::decode(&rec.secret_hash) else {
                continue;
            };
            if constant_time_eq(&candidate_digest, &stored_bytes) {
                matched_id = Some(id.clone());
                break;
            }
        }
        let Some(id) = matched_id else {
            return Err(VerifyKeyError::Invalid);
        };
        let rec = guard.get_mut(&id).expect("matched key exists");
        if rec.status == "revoked" {
            return Err(VerifyKeyError::Revoked);
        }
        if let Some(exp) = rec.expires_at {
            if now >= exp {
                return Err(VerifyKeyError::Expired);
            }
        }
        if rec.status == "rotating" {
            match rec.grace_expires_at {
                Some(grace_exp) if now < grace_exp => {}
                _ => return Err(VerifyKeyError::Expired),
            }
        } else if rec.status != "active" {
            return Err(VerifyKeyError::Invalid);
        }
        rec.last_used_at = Some(now);
        Ok(VerifiedApiKey {
            id: rec.id.clone(),
            tenant_id: rec.tenant_id.clone(),
            seat: rec.seat.clone(),
            scopes: rec.scopes.clone(),
        })
    }
}

fn map_api_key_error(err: ApiKeyError) -> Response {
    match err {
        ApiKeyError::BadRequest(msg) => {
            (StatusCode::BAD_REQUEST, Json(json!({ "error": msg }))).into_response()
        }
        ApiKeyError::NotFound => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "chave de API não encontrada" })),
        )
            .into_response(),
        ApiKeyError::Conflict(msg) => {
            (StatusCode::CONFLICT, Json(json!({ "error": msg }))).into_response()
        }
        ApiKeyError::Database(msg) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": format!("falha ao acessar armazenamento de chaves: {msg}") })),
        )
            .into_response(),
    }
}

/// `POST /v1/auth/keys`: cria uma nova chave de API opaca para o tenant autenticado.
/// O segredo `ark_live_*` ou `ark_test_*` é retornado apenas nesta resposta.
pub async fn create_api_key_http(
    State(state): State<AppState>,
    caller: ScopedCaller<KeysManage>,
    headers: HeaderMap,
    Json(req): Json<CreateApiKeyRequest>,
) -> Response {
    let locale = crate::http_error::resolve_locale(&headers);
    let traceparent = arkhe_telemetry::current_traceparent()
        .unwrap_or_else(|| crate::cloud::resolve_traceparent(&headers));
    let tenant_id = caller.tenant_id();
    let caller = caller.caller;
    let requested_seat = req
        .seat
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(caller.seat.as_str());
    if requested_seat != caller.seat && !caller.is_operator() {
        state
            .cloud
            .metrics
            .auth_rejected_cross_seat
            .fetch_add(1, Ordering::Relaxed);
        return crate::http_error::HttpApiError::new(
            StatusCode::FORBIDDEN,
            locale,
            "SEAT_MISMATCH",
            "verify.error.SEAT_MISMATCH",
        )
        .with_header("traceparent", &traceparent)
        .into_response();
    }
    let requested_scopes = match resolve_requested_scopes(&req.scopes) {
        Ok(scopes) => scopes,
        Err(err) => return map_api_key_error(err),
    };
    if !caller.allows_scopes(&requested_scopes) {
        return insufficient_scope_response(
            locale,
            "A credencial do chamador não possui todos os escopos solicitados.",
            "Caller credential does not hold all requested scopes.",
            &traceparent,
        );
    }
    match state
        .cloud
        .api_keys
        .create(state.pool.as_ref(), &tenant_id, &caller.seat, &req)
        .await
    {
        Ok(created) => (StatusCode::CREATED, Json(created)).into_response(),
        Err(err) => map_api_key_error(err),
    }
}

/// `GET /v1/auth/keys`: lista metadados e prefixos não secretos das chaves do tenant autenticado.
pub async fn list_api_keys_http(
    State(state): State<AppState>,
    caller: ScopedCaller<KeysManage>,
) -> Response {
    let tenant_id = caller.tenant_id();
    match state
        .cloud
        .api_keys
        .list(state.pool.as_ref(), &tenant_id)
        .await
    {
        Ok(keys) => (
            StatusCode::OK,
            Json(json!({
                "tenant_id": tenant_id,
                "keys": keys,
            })),
        )
            .into_response(),
        Err(err) => map_api_key_error(err),
    }
}

/// `POST /v1/auth/keys/{id}/rotate`: rotaciona uma chave mantendo a antiga válida durante a janela de carência.
pub async fn rotate_api_key_http(
    State(state): State<AppState>,
    caller: ScopedCaller<KeysManage>,
    Path(id): Path<String>,
    body: Option<Json<RotateApiKeyRequest>>,
) -> Response {
    let tenant_id = caller.tenant_id();
    let grace_seconds = body.and_then(|Json(req)| req.grace_seconds);
    match state
        .cloud
        .api_keys
        .rotate(state.pool.as_ref(), &tenant_id, &id, grace_seconds)
        .await
    {
        Ok(rotated) => (StatusCode::OK, Json(rotated)).into_response(),
        Err(err) => map_api_key_error(err),
    }
}

/// `DELETE /v1/auth/keys/{id}`: revoga imediatamente uma chave de API do tenant autenticado.
pub async fn revoke_api_key_http(
    State(state): State<AppState>,
    caller: ScopedCaller<KeysManage>,
    Path(id): Path<String>,
) -> Response {
    let tenant_id = caller.tenant_id();
    match state
        .cloud
        .api_keys
        .revoke(state.pool.as_ref(), &tenant_id, &id)
        .await
    {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({
                "revoked": true,
                "id": id,
            })),
        )
            .into_response(),
        Err(err) => map_api_key_error(err),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coalescing_map_preserves_monotonic_timestamps_and_evicts_oldest_at_cap() {
        let store = ApiKeyStore::new().with_max_pending_last_used(2);
        let t1 = Utc::now();
        let t2 = t1 + Duration::seconds(10);
        let t3 = t1 + Duration::seconds(20);
        let t0 = t1 - Duration::seconds(5);

        store.record_last_used("tenant-a", "key-1", t2);
        // Older timestamp for same key must not regress.
        store.record_last_used("tenant-a", "key-1", t0);
        store.record_last_used("tenant-a", "key-2", t1);
        assert_eq!(store.pending_last_used_count(), 2);

        // Inserting a third key above cap=2 must evict key-2 (oldest timestamp t1 < t2).
        store.record_last_used("tenant-b", "key-3", t3);
        assert_eq!(store.pending_last_used_count(), 2);

        let guard = store.pending_last_used.lock().unwrap();
        assert_eq!(guard.get(&("tenant-a".into(), "key-1".into())), Some(&t2));
        assert_eq!(guard.get(&("tenant-a".into(), "key-2".into())), None);
        assert_eq!(guard.get(&("tenant-b".into(), "key-3".into())), Some(&t3));
    }
}
