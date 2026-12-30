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
use futures_util::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlx::postgres::PgListener;
use sqlx::{PgPool, Row};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};
use tokio::sync::watch;
use tokio::task::JoinHandle;

const DEFAULT_GRACE_SECONDS: i64 = 900;
const MAX_GRACE_SECONDS: i64 = 86_400;
const ALLOWED_SCOPES: &[&str] = &[
    "verify:read",
    "billing:read",
    "billing:manage",
    "keys:manage",
];

/// Default upper bound on distinct `(tenant_id, key_id)` entries queued for
/// asynchronous `last_used_at` persistence between flush ticks.
pub const DEFAULT_MAX_PENDING_LAST_USED: usize = 10_000;

/// Default maximum number of concurrent per-tenant PostgreSQL probes when
/// `x-arkhe-tenant` is omitted and multiple tenants share a 13-character prefix.
pub const DEFAULT_MAX_CONCURRENT_TENANT_PROBES: usize = 4;

/// Default interval in seconds between background `last_used_at` flush passes.
pub const DEFAULT_LAST_USED_FLUSH_INTERVAL_SECS: u64 = 5;

/// Canal PostgreSQL `LISTEN/NOTIFY` usado para propagar invalidações de chaves de API entre pods.
pub const API_KEY_INVALIDATION_CHANNEL: &str = "arkhe_api_key_invalidation";
/// TTL padrão do cache em memória de chaves verificadas (fallback de segurança caso `NOTIFY` atrase).
pub const DEFAULT_KEY_CACHE_TTL: StdDuration = StdDuration::from_secs(15);
/// Capacidade máxima padrão de entradas no cache em memória de chaves verificadas.
pub const DEFAULT_KEY_CACHE_MAX_ENTRIES: usize = 4_096;
/// Intervalo padrão de descarga em lote (`flush`) de `last_used_at` para o PostgreSQL.
pub const DEFAULT_LAST_USED_FLUSH_INTERVAL: StdDuration =
    StdDuration::from_secs(DEFAULT_LAST_USED_FLUSH_INTERVAL_SECS);
/// Limite máximo padrão de entradas pendentes no mapa coalescente de `last_used_at`.
pub const DEFAULT_LAST_USED_MAX_PENDING: usize = DEFAULT_MAX_PENDING_LAST_USED;
const LISTENER_RECONNECT_BACKOFF: StdDuration = StdDuration::from_secs(1);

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

/// Summary of a single coalesced `last_used_at` flush pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct FlushLastUsedReport {
    pub flushed: usize,
    pub tenants: usize,
    pub failed_tenants: usize,
}

fn evaluate_key_validity(
    status: &str,
    expires_at: Option<DateTime<Utc>>,
    grace_expires_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<(), VerifyKeyError> {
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
            Some(grace_exp) if now < grace_exp => Ok(()),
            _ => Err(VerifyKeyError::Expired),
        }
    } else if status == "active" {
        Ok(())
    } else {
        Err(VerifyKeyError::Invalid)
    }
}

#[derive(Debug, Clone)]
pub(crate) struct CachedApiKey {
    pub(crate) id: String,
    pub(crate) tenant_id: String,
    pub(crate) seat: String,
    pub(crate) scopes: Vec<String>,
    pub(crate) status: String,
    pub(crate) expires_at: Option<DateTime<Utc>>,
    pub(crate) grace_expires_at: Option<DateTime<Utc>>,
    pub(crate) cached_at: Instant,
}

#[derive(Debug)]
struct ApiKeyCache {
    entries: HashMap<[u8; 32], CachedApiKey>,
    id_to_digest: HashMap<String, [u8; 32]>,
    ttl: StdDuration,
    max_entries: usize,
}

impl ApiKeyCache {
    fn new(ttl: StdDuration, max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            id_to_digest: HashMap::new(),
            ttl,
            max_entries: max_entries.max(1),
        }
    }

    fn get(&mut self, digest: &[u8; 32]) -> Option<CachedApiKey> {
        let expired = self
            .entries
            .get(digest)
            .map(|entry| entry.cached_at.elapsed() >= self.ttl)?;
        if expired {
            if let Some(removed) = self.entries.remove(digest) {
                self.id_to_digest.remove(&removed.id);
            }
            return None;
        }
        self.entries.get(digest).cloned()
    }

    fn insert(&mut self, digest: [u8; 32], entry: CachedApiKey) {
        if self.ttl.is_zero() {
            return;
        }
        if let Some(prev) = self.entries.remove(&digest) {
            self.id_to_digest.remove(&prev.id);
        }
        if let Some(old_digest) = self.id_to_digest.remove(&entry.id) {
            self.entries.remove(&old_digest);
        }
        if self.entries.len() >= self.max_entries {
            let ttl = self.ttl;
            let expired_keys: Vec<[u8; 32]> = self
                .entries
                .iter()
                .filter(|(_, v)| v.cached_at.elapsed() >= ttl)
                .map(|(k, _)| *k)
                .collect();
            for k in expired_keys {
                if let Some(removed) = self.entries.remove(&k) {
                    self.id_to_digest.remove(&removed.id);
                }
            }
        }
        while self.entries.len() >= self.max_entries {
            let Some(oldest_digest) = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.cached_at)
                .map(|(k, _)| *k)
            else {
                break;
            };
            if let Some(removed) = self.entries.remove(&oldest_digest) {
                self.id_to_digest.remove(&removed.id);
            }
        }
        self.id_to_digest.insert(entry.id.clone(), digest);
        self.entries.insert(digest, entry);
    }

    fn evict_by_id(&mut self, key_id: &str) -> bool {
        if let Some(digest) = self.id_to_digest.remove(key_id) {
            self.entries.remove(&digest);
            true
        } else {
            false
        }
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.id_to_digest.clear();
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Multi-tenant opaque API key store supporting PostgreSQL `FORCE ROW LEVEL SECURITY`
/// (`SELECT set_config('app.tenant_id', $1, true)`), short-TTL in-memory caching with
/// `LISTEN/NOTIFY` invalidation, async `last_used_at` batch flushing, and in-memory fallback.
#[derive(Debug)]
pub struct ApiKeyStore {
    records: Mutex<BTreeMap<String, ApiKeyRecord>>,
    prefix_tenants: Mutex<BTreeMap<String, Vec<String>>>,
    cache: Mutex<ApiKeyCache>,
    pending_last_used: Mutex<BTreeMap<(String, String), DateTime<Utc>>>,
    max_pending_last_used: usize,
    max_concurrent_tenant_probes: usize,
    dropped_last_used_updates: AtomicU64,
}

impl Default for ApiKeyStore {
    fn default() -> Self {
        Self::with_cache_config(DEFAULT_KEY_CACHE_TTL, DEFAULT_KEY_CACHE_MAX_ENTRIES)
    }
}

async fn probe_tenant_pg(
    pg: &PgPool,
    tenant_id: String,
    prefix: &str,
    candidate_digest: [u8; 32],
    now: DateTime<Utc>,
) -> Option<Result<VerifiedApiKey, VerifyKeyError>> {
    let mut tx = pg.begin().await.ok()?;
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant_id)
        .execute(&mut *tx)
        .await
        .ok()?;
    let rows = sqlx::query(
        "SELECT id, tenant_id, seat, secret_hash, scopes, status, expires_at, grace_expires_at \
         FROM api_keys WHERE key_prefix = $1",
    )
    .bind(prefix)
    .fetch_all(&mut *tx)
    .await
    .ok()?;
    // Explicitly release the read-only transaction without committing any write.
    drop(tx);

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
        if let Err(err) = evaluate_key_validity(&status, expires_at, grace_expires_at, now) {
            return Some(Err(err));
        }
        let id: String = row.get("id");
        let seat: String = row.get("seat");
        let scopes: Vec<String> = row.get("scopes");
        return Some(Ok(VerifiedApiKey {
            id,
            tenant_id,
            seat,
            scopes,
        }));
    }
    None
}

async fn probe_tenants_concurrently<F, Fut>(
    tenants: Vec<String>,
    max_concurrency: usize,
    probe: F,
) -> Result<VerifiedApiKey, VerifyKeyError>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Option<Result<VerifiedApiKey, VerifyKeyError>>>,
{
    let limit = max_concurrency.max(1);
    let mut probes = stream::iter(tenants.into_iter().map(probe)).buffer_unordered(limit);

    while let Some(outcome) = probes.next().await {
        if let Some(result) = outcome {
            // Dropping the stream cancels remaining in-flight and queued probes immediately.
            drop(probes);
            return result;
        }
    }
    Err(VerifyKeyError::Invalid)
}

impl ApiKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_cache_config(ttl: StdDuration, max_entries: usize) -> Self {
        Self {
            records: Mutex::new(BTreeMap::new()),
            prefix_tenants: Mutex::new(BTreeMap::new()),
            cache: Mutex::new(ApiKeyCache::new(ttl, max_entries)),
            pending_last_used: Mutex::new(BTreeMap::new()),
            max_pending_last_used: DEFAULT_MAX_PENDING_LAST_USED,
            max_concurrent_tenant_probes: DEFAULT_MAX_CONCURRENT_TENANT_PROBES,
            dropped_last_used_updates: AtomicU64::new(0),
        }
    }

    pub fn with_max_pending_last_used(mut self, max_entries: usize) -> Self {
        self.max_pending_last_used = max_entries;
        self
    }

    pub fn with_max_concurrent_tenant_probes(mut self, max_concurrency: usize) -> Self {
        self.max_concurrent_tenant_probes = max_concurrency.max(1);
        self
    }

    pub fn max_concurrent_tenant_probes(&self) -> usize {
        self.max_concurrent_tenant_probes
    }

    pub fn evict_cached_key(&self, key_id: &str) -> bool {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.evict_by_id(key_id)
    }

    pub fn clear_cache(&self) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.clear();
    }

    pub fn cached_entry_count(&self) -> usize {
        let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.len()
    }

    pub fn pending_last_used_len(&self) -> usize {
        let guard = self
            .pending_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.len()
    }

    pub fn pending_last_used_count(&self) -> usize {
        self.pending_last_used_len()
    }

    pub fn dropped_last_used_updates(&self) -> u64 {
        self.dropped_last_used_updates.load(Ordering::Relaxed)
    }

    /// Record a successful key verification timestamp into the bounded coalescing map.
    /// Never blocks on database I/O; repeated verifications of the same key coalesce
    /// monotonically to the latest timestamp.
    pub fn record_last_used(&self, tenant_id: &str, key_id: &str, seen_at: DateTime<Utc>) {
        let mut pending = self
            .pending_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let key = (tenant_id.to_string(), key_id.to_string());
        if let Some(existing) = pending.get_mut(&key) {
            if seen_at > *existing {
                *existing = seen_at;
            }
            return;
        }
        if pending.len() >= self.max_pending_last_used {
            self.dropped_last_used_updates
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        pending.insert(key, seen_at);
    }

    fn requeue_last_used_entries(&self, tenant_id: &str, entries: Vec<(String, DateTime<Utc>)>) {
        let mut pending = self
            .pending_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (key_id, seen_at) in entries {
            let key = (tenant_id.to_string(), key_id);
            if let Some(existing) = pending.get_mut(&key) {
                if seen_at > *existing {
                    *existing = seen_at;
                }
            } else if pending.len() < self.max_pending_last_used {
                pending.insert(key, seen_at);
            } else {
                self.dropped_last_used_updates
                    .fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn apply_last_used_to_memory(&self, entries: &[(String, DateTime<Utc>)]) {
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        for (key_id, seen_at) in entries {
            if let Some(rec) = guard.get_mut(key_id) {
                if rec.last_used_at.is_none_or(|prev| *seen_at > prev) {
                    rec.last_used_at = Some(*seen_at);
                }
            }
        }
    }

    /// Processa um payload recebido no canal `arkhe_api_key_invalidation`.
    pub fn handle_invalidation_payload(&self, payload: &str) -> bool {
        let trimmed = payload.trim();
        if trimmed.is_empty() {
            return false;
        }
        if trimmed == "*" {
            self.clear_cache();
            return true;
        }
        self.evict_cached_key(trimmed)
    }

    /// Limpa todo o cache local após desconexão/reconexão do `PgListener` para impedir
    /// que chaves revogadas sobrevivam a uma notificação perdida.
    pub fn on_listener_disconnect(&self) {
        self.clear_cache();
    }

    /// Drain the coalesced `last_used_at` map and flush batched updates per tenant
    /// under `SET LOCAL app.tenant_id` (PostgreSQL) or into the in-memory store.
    pub async fn flush_last_used(&self, pool: Option<&PgPool>) -> FlushLastUsedReport {
        let drained = {
            let mut pending = self
                .pending_last_used
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if pending.is_empty() {
                return FlushLastUsedReport::default();
            }
            std::mem::take(&mut *pending)
        };

        let mut by_tenant: BTreeMap<String, Vec<(String, DateTime<Utc>)>> = BTreeMap::new();
        for ((tenant_id, key_id), seen_at) in drained {
            by_tenant
                .entry(tenant_id)
                .or_default()
                .push((key_id, seen_at));
        }

        let mut report = FlushLastUsedReport::default();
        if let Some(pg) = pool {
            for (tenant_id, entries) in by_tenant {
                let ids: Vec<String> = entries.iter().map(|(id, _)| id.clone()).collect();
                let timestamps: Vec<DateTime<Utc>> = entries.iter().map(|(_, ts)| *ts).collect();
                let flush_res: Result<(), sqlx::Error> = async {
                    let mut tx = pg.begin().await?;
                    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                        .bind(&tenant_id)
                        .execute(&mut *tx)
                        .await?;
                    sqlx::query(
                        "UPDATE api_keys AS k \
                         SET last_used_at = GREATEST(COALESCE(k.last_used_at, v.last_used_at), v.last_used_at) \
                         FROM UNNEST($1::text[], $2::timestamptz[]) AS v(id, last_used_at) \
                         WHERE k.id = v.id",
                    )
                    .bind(&ids)
                    .bind(&timestamps)
                    .execute(&mut *tx)
                    .await?;
                    tx.commit().await?;
                    Ok(())
                }
                .await;

                match flush_res {
                    Ok(()) => {
                        self.apply_last_used_to_memory(&entries);
                        report.flushed += entries.len();
                        report.tenants += 1;
                    }
                    Err(err) => {
                        tracing::warn!(
                            tenant_id = %tenant_id,
                            keys = entries.len(),
                            error = %err,
                            "failed to flush coalesced api_keys last_used_at batch"
                        );
                        self.requeue_last_used_entries(&tenant_id, entries);
                        report.failed_tenants += 1;
                    }
                }
            }
        } else {
            for (_tenant_id, entries) in by_tenant {
                self.apply_last_used_to_memory(&entries);
                report.flushed += entries.len();
                report.tenants += 1;
            }
        }

        report
    }

    /// Descarrega em lote os timestamps `last_used_at` coalescidos para o PostgreSQL,
    /// agrupando por `tenant_id` sob `SET LOCAL app.tenant_id` (preservando `FORCE RLS`).
    pub async fn flush_last_used_once(&self, pool: &PgPool) -> Result<usize, ApiKeyError> {
        let report = self.flush_last_used(Some(pool)).await;
        if report.failed_tenants > 0 {
            Err(ApiKeyError::Database(format!(
                "failed to flush last_used_at for {} tenant(s)",
                report.failed_tenants
            )))
        } else {
            Ok(report.flushed)
        }
    }

    /// Inicia a tarefa em segundo plano `PgListener` que escuta `arkhe_api_key_invalidation`,
    /// invalida entradas correspondentes e limpa todo o cache em caso de reconexão.
    pub fn spawn_invalidation_listener(
        self: Arc<Self>,
        pool: PgPool,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                let connect_res = tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    res = PgListener::connect_with(&pool) => res,
                };
                let mut listener = match connect_res {
                    Ok(listener) => listener,
                    Err(err) => {
                        tracing::warn!(
                            channel = API_KEY_INVALIDATION_CHANNEL,
                            error = %err,
                            "failed to connect PostgreSQL API key invalidation listener; clearing local cache"
                        );
                        self.on_listener_disconnect();
                        tokio::select! {
                            _ = shutdown_rx.changed() => break,
                            _ = tokio::time::sleep(LISTENER_RECONNECT_BACKOFF) => continue,
                        }
                    }
                };
                if let Err(err) = listener.listen(API_KEY_INVALIDATION_CHANNEL).await {
                    tracing::warn!(
                        channel = API_KEY_INVALIDATION_CHANNEL,
                        error = %err,
                        "failed to LISTEN on API key invalidation channel; clearing local cache"
                    );
                    self.on_listener_disconnect();
                    tokio::select! {
                        _ = shutdown_rx.changed() => break,
                        _ = tokio::time::sleep(LISTENER_RECONNECT_BACKOFF) => continue,
                    }
                }
                tracing::info!(
                    channel = API_KEY_INVALIDATION_CHANNEL,
                    "PostgreSQL API key invalidation listener active"
                );
                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                return;
                            }
                        }
                        recv_res = listener.try_recv() => {
                            match recv_res {
                                Ok(Some(notification)) => {
                                    let evicted = self.handle_invalidation_payload(notification.payload());
                                    tracing::debug!(
                                        channel = API_KEY_INVALIDATION_CHANNEL,
                                        key_id = notification.payload(),
                                        evicted,
                                        "processed API key invalidation notification"
                                    );
                                }
                                Ok(None) => {
                                    tracing::warn!(
                                        channel = API_KEY_INVALIDATION_CHANNEL,
                                        "API key invalidation listener reconnected after drop; clearing local cache"
                                    );
                                    self.on_listener_disconnect();
                                }
                                Err(err) => {
                                    tracing::warn!(
                                        channel = API_KEY_INVALIDATION_CHANNEL,
                                        error = %err,
                                        "API key invalidation listener error; clearing local cache and reconnecting"
                                    );
                                    self.on_listener_disconnect();
                                    break;
                                }
                            }
                        }
                    }
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => break,
                    _ = tokio::time::sleep(LISTENER_RECONNECT_BACKOFF) => {}
                }
            }
        })
    }

    /// Spawn a background worker that periodically flushes coalesced `last_used_at`
    /// updates and performs a final drain when `shutdown` is signaled.
    pub fn spawn_last_used_flusher(
        self: Arc<Self>,
        pool: Option<PgPool>,
        interval: StdDuration,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            if *shutdown.borrow() {
                let _ = self.flush_last_used(pool.as_ref()).await;
                return;
            }
            let tick_interval = if interval.is_zero() {
                StdDuration::from_millis(50)
            } else {
                interval
            };
            let mut ticker = tokio::time::interval(tick_interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Consume the immediate first tick so the first periodic flush waits one interval.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let report = self.flush_last_used(pool.as_ref()).await;
                        if report.flushed > 0 || report.failed_tenants > 0 {
                            tracing::debug!(
                                flushed = report.flushed,
                                tenants = report.tenants,
                                failed_tenants = report.failed_tenants,
                                "completed api_keys last_used_at flush pass"
                            );
                        }
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            let report = self.flush_last_used(pool.as_ref()).await;
                            if report.flushed > 0 || report.failed_tenants > 0 {
                                tracing::info!(
                                    flushed = report.flushed,
                                    tenants = report.tenants,
                                    failed_tenants = report.failed_tenants,
                                    "drained api_keys last_used_at buffer on shutdown"
                                );
                            }
                            break;
                        }
                    }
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

        self.index_prefix(&key_prefix, tenant_id);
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

            sqlx::query("SELECT pg_notify($1, $2)")
                .bind(API_KEY_INVALIDATION_CHANNEL)
                .bind(key_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;

            tx.commit()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;

            self.evict_cached_key(key_id);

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
        self.evict_cached_key(key_id);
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
            sqlx::query("SELECT pg_notify($1, $2)")
                .bind(API_KEY_INVALIDATION_CHANNEL)
                .bind(key_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            tx.commit()
                .await
                .map_err(|e| ApiKeyError::Database(e.to_string()))?;
            self.evict_cached_key(key_id);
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
        drop(guard);
        self.evict_cached_key(key_id);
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
        let candidate_digest = sha256_bytes(raw_secret);
        let normalized_hint = tenant_hint.map(str::trim).filter(|s| !s.is_empty());

        // Fast path: bounded short-TTL in-memory cache (0 PostgreSQL RTTs, 0 DB write locks).
        let cached = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.get(&candidate_digest)
        };
        if let Some(entry) = cached {
            if let Some(hint) = normalized_hint {
                if entry.tenant_id != hint {
                    return Err(VerifyKeyError::Invalid);
                }
            }
            evaluate_key_validity(&entry.status, entry.expires_at, entry.grace_expires_at, now)?;
            self.record_last_used(&entry.tenant_id, &entry.id, now);
            return Ok(VerifiedApiKey {
                id: entry.id,
                tenant_id: entry.tenant_id,
                seat: entry.seat,
                scopes: entry.scopes,
            });
        }

        let prefix = raw_secret.chars().take(13).collect::<String>();

        if let Some(pg) = pool {
            // Cold path: single read-only PostgreSQL RTT via SECURITY DEFINER lookup.
            let secret_hash_hex = hex::encode(candidate_digest);
            match sqlx::query(
                "SELECT id, tenant_id, seat, secret_hash, scopes, status, expires_at, grace_expires_at \
                 FROM arkhe_lookup_api_key_by_hash($1, $2)",
            )
            .bind(&secret_hash_hex)
            .bind(normalized_hint)
            .fetch_optional(pg)
            .await
            {
                Ok(Some(row)) => {
                    let stored_hex: String = row.get("secret_hash");
                    let Ok(stored_bytes) = hex::decode(&stored_hex) else {
                        return Err(VerifyKeyError::Invalid);
                    };
                    if !constant_time_eq(&candidate_digest, &stored_bytes) {
                        return Err(VerifyKeyError::Invalid);
                    }
                    let status: String = row.get("status");
                    let expires_at: Option<DateTime<Utc>> = row.get("expires_at");
                    let grace_expires_at: Option<DateTime<Utc>> = row.get("grace_expires_at");
                    evaluate_key_validity(&status, expires_at, grace_expires_at, now)?;

                    let id: String = row.get("id");
                    let tenant_id: String = row.get("tenant_id");
                    let seat: String = row.get("seat");
                    let scopes: Vec<String> = row.get("scopes");

                    {
                        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
                        cache.insert(
                            candidate_digest,
                            CachedApiKey {
                                id: id.clone(),
                                tenant_id: tenant_id.clone(),
                                seat: seat.clone(),
                                scopes: scopes.clone(),
                                status,
                                expires_at,
                                grace_expires_at,
                                cached_at: Instant::now(),
                            },
                        );
                    }
                    self.record_last_used(&tenant_id, &id, now);
                    return Ok(VerifiedApiKey {
                        id,
                        tenant_id,
                        seat,
                        scopes,
                    });
                }
                Ok(None) => {
                    // Never cache negative lookups to prevent adversarial memory pressure.
                    return Err(VerifyKeyError::Invalid);
                }
                Err(sqlx::Error::Database(ref db_err))
                    if db_err.code().as_deref() == Some("42883") =>
                {
                    // Fallback when migration 008 (arkhe_lookup_api_key_by_hash) is not yet applied:
                    // bounded concurrent read-only per-tenant probing under SET LOCAL app.tenant_id.
                    let tenants = if let Some(hint) = normalized_hint {
                        vec![hint.to_string()]
                    } else {
                        self.candidate_tenants_for_prefix(&prefix)
                    };
                    let result = probe_tenants_concurrently(
                        tenants,
                        self.max_concurrent_tenant_probes,
                        |tenant_id| {
                            let prefix_ref = prefix.as_str();
                            probe_tenant_pg(pg, tenant_id, prefix_ref, candidate_digest, now)
                        },
                    )
                    .await;
                    if let Ok(ref verified) = result {
                        self.record_last_used(&verified.tenant_id, &verified.id, now);
                    }
                    return result;
                }
                Err(_) => return Err(VerifyKeyError::Invalid),
            }
        }

        let (verified, cached_entry) = {
            let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
            let mut matched_id: Option<String> = None;
            for (id, rec) in guard.iter() {
                if rec.key_prefix != prefix {
                    continue;
                }
                if let Some(hint) = normalized_hint {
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
            let rec = guard.get(&id).expect("matched key exists");
            evaluate_key_validity(&rec.status, rec.expires_at, rec.grace_expires_at, now)?;
            let cached_entry = CachedApiKey {
                id: rec.id.clone(),
                tenant_id: rec.tenant_id.clone(),
                seat: rec.seat.clone(),
                scopes: rec.scopes.clone(),
                status: rec.status.clone(),
                expires_at: rec.expires_at,
                grace_expires_at: rec.grace_expires_at,
                cached_at: Instant::now(),
            };
            let verified = VerifiedApiKey {
                id: rec.id.clone(),
                tenant_id: rec.tenant_id.clone(),
                seat: rec.seat.clone(),
                scopes: rec.scopes.clone(),
            };
            (verified, cached_entry)
        };
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.insert(candidate_digest, cached_entry);
        }
        self.record_last_used(&verified.tenant_id, &verified.id, now);
        Ok(verified)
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
    crate::http_error::StrictJson(req): crate::http_error::StrictJson<CreateApiKeyRequest>,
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
    body: Option<crate::http_error::StrictJson<RotateApiKeyRequest>>,
) -> Response {
    let tenant_id = caller.tenant_id();
    let grace_seconds = body.and_then(|crate::http_error::StrictJson(req)| req.grace_seconds);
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
    use crate::supervisor::WorkerSupervisor;
    use std::sync::atomic::AtomicUsize;

    #[tokio::test]
    async fn verify_secret_coalesces_last_used_without_sync_updates_and_flushes_latest() {
        let store = ApiKeyStore::new();
        let created = store
            .create(
                None,
                "tenant-coalesce",
                "seat-1",
                &CreateApiKeyRequest {
                    name: "coalesce-key".into(),
                    seat: Some("seat-1".into()),
                    scopes: Some(vec!["verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();

        let t1 = Utc::now();
        let t2 = t1 + Duration::seconds(15);
        let t_older = t1 + Duration::seconds(5);

        let v1 = store
            .verify_secret(None, Some("tenant-coalesce"), &created.secret, t1)
            .await
            .unwrap();
        assert_eq!(v1.id, created.key.id);

        // Must NOT update last_used_at synchronously during verify_secret.
        let listed_before = store.list(None, "tenant-coalesce").await.unwrap();
        assert_eq!(listed_before.len(), 1);
        assert_eq!(
            listed_before[0].last_used_at, None,
            "verify_secret must defer last_used_at persistence instead of updating synchronously"
        );
        assert_eq!(store.pending_last_used_len(), 1);

        // Repeated calls coalesce to a single entry and preserve the monotonic maximum timestamp.
        store
            .verify_secret(None, Some("tenant-coalesce"), &created.secret, t2)
            .await
            .unwrap();
        store
            .verify_secret(None, Some("tenant-coalesce"), &created.secret, t_older)
            .await
            .unwrap();
        assert_eq!(store.pending_last_used_len(), 1);

        let report = store.flush_last_used(None).await;
        assert_eq!(
            report,
            FlushLastUsedReport {
                flushed: 1,
                tenants: 1,
                failed_tenants: 0,
            }
        );
        assert_eq!(store.pending_last_used_len(), 0);

        let listed_after = store.list(None, "tenant-coalesce").await.unwrap();
        assert_eq!(listed_after[0].last_used_at, Some(t2));
    }

    #[test]
    fn coalescing_buffer_enforces_capacity_bound_without_blocking() {
        let store = ApiKeyStore::new().with_max_pending_last_used(2);
        let t0 = Utc::now();
        let t1 = t0 + Duration::seconds(10);

        store.record_last_used("tenant-a", "key-1", t0);
        store.record_last_used("tenant-a", "key-2", t0);
        // Updating an already-queued key must succeed even when at capacity.
        store.record_last_used("tenant-a", "key-1", t1);
        assert_eq!(store.pending_last_used_len(), 2);
        assert_eq!(store.dropped_last_used_updates(), 0);

        // A new key beyond capacity is dropped rather than growing unbounded.
        store.record_last_used("tenant-b", "key-3", t1);
        assert_eq!(store.pending_last_used_len(), 2);
        assert_eq!(store.dropped_last_used_updates(), 1);
    }

    #[tokio::test]
    async fn background_flusher_drains_coalesced_updates_on_supervisor_shutdown() {
        let store = Arc::new(ApiKeyStore::new());
        let created = store
            .create(
                None,
                "tenant-drain",
                "seat-1",
                &CreateApiKeyRequest {
                    name: "shutdown-drain-key".into(),
                    seat: Some("seat-1".into()),
                    scopes: Some(vec!["verify:read".into()]),
                    environment: Some("test".into()),
                    expires_in_days: None,
                    expires_at: None,
                },
            )
            .await
            .unwrap();

        let mut supervisor = WorkerSupervisor::new(StdDuration::from_secs(2));
        supervisor.register(
            "api_key_last_used_flusher",
            Arc::clone(&store).spawn_last_used_flusher(
                None,
                StdDuration::from_secs(60),
                supervisor.shutdown_receiver(),
            ),
        );

        let seen = Utc::now();
        store
            .verify_secret(None, Some("tenant-drain"), &created.secret, seen)
            .await
            .unwrap();
        assert_eq!(store.pending_last_used_len(), 1);
        assert_eq!(
            store.list(None, "tenant-drain").await.unwrap()[0].last_used_at,
            None
        );

        let report = supervisor.shutdown().await;
        assert_eq!(report.completed, 1);
        assert_eq!(report.panicked, 0);
        assert_eq!(report.aborted, 0);
        assert_eq!(store.pending_last_used_len(), 0);
        assert_eq!(
            store.list(None, "tenant-drain").await.unwrap()[0].last_used_at,
            Some(seen)
        );
    }

    #[tokio::test]
    async fn concurrent_tenant_probing_respects_concurrency_cap_cancels_remaining_and_preserves_outcomes(
    ) {
        let tenants: Vec<String> = (0..12).map(|i| format!("tenant-{i}")).collect();
        let active = Arc::new(AtomicUsize::new(0));
        let max_observed = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));

        let active_c = Arc::clone(&active);
        let max_c = Arc::clone(&max_observed);
        let completed_c = Arc::clone(&completed);

        let start = tokio::time::Instant::now();
        let matched = probe_tenants_concurrently(tenants.clone(), 4, move |tenant_id| {
            let active = Arc::clone(&active_c);
            let max_observed = Arc::clone(&max_c);
            let completed = Arc::clone(&completed_c);
            async move {
                let in_flight = active.fetch_add(1, Ordering::SeqCst) + 1;
                max_observed.fetch_max(in_flight, Ordering::SeqCst);

                let delay_ms = if tenant_id == "tenant-2" { 25 } else { 120 };
                tokio::time::sleep(StdDuration::from_millis(delay_ms)).await;

                active.fetch_sub(1, Ordering::SeqCst);
                completed.fetch_add(1, Ordering::SeqCst);

                if tenant_id == "tenant-2" {
                    Some(Ok(VerifiedApiKey {
                        id: "key-hit".into(),
                        tenant_id,
                        seat: "seat-2".into(),
                        scopes: vec!["verify:read".into()],
                    }))
                } else {
                    None
                }
            }
        })
        .await
        .expect("tenant-2 should match");

        let elapsed = start.elapsed();
        assert_eq!(matched.tenant_id, "tenant-2");
        assert_eq!(matched.id, "key-hit");
        let peak = max_observed.load(Ordering::SeqCst);
        assert!(
            (2..=4).contains(&peak),
            "expected bounded concurrent probing in 2..=4, observed peak={peak}"
        );
        assert!(
            completed.load(Ordering::SeqCst) < tenants.len(),
            "remaining probes must be cancelled once a match is found"
        );
        assert!(
            elapsed < StdDuration::from_millis(300),
            "concurrent probing with early cancellation should not wait for all 12 probes (elapsed={elapsed:?})"
        );

        // Verify error variants are preserved identically through concurrent probing.
        for expected_err in [
            VerifyKeyError::Revoked,
            VerifyKeyError::Expired,
            VerifyKeyError::Invalid,
        ] {
            let err = probe_tenants_concurrently(
                vec!["t-a".into(), "t-b".into(), "t-c".into()],
                4,
                move |tenant_id| async move {
                    if tenant_id == "t-b" {
                        Some(Err(expected_err))
                    } else {
                        None
                    }
                },
            )
            .await
            .unwrap_err();
            assert_eq!(err, expected_err);
        }
    }

    #[tokio::test]
    async fn in_memory_prefix_collision_resolves_exact_tenant_without_hint() {
        let store = ApiKeyStore::new();
        let shared_prefix = "ark_test_abcd";
        let secret_a = format!("{shared_prefix}00000000000000000000000000000000000000000001");
        let secret_b = format!("{shared_prefix}00000000000000000000000000000000000000000002");
        let now = Utc::now();

        {
            let mut guard = store.records.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(
                "key_a".into(),
                ApiKeyRecord {
                    id: "key_a".into(),
                    tenant_id: "tenant-alpha".into(),
                    seat: "seat-a".into(),
                    display_name: "alpha".into(),
                    key_prefix: shared_prefix.into(),
                    secret_hash: sha256_hex(&secret_a),
                    scopes: vec!["verify:read".into()],
                    status: "active".into(),
                    created_at: now,
                    expires_at: None,
                    grace_expires_at: None,
                    revoked_at: None,
                    last_used_at: None,
                    rotated_to_key_id: None,
                },
            );
            guard.insert(
                "key_b".into(),
                ApiKeyRecord {
                    id: "key_b".into(),
                    tenant_id: "tenant-beta".into(),
                    seat: "seat-b".into(),
                    display_name: "beta".into(),
                    key_prefix: shared_prefix.into(),
                    secret_hash: sha256_hex(&secret_b),
                    scopes: vec!["verify:read".into()],
                    status: "active".into(),
                    created_at: now,
                    expires_at: None,
                    grace_expires_at: None,
                    revoked_at: None,
                    last_used_at: None,
                    rotated_to_key_id: None,
                },
            );
        }
        store.index_prefix(shared_prefix, "tenant-alpha");
        store.index_prefix(shared_prefix, "tenant-beta");

        let hit_b = store
            .verify_secret(None, None, &secret_b, now)
            .await
            .unwrap();
        assert_eq!(hit_b.tenant_id, "tenant-beta");
        assert_eq!(hit_b.id, "key_b");

        let hit_a = store
            .verify_secret(None, None, &secret_a, now)
            .await
            .unwrap();
        assert_eq!(hit_a.tenant_id, "tenant-alpha");
        assert_eq!(hit_a.id, "key_a");

        assert_eq!(store.pending_last_used_len(), 2);
        let report = store.flush_last_used(None).await;
        assert_eq!(report.flushed, 2);
        assert_eq!(report.tenants, 2);
    }
}
