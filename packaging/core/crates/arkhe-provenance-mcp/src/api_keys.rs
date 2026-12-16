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
const ALLOWED_SCOPES: &[&str] = &["verify:read", "billing:read", "keys:manage"];

/// Canal PostgreSQL `LISTEN/NOTIFY` usado para propagar invalidações de chaves de API entre pods.
pub const API_KEY_INVALIDATION_CHANNEL: &str = "arkhe_api_key_invalidation";
/// TTL padrão do cache em memória de chaves verificadas (fallback de segurança caso `NOTIFY` atrase).
pub const DEFAULT_KEY_CACHE_TTL: StdDuration = StdDuration::from_secs(15);
/// Capacidade máxima padrão de entradas no cache em memória de chaves verificadas.
pub const DEFAULT_KEY_CACHE_MAX_ENTRIES: usize = 4_096;
/// Intervalo padrão de descarga em lote (`flush`) de `last_used_at` para o PostgreSQL.
pub const DEFAULT_LAST_USED_FLUSH_INTERVAL: StdDuration = StdDuration::from_secs(5);
/// Limite máximo padrão de entradas pendentes no mapa coalescente de `last_used_at`.
pub const DEFAULT_LAST_USED_MAX_PENDING: usize = 4_096;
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

#[derive(Debug)]
struct PendingLastUsed {
    entries: HashMap<String, (String, DateTime<Utc>)>,
    max_entries: usize,
}

impl PendingLastUsed {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn record(&mut self, key_id: &str, tenant_id: &str, used_at: DateTime<Utc>) {
        if let Some((_, existing_ts)) = self.entries.get_mut(key_id) {
            if used_at > *existing_ts {
                *existing_ts = used_at;
            }
            return;
        }
        if self.entries.len() >= self.max_entries {
            if let Some(oldest_id) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, ts))| *ts)
                .map(|(id, _)| id.clone())
            {
                self.entries.remove(&oldest_id);
            }
        }
        self.entries
            .insert(key_id.to_string(), (tenant_id.to_string(), used_at));
    }

    fn drain(&mut self) -> Vec<(String, String, DateTime<Utc>)> {
        self.entries
            .drain()
            .map(|(id, (tenant_id, ts))| (id, tenant_id, ts))
            .collect()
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
    cache: Mutex<ApiKeyCache>,
    pending_last_used: Mutex<PendingLastUsed>,
}

impl Default for ApiKeyStore {
    fn default() -> Self {
        Self::with_cache_config(DEFAULT_KEY_CACHE_TTL, DEFAULT_KEY_CACHE_MAX_ENTRIES)
    }
}

impl ApiKeyStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_cache_config(ttl: StdDuration, max_entries: usize) -> Self {
        Self {
            records: Mutex::new(BTreeMap::new()),
            cache: Mutex::new(ApiKeyCache::new(ttl, max_entries)),
            pending_last_used: Mutex::new(PendingLastUsed::new(DEFAULT_LAST_USED_MAX_PENDING)),
        }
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

    pub fn pending_last_used_count(&self) -> usize {
        let pending = self
            .pending_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        pending.len()
    }

    pub fn record_last_used(&self, key_id: &str, tenant_id: &str, used_at: DateTime<Utc>) {
        let mut pending = self
            .pending_last_used
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        pending.record(key_id, tenant_id, used_at);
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

    /// Descarrega em lote os timestamps `last_used_at` coalescidos para o PostgreSQL,
    /// agrupando por `tenant_id` sob `SET LOCAL app.tenant_id` (preservando `FORCE RLS`).
    pub async fn flush_last_used_once(&self, pool: &PgPool) -> Result<usize, ApiKeyError> {
        let batch = {
            let mut pending = self
                .pending_last_used
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            pending.drain()
        };
        if batch.is_empty() {
            return Ok(0);
        }
        let mut by_tenant: BTreeMap<String, (Vec<String>, Vec<DateTime<Utc>>)> = BTreeMap::new();
        for (key_id, tenant_id, ts) in batch {
            let entry = by_tenant.entry(tenant_id).or_default();
            entry.0.push(key_id);
            entry.1.push(ts);
        }

        let mut flushed = 0usize;
        let mut first_err: Option<ApiKeyError> = None;
        for (tenant_id, (ids, timestamps)) in by_tenant {
            let res: Result<usize, sqlx::Error> = async {
                let mut tx = pool.begin().await?;
                sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                    .bind(&tenant_id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "UPDATE api_keys AS k \
                     SET last_used_at = GREATEST(COALESCE(k.last_used_at, v.ts), v.ts) \
                     FROM unnest($1::text[], $2::timestamptz[]) AS v(id, ts) \
                     WHERE k.id = v.id",
                )
                .bind(&ids)
                .bind(&timestamps)
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                Ok(ids.len())
            }
            .await;

            match res {
                Ok(count) => flushed += count,
                Err(err) => {
                    let mut pending = self
                        .pending_last_used
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    for (id, ts) in ids.into_iter().zip(timestamps) {
                        pending.record(&id, &tenant_id, ts);
                    }
                    if first_err.is_none() {
                        first_err = Some(ApiKeyError::Database(err.to_string()));
                    }
                }
            }
        }

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(flushed)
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

    /// Inicia a tarefa supervisionada que descarrega periodicamente os `last_used_at`
    /// coalescidos em lote para o PostgreSQL, com descarga final no encerramento gracioso.
    pub fn spawn_last_used_flusher(
        self: Arc<Self>,
        pool: PgPool,
        interval: StdDuration,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        tokio::spawn(async move {
            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                tokio::select! {
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {
                        if let Err(err) = self.flush_last_used_once(&pool).await {
                            tracing::warn!(
                                error = ?err,
                                "failed to flush coalesced API key last_used_at batch"
                            );
                        }
                    }
                }
            }
            if let Err(err) = self.flush_last_used_once(&pool).await {
                tracing::warn!(
                    error = ?err,
                    "failed final API key last_used_at flush during shutdown"
                );
            }
        })
    }

    pub fn has_any_keys(&self) -> bool {
        let guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
        !guard.is_empty()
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
            self.record_last_used(&entry.id, &entry.tenant_id, now);
            {
                let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rec) = guard.get_mut(&entry.id) {
                    rec.last_used_at = Some(now);
                }
            }
            return Ok(VerifiedApiKey {
                id: entry.id,
                tenant_id: entry.tenant_id,
                seat: entry.seat,
                scopes: entry.scopes,
            });
        }

        if let Some(pg) = pool {
            // Cold path: single read-only PostgreSQL RTT via SECURITY DEFINER lookup.
            let secret_hash_hex = hex::encode(candidate_digest);
            let row = sqlx::query(
                "SELECT id, tenant_id, seat, secret_hash, scopes, status, expires_at, grace_expires_at \
                 FROM arkhe_lookup_api_key_by_hash($1, $2)",
            )
            .bind(&secret_hash_hex)
            .bind(normalized_hint)
            .fetch_optional(pg)
            .await
            .map_err(|_| VerifyKeyError::Invalid)?;

            let Some(row) = row else {
                // Never cache negative lookups to prevent adversarial memory pressure.
                return Err(VerifyKeyError::Invalid);
            };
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
            self.record_last_used(&id, &tenant_id, now);
            {
                let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(rec) = guard.get_mut(&id) {
                    rec.last_used_at = Some(now);
                }
            }
            return Ok(VerifiedApiKey {
                id,
                tenant_id,
                seat,
                scopes,
            });
        }

        let prefix = raw_secret.chars().take(13).collect::<String>();
        let mut guard = self.records.lock().unwrap_or_else(|e| e.into_inner());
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
        let rec = guard.get_mut(&id).expect("matched key exists");
        evaluate_key_validity(&rec.status, rec.expires_at, rec.grace_expires_at, now)?;
        rec.last_used_at = Some(now);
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
        drop(guard);
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.insert(candidate_digest, cached_entry);
        }
        self.record_last_used(&verified.id, &verified.tenant_id, now);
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
        let mut pending = PendingLastUsed::new(2);
        let t1 = Utc::now();
        let t2 = t1 + Duration::seconds(10);
        let t3 = t1 + Duration::seconds(20);
        let t0 = t1 - Duration::seconds(5);

        pending.record("key-1", "tenant-a", t2);
        // Older timestamp for same key must not regress.
        pending.record("key-1", "tenant-a", t0);
        pending.record("key-2", "tenant-a", t1);
        assert_eq!(pending.len(), 2);

        // Inserting a third key above cap=2 must evict key-2 (oldest timestamp t1 < t2).
        pending.record("key-3", "tenant-b", t3);
        assert_eq!(pending.len(), 2);

        assert_eq!(pending.entries.get("key-1"), Some(&("tenant-a".into(), t2)));
        assert_eq!(pending.entries.get("key-2"), None);
        assert_eq!(pending.entries.get("key-3"), Some(&("tenant-b".into(), t3)));
    }
}
