//! Configurable external provider adapter registry for `arkhe-broker-daemon`.
//!
//! Replaces hardcoded `FailClosedExecutor` and `UnconfiguredProviderClient`
//! stubs with a declarative registry bound from `BrokerDaemonConfig`:
//! - Registered `(action, scope)` entries execute real authenticated HTTP
//!   provider calls with deterministic `Idempotency-Key` and `X-Arkhe-Fence`
//!   headers and query live provider idempotency endpoints during reconciliation.
//! - Any action or scope without a registered provider adapter ALWAYS fails
//!   closed (refusing execution and escalating idempotency queries to
//!   `ProviderQueryOutcome::Unresolvable`).

use crate::{
    daemon::BrokerEffectExecutor,
    queue::LeasedBrokerJob,
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome},
};
use arkhe_barrier::MediatedGrant;
use arkhe_core::Digest32;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

fn default_timeout_ms() -> u64 {
    15_000
}

/// Declarative external provider adapter entry in `BrokerDaemonConfig`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAdapterConfig {
    /// Human/audit identifier for this provider adapter.
    pub provider_id: String,
    /// Action name matched against `LeasedBrokerJob::action`.
    pub action: String,
    /// Scope matched against `LeasedBrokerJob::scope`.
    pub scope: String,
    /// External provider execution endpoint (`https://...` or loopback `http://` in tests).
    pub execute_url: String,
    /// External provider idempotency status query endpoint (`https://...` or loopback `http://` in tests).
    pub idempotency_url: String,
    /// Optional path to owner-only (`0600`) bearer credential file (relative to `credential_dir` or absolute).
    #[serde(default)]
    pub credential_file: Option<PathBuf>,
    /// Optional broker-only environment variable holding the provider bearer token.
    #[serde(default)]
    pub bearer_token_env: Option<String>,
    /// Per-request HTTP timeout in milliseconds.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

#[derive(Debug, Clone)]
struct BoundProviderAdapter {
    provider_id: String,
    execute_url: String,
    idempotency_url: String,
    bearer_secret: Option<String>,
    client: reqwest::Client,
}

/// Limite máximo (2 MiB) para leitura de corpo de resposta HTTP no `arkhe-broker-daemon`.
pub const MAX_BROKER_HTTP_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

/// Timeout padrão de conexão TCP/TLS (5 s) para clientes HTTP de saída do broker.
pub const DEFAULT_BROKER_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

fn is_forbidden_broker_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("metadata.google.internal")
        || normalized.eq_ignore_ascii_case("metadata.goog")
        || normalized.eq_ignore_ascii_case("metadata")
        || normalized.eq_ignore_ascii_case("metadata.aws.internal")
        || normalized.eq_ignore_ascii_case("instance-data")
    {
        return true;
    }
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_link_local() || v4.is_unspecified(),
        Ok(std::net::IpAddr::V6(v6)) => {
            if v6.is_unspecified() {
                return true;
            }
            let segs = v6.segments();
            // fe80::/10 link-local IPv6
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // AWS IMDSv2 IPv6 endpoint fd00:ec2::254
            if v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return v4.is_link_local() || v4.is_unspecified();
            }
            let is_v4_compat = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            if is_v4_compat {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return v4.is_link_local() || v4.is_unspecified();
            }
            false
        }
        Err(_) => false,
    }
}

fn is_strict_loopback_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4 == std::net::Ipv4Addr::LOCALHOST,
        Ok(std::net::IpAddr::V6(v6)) => v6 == std::net::Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

/// Valida que endpoints externos do broker usem `https://` em produção ou `http://`
/// estritamente em loopback quando `allow_loopback_http` for `true`.
///
/// Bloqueia credenciais embutidas (`user:pass@`), `169.254.0.0/16`, `fe80::/10`,
/// `0.0.0.0`/`::`, hosts de metadados de nuvem e `http://` fora de loopback.
pub fn validate_provider_url(url: &str, allow_loopback_http: bool) -> Result<reqwest::Url, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("FAIL_CLOSED: provider URL must not be empty".into());
    }
    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| format!("FAIL_CLOSED: invalid provider URL '{trimmed}': {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(
            "FAIL_CLOSED: provider URL must not embed credentials (user:pass@ rejected)".into(),
        );
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err(format!(
            "FAIL_CLOSED: provider URL '{trimmed}' must use https:// (unsupported scheme '{scheme}')"
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "FAIL_CLOSED: provider URL must include a host".to_string())?;
    if is_forbidden_broker_host(host) {
        return Err(format!(
            "FAIL_CLOSED: provider URL '{trimmed}' targets forbidden link-local, unspecified, or metadata host '{host}'"
        ));
    }
    if scheme == "http" && !(allow_loopback_http && is_strict_loopback_host(host)) {
        return Err(format!(
            "FAIL_CLOSED: provider URL '{trimmed}' must use https:// (raw http:// rejected outside loopback)"
        ));
    }
    Ok(parsed)
}

pub(crate) fn build_hardened_http_client(
    timeout: Duration,
    label: &str,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DEFAULT_BROKER_HTTP_CONNECT_TIMEOUT)
        .timeout(timeout)
        .build()
        .map_err(|e| {
            format!("FAIL_CLOSED: failed to build hardened HTTP client for '{label}': {e}")
        })
}

/// Lê o corpo de uma resposta HTTP em chunks respeitando o limite máximo `max_bytes`.
pub async fn read_bounded_http_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "FAIL_CLOSED: {label} HTTP response body exceeds maximum size limit of {max_bytes} bytes"
            ));
        }
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("failed reading {label} HTTP response body: {e}"))?
    {
        if body.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!(
                "FAIL_CLOSED: {label} HTTP response body exceeds maximum size limit of {max_bytes} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn load_provider_secret(
    cfg: &ProviderAdapterConfig,
    credential_dir: Option<&Path>,
) -> Result<Option<String>, String> {
    if let Some(file_path) = &cfg.credential_file {
        let resolved = if file_path.is_absolute() {
            file_path.clone()
        } else if let Some(dir) = credential_dir {
            dir.join(file_path)
        } else {
            return Err(format!(
                "FAIL_CLOSED: provider '{}' uses relative credential_file '{}' without credential_dir",
                cfg.provider_id,
                file_path.display()
            ));
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&resolved).map_err(|e| {
                format!(
                    "FAIL_CLOSED: provider '{}' credential file {} inaccessible: {e}",
                    cfg.provider_id,
                    resolved.display()
                )
            })?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "FAIL_CLOSED: provider '{}' credential file {} permissions {:o} are too permissive (must be 0600)",
                    cfg.provider_id,
                    resolved.display(),
                    mode
                ));
            }
        }
        let secret = std::fs::read_to_string(&resolved).map_err(|e| {
            format!(
                "FAIL_CLOSED: failed reading provider '{}' credential file {}: {e}",
                cfg.provider_id,
                resolved.display()
            )
        })?;
        let trimmed = secret.trim().to_owned();
        if trimmed.is_empty() {
            return Err(format!(
                "FAIL_CLOSED: provider '{}' credential file {} is empty",
                cfg.provider_id,
                resolved.display()
            ));
        }
        return Ok(Some(trimmed));
    }

    if let Some(env_var) = &cfg.bearer_token_env {
        if !env_var.trim().is_empty() {
            let val = std::env::var(env_var).map_err(|_| {
                format!(
                    "FAIL_CLOSED: provider '{}' missing credential env var {env_var}",
                    cfg.provider_id
                )
            })?;
            let trimmed = val.trim().to_owned();
            if trimmed.is_empty() {
                return Err(format!(
                    "FAIL_CLOSED: provider '{}' credential env var {env_var} is empty",
                    cfg.provider_id
                ));
            }
            return Ok(Some(trimmed));
        }
    }

    Ok(None)
}

#[derive(Debug, Deserialize)]
struct ProviderIdempotencyResponse {
    status: String,
    #[serde(default)]
    receipt_hex: Option<String>,
    #[serde(default)]
    receipt: Option<serde_json::Value>,
    #[serde(default)]
    reason: Option<String>,
}

/// Configurable provider adapter registry implementing both [`BrokerEffectExecutor`]
/// and [`ProviderIdempotencyClient`], with a strict fail-closed fallback for any
/// unmapped `(action, scope)`.
pub struct ProviderAdapterRegistry {
    adapters: BTreeMap<(String, String), BoundProviderAdapter>,
}

impl ProviderAdapterRegistry {
    /// Build a registry from `BrokerDaemonConfig::providers`, enforcing HTTPS
    /// (or loopback HTTP when `allow_loopback_http` is true) and owner-only
    /// credential file permissions.
    pub fn from_configs(
        configs: &[ProviderAdapterConfig],
        credential_dir: Option<&Path>,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        let mut adapters = BTreeMap::new();
        for cfg in configs {
            if cfg.provider_id.trim().is_empty()
                || cfg.action.trim().is_empty()
                || cfg.scope.trim().is_empty()
            {
                return Err(
                    "FAIL_CLOSED: provider adapter requires non-empty provider_id, action, and scope"
                        .into(),
                );
            }
            validate_provider_url(&cfg.execute_url, allow_loopback_http)?;
            validate_provider_url(&cfg.idempotency_url, allow_loopback_http)?;
            let bearer_secret = load_provider_secret(cfg, credential_dir)?;
            let timeout_ms = cfg.timeout_ms.max(500);
            let client =
                build_hardened_http_client(Duration::from_millis(timeout_ms), &cfg.provider_id)?;

            let key = (cfg.action.clone(), cfg.scope.clone());
            if adapters.contains_key(&key) {
                return Err(format!(
                    "FAIL_CLOSED: duplicate provider adapter registered for action={} scope={}",
                    cfg.action, cfg.scope
                ));
            }
            adapters.insert(
                key,
                BoundProviderAdapter {
                    provider_id: cfg.provider_id.clone(),
                    execute_url: cfg.execute_url.clone(),
                    idempotency_url: cfg.idempotency_url.clone(),
                    bearer_secret,
                    client,
                },
            );
        }
        Ok(Self { adapters })
    }

    pub fn len(&self) -> usize {
        self.adapters.len()
    }

    pub fn is_empty(&self) -> bool {
        self.adapters.is_empty()
    }

    fn lookup(&self, action: &str, scope: &str) -> Option<&BoundProviderAdapter> {
        self.adapters.get(&(action.to_owned(), scope.to_owned()))
    }
}

#[async_trait]
impl BrokerEffectExecutor for ProviderAdapterRegistry {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        let Some(adapter) = self.lookup(&job.action, &job.scope) else {
            return Err(format!(
                "FAIL_CLOSED: no provider adapter registered for action={} scope={}",
                job.action, job.scope
            ));
        };

        let op_hex = job.operation_id.to_hex();
        let grant_channels: Vec<String> =
            grants.iter().map(|g| format!("{:?}", g.channel)).collect();
        let body = json!({
            "provider_id": adapter.provider_id,
            "operation_id": op_hex,
            "requested_by": job.requested_by,
            "action": job.action,
            "scope": job.scope,
            "fence": job.fence,
            "policy_digest": job.policy_digest.to_hex(),
            "authorization_ref": job.authorization_ref.to_hex(),
            "admission_digest": job.admission_digest.to_hex(),
            "mediated_channels": grant_channels,
            "payload": job.payload,
        });

        let mut req = adapter
            .client
            .post(&adapter.execute_url)
            .header("Idempotency-Key", &op_hex)
            .header("X-Arkhe-Fence", job.fence.to_string())
            .json(&body);
        if let Some(secret) = &adapter.bearer_secret {
            req = req.bearer_auth(secret);
        }
        req = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        );

        let resp = req.send().await.map_err(|e| {
            format!(
                "provider '{}' execution transport error: {e}",
                adapter.provider_id
            )
        })?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!(
                "FAIL_CLOSED: provider '{}' execution redirect HTTP {} rejected",
                adapter.provider_id,
                status.as_u16()
            ));
        }
        let bytes =
            read_bounded_http_body(resp, MAX_BROKER_HTTP_RESPONSE_BYTES, &adapter.provider_id)
                .await?;
        if !status.is_success() {
            return Err(format!(
                "provider '{}' rejected execution with HTTP {}: {}",
                adapter.provider_id,
                status,
                String::from_utf8_lossy(&bytes)
            ));
        }
        if bytes.is_empty() {
            return Err(format!(
                "provider '{}' returned empty execution receipt",
                adapter.provider_id
            ));
        }
        Ok(bytes)
    }
}

#[async_trait]
impl ProviderIdempotencyClient for ProviderAdapterRegistry {
    async fn query_idempotency(
        &self,
        caller: &str,
        operation_id: Digest32,
        action: &str,
        scope: &str,
    ) -> Result<ProviderQueryOutcome, String> {
        let Some(adapter) = self.lookup(action, scope) else {
            return Ok(ProviderQueryOutcome::Unresolvable {
                reason: format!(
                    "FAIL_CLOSED: no provider idempotency adapter registered for action={action} scope={scope}"
                ),
            });
        };

        let op_hex = operation_id.to_hex();
        let body = json!({
            "provider_id": adapter.provider_id,
            "caller": caller,
            "operation_id": op_hex,
            "action": action,
            "scope": scope,
        });

        let mut req = adapter
            .client
            .post(&adapter.idempotency_url)
            .header("Idempotency-Key", &op_hex)
            .json(&body);
        if let Some(secret) = &adapter.bearer_secret {
            req = req.bearer_auth(secret);
        }
        req = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        );

        let resp = req.send().await.map_err(|e| {
            format!(
                "provider '{}' idempotency query transport error: {e}",
                adapter.provider_id
            )
        })?;
        let status = resp.status();
        if status.is_redirection() {
            return Err(format!(
                "FAIL_CLOSED: provider '{}' idempotency redirect HTTP {} rejected",
                adapter.provider_id,
                status.as_u16()
            ));
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(ProviderQueryOutcome::ConfirmedNotExecuted);
        }
        if !status.is_success() {
            return Err(format!(
                "provider '{}' idempotency endpoint returned HTTP {status}",
                adapter.provider_id
            ));
        }
        let body_bytes =
            read_bounded_http_body(resp, MAX_BROKER_HTTP_RESPONSE_BYTES, &adapter.provider_id)
                .await?;
        let parsed: ProviderIdempotencyResponse =
            serde_json::from_slice(&body_bytes).map_err(|e| {
                format!(
                    "provider '{}' returned invalid idempotency JSON: {e}",
                    adapter.provider_id
                )
            })?;

        match parsed.status.trim().to_ascii_lowercase().as_str() {
            "completed" | "succeeded" => {
                let receipt = if let Some(hex_str) = parsed.receipt_hex {
                    hex::decode(hex_str.trim())
                        .map_err(|e| format!("invalid provider receipt_hex: {e}"))?
                } else if let Some(val) = parsed.receipt {
                    serde_json::to_vec(&val)
                        .map_err(|e| format!("failed to encode provider receipt JSON: {e}"))?
                } else {
                    return Ok(ProviderQueryOutcome::Unresolvable {
                        reason: format!(
                            "provider '{}' reported completed without receipt payload",
                            adapter.provider_id
                        ),
                    });
                };
                Ok(ProviderQueryOutcome::ConfirmedCompleted { receipt })
            }
            "not_executed" | "not_found" | "absent" => {
                Ok(ProviderQueryOutcome::ConfirmedNotExecuted)
            }
            "pending" | "in_flight" | "processing" => Ok(ProviderQueryOutcome::StillPending),
            other => Ok(ProviderQueryOutcome::Unresolvable {
                reason: parsed.reason.unwrap_or_else(|| {
                    format!(
                        "provider '{}' returned unresolvable idempotency status '{other}'",
                        adapter.provider_id
                    )
                }),
            }),
        }
    }
}
