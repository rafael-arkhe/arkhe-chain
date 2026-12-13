//! Concrete external provider adapters for `arkhe-broker-daemon`.
//!
//! Security boundary:
//! - Runs exclusively inside the isolated broker daemon OS UID.
//! - Loads provider credentials only from the `0700`-verified `credential_dir`
//!   and enforces `0600` owner-only permissions on each credential file.
//! - Implements both [`BrokerEffectExecutor`] (for fenced external effect
//!   dispatch with `Idempotency-Key`) and [`ProviderIdempotencyClient`] (for
//!   asynchronous reconciliation of `UNCERTAIN` dispatches).

use crate::{
    config::{BrokerDaemonConfig, ProviderAdapterConfig},
    daemon::BrokerEffectExecutor,
    queue::LeasedBrokerJob,
    reconciler::{ProviderIdempotencyClient, ProviderQueryOutcome},
};
use arkhe_barrier::MediatedGrant;
use arkhe_core::Digest32;
use async_trait::async_trait;
use reqwest::header::{HeaderName, HeaderValue};
use serde_json::{json, Value};
use std::{
    path::{Component, Path},
    time::Duration,
};

#[derive(Debug, Clone)]
struct BoundProvider {
    name: String,
    actions: Vec<String>,
    scopes: Vec<String>,
    dispatch_url: String,
    idempotency_url: String,
    auth_header: HeaderName,
    auth_value: HeaderValue,
    client: reqwest::Client,
}

impl BoundProvider {
    fn matches(&self, action: &str, scope: &str) -> bool {
        let action_ok = self.actions.iter().any(|a| a == "*" || a == action);
        let scope_ok = self.scopes.iter().any(|s| s == "*" || s == scope);
        action_ok && scope_ok
    }

    fn resolve_idempotency_url(&self, operation_id_hex: &str) -> String {
        if self.idempotency_url.contains("{operation_id}") {
            self.idempotency_url
                .replace("{operation_id}", operation_id_hex)
        } else {
            format!(
                "{}/{}",
                self.idempotency_url.trim_end_matches('/'),
                operation_id_hex
            )
        }
    }
}

/// Validates a provider endpoint URL: requires `https://`, or `http://127.0.0.1` /
/// `http://localhost` for local single-host or test relays.
fn validate_provider_url(url: &str, label: &str) -> Result<String, String> {
    let trimmed = url.trim();
    if trimmed.starts_with("https://")
        || trimmed.starts_with("http://127.0.0.1")
        || trimmed.starts_with("http://localhost")
        || trimmed.starts_with("http://[::1]")
    {
        Ok(trimmed.to_owned())
    } else {
        Err(format!(
            "{label} must use https:// (or localhost loopback for local relay): {trimmed:?}"
        ))
    }
}

/// Validates that `credential_file` is a single safe relative filename inside
/// `credential_dir` (no `..`, no absolute paths, no subdirectories), enforces
/// owner-only `0600` permissions on Unix, and returns the trimmed secret.
fn load_credential_secret(credential_dir: &Path, credential_file: &str) -> Result<String, String> {
    let rel = Path::new(credential_file);
    let mut comps = rel.components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => {}
        _ => {
            return Err(format!(
                "credential_file {credential_file:?} must be a simple filename inside credential_dir"
            ));
        }
    }

    let full_path = credential_dir.join(rel);
    let meta = std::fs::metadata(&full_path)
        .map_err(|e| format!("credential file {} inaccessible: {e}", full_path.display()))?;
    if !meta.is_file() {
        return Err(format!(
            "credential path {} is not a regular file",
            full_path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "credential file {} permissions {:o} are too permissive (must be 0600)",
                full_path.display(),
                mode
            ));
        }
    }

    let secret = std::fs::read_to_string(&full_path).map_err(|e| {
        format!(
            "failed to read credential file {}: {e}",
            full_path.display()
        )
    })?;
    let trimmed = secret.trim();
    if trimmed.is_empty() {
        return Err(format!("credential file {} is empty", full_path.display()));
    }
    Ok(trimmed.to_owned())
}

fn verify_credential_dir(credential_dir: &Path) -> Result<(), String> {
    let meta = std::fs::metadata(credential_dir).map_err(|e| {
        format!(
            "credential_dir {} inaccessible: {e}",
            credential_dir.display()
        )
    })?;
    if !meta.is_dir() {
        return Err(format!(
            "credential_dir {} is not a directory",
            credential_dir.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "credential_dir {} permissions {:o} are too permissive (must be 0700)",
                credential_dir.display(),
                mode
            ));
        }
    }
    Ok(())
}

/// Concrete HTTP provider adapter bound from [`BrokerDaemonConfig`].
///
/// Implements both [`BrokerEffectExecutor`] and [`ProviderIdempotencyClient`]
/// using credentials loaded exclusively from the verified `credential_dir`.
pub struct HttpProviderAdapter {
    providers: Vec<BoundProvider>,
}

impl HttpProviderAdapter {
    /// Build a concrete provider adapter from [`BrokerDaemonConfig`].
    /// Fails closed if no providers are configured, if `credential_dir` is missing
    /// or permissive, or if any provider credential file is missing or permissive.
    pub fn from_config(config: &BrokerDaemonConfig) -> Result<Self, String> {
        if config.providers.is_empty() {
            return Err(
                "BrokerDaemonConfig must configure at least one external provider adapter".into(),
            );
        }
        let cred_dir = config.credential_dir.as_deref().ok_or_else(|| {
            "BrokerDaemonConfig.credential_dir is required when provider adapters are configured"
                .to_owned()
        })?;
        verify_credential_dir(cred_dir)?;

        let mut bound = Vec::with_capacity(config.providers.len());
        for entry in &config.providers {
            bound.push(Self::bind_provider(cred_dir, entry)?);
        }
        Ok(Self { providers: bound })
    }

    fn bind_provider(
        cred_dir: &Path,
        entry: &ProviderAdapterConfig,
    ) -> Result<BoundProvider, String> {
        if entry.name.trim().is_empty() {
            return Err("provider adapter name must be non-empty".into());
        }
        if entry.actions.is_empty() || entry.scopes.is_empty() {
            return Err(format!(
                "provider adapter {:?} must declare non-empty actions and scopes",
                entry.name
            ));
        }
        let dispatch_url = validate_provider_url(
            &entry.dispatch_url,
            &format!("provider[{}].dispatch_url", entry.name),
        )?;
        let idempotency_url = validate_provider_url(
            &entry.idempotency_url,
            &format!("provider[{}].idempotency_url", entry.name),
        )?;
        let secret = load_credential_secret(cred_dir, &entry.credential_file)?;

        let auth_header = HeaderName::from_bytes(entry.auth_header.trim().as_bytes())
            .map_err(|e| format!("invalid auth_header for provider {:?}: {e}", entry.name))?;
        let raw_auth = if entry.auth_scheme.trim().is_empty() {
            secret
        } else {
            format!("{} {}", entry.auth_scheme.trim(), secret)
        };
        let auth_value = HeaderValue::from_str(&raw_auth).map_err(|e| {
            format!(
                "invalid auth header value for provider {:?}: {e}",
                entry.name
            )
        })?;

        let timeout_ms = entry.timeout_ms.clamp(500, 120_000);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(timeout_ms))
            .build()
            .map_err(|e| format!("failed to build HTTP client for {:?}: {e}", entry.name))?;

        Ok(BoundProvider {
            name: entry.name.clone(),
            actions: entry.actions.clone(),
            scopes: entry.scopes.clone(),
            dispatch_url,
            idempotency_url,
            auth_header,
            auth_value,
            client,
        })
    }

    fn find_provider(&self, action: &str, scope: &str) -> Option<&BoundProvider> {
        self.providers.iter().find(|p| p.matches(action, scope))
    }

    pub fn provider_count(&self) -> usize {
        self.providers.len()
    }
}

#[async_trait]
impl BrokerEffectExecutor for HttpProviderAdapter {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String> {
        let provider = self.find_provider(&job.action, &job.scope).ok_or_else(|| {
            format!(
                "no configured provider adapter matches action={} scope={}",
                job.action, job.scope
            )
        })?;

        let op_hex = job.operation_id.to_hex();
        let grant_digests: Vec<Value> = grants
            .iter()
            .map(|g| {
                json!({
                    "channel": g.channel,
                    "effect_digest": hex::encode(g.effect_digest),
                    "policy_digest": hex::encode(g.policy_digest),
                    "qualification_digest": hex::encode(g.qualification_digest),
                })
            })
            .collect();

        let body = json!({
            "tenant_id": job.tenant_id,
            "requested_by": job.requested_by,
            "operation_id": op_hex,
            "fence": job.fence,
            "action": job.action,
            "scope": job.scope,
            "policy_digest": job.policy_digest.to_hex(),
            "authorization_ref": job.authorization_ref.to_hex(),
            "admission_digest": job.admission_digest.to_hex(),
            "payload": job.payload,
            "grants": grant_digests,
        });

        let resp = provider
            .client
            .post(&provider.dispatch_url)
            .header(provider.auth_header.clone(), provider.auth_value.clone())
            .header("Idempotency-Key", &op_hex)
            .header("X-Arkhe-Fence", job.fence.to_string())
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("provider {:?} dispatch transport error: {e}", provider.name))?;

        let status = resp.status();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("provider {:?} response read error: {e}", provider.name))?
            .to_vec();

        if !status.is_success() {
            return Err(format!(
                "provider {:?} rejected dispatch with HTTP {status}",
                provider.name
            ));
        }

        if bytes.is_empty() {
            Ok(format!("provider:{}:ok:{}", provider.name, op_hex).into_bytes())
        } else {
            Ok(bytes)
        }
    }
}

#[async_trait]
impl ProviderIdempotencyClient for HttpProviderAdapter {
    async fn query_idempotency(
        &self,
        caller: &str,
        operation_id: Digest32,
        action: &str,
        scope: &str,
    ) -> Result<ProviderQueryOutcome, String> {
        let Some(provider) = self.find_provider(action, scope) else {
            return Ok(ProviderQueryOutcome::Unresolvable {
                reason: format!(
                    "no configured provider adapter matches action={action} scope={scope}"
                ),
            });
        };

        let op_hex = operation_id.to_hex();
        let url = provider.resolve_idempotency_url(&op_hex);
        let resp = provider
            .client
            .get(&url)
            .header(provider.auth_header.clone(), provider.auth_value.clone())
            .header("X-Arkhe-Caller", caller)
            .send()
            .await
            .map_err(|e| {
                format!(
                    "provider {:?} idempotency query transport error: {e}",
                    provider.name
                )
            })?;

        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(ProviderQueryOutcome::ConfirmedNotExecuted);
        }
        if status == reqwest::StatusCode::ACCEPTED {
            return Ok(ProviderQueryOutcome::StillPending);
        }

        let body = resp
            .bytes()
            .await
            .map_err(|e| {
                format!(
                    "provider {:?} idempotency response read error: {e}",
                    provider.name
                )
            })?
            .to_vec();

        if !status.is_success() {
            return Err(format!(
                "provider {:?} idempotency query returned HTTP {status}",
                provider.name
            ));
        }

        if let Ok(parsed) = serde_json::from_slice::<Value>(&body) {
            if let Some(state_str) = parsed.get("status").and_then(Value::as_str) {
                return match state_str.to_ascii_lowercase().as_str() {
                    "completed" | "succeeded" | "settled" => {
                        let receipt = if let Some(r_hex) =
                            parsed.get("receipt_hex").and_then(Value::as_str)
                        {
                            hex::decode(r_hex).unwrap_or_else(|_| body.clone())
                        } else if let Some(r_str) = parsed.get("receipt").and_then(Value::as_str) {
                            r_str.as_bytes().to_vec()
                        } else {
                            body.clone()
                        };
                        Ok(ProviderQueryOutcome::ConfirmedCompleted { receipt })
                    }
                    "not_executed" | "not_found" | "absent" => {
                        Ok(ProviderQueryOutcome::ConfirmedNotExecuted)
                    }
                    "pending" | "in_flight" | "running" => Ok(ProviderQueryOutcome::StillPending),
                    "unresolvable" => {
                        let reason = parsed
                            .get("reason")
                            .and_then(Value::as_str)
                            .unwrap_or("provider reported unresolvable state")
                            .to_owned();
                        Ok(ProviderQueryOutcome::Unresolvable { reason })
                    }
                    other => Ok(ProviderQueryOutcome::Unresolvable {
                        reason: format!("unknown provider idempotency status: {other}"),
                    }),
                };
            }
        }

        Ok(ProviderQueryOutcome::ConfirmedCompleted { receipt: body })
    }
}
