//! Broker daemon configuration and OS UID / credential boundary enforcement.

use crate::ap2_payment::Ap2PaymentChannelConfig;
use crate::kms::KmsSignerConfig;
pub use crate::providers::ProviderAdapterConfig;
use arkhe_barrier::{
    parse_sealed_digest_hex, verify_sealed_qualification_digest, BarrierQualification,
    ChannelPolicyBinding, HostIsolationAttestation, HostIsolationPolicy, SandboxRuntimeMode,
};
use arkhe_gate::{Capability, Gate};
use arkhe_state::Kind as StateKind;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Compute the deterministic BLAKE3 evidence digest binding a sealed
/// `runtime-unified-contract.json` rootless Podman + Seccomp profile to a
/// signed [`BarrierQualification`].
pub fn compute_runtime_contract_evidence_digest(
    contract_bytes: &[u8],
    seccomp_profile_sha256: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"AKG:BARRIER:RUNTIME_CONTRACT:v1\0");
    hasher.update(seccomp_profile_sha256.trim().as_bytes());
    hasher.update(b"\0");
    hasher.update(contract_bytes);
    *hasher.finalize().as_bytes()
}

/// Serializable capability entry converted into [`arkhe_gate::Capability`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitySpec {
    pub principal: String,
    pub action: String,
    pub scope: String,
    pub expires_at: u64,
}

impl From<&CapabilitySpec> for Capability {
    fn from(spec: &CapabilitySpec) -> Self {
        Self {
            principal: spec.principal.clone(),
            action: spec.action.clone(),
            scope: spec.scope.clone(),
            expires_at: spec.expires_at,
        }
    }
}

/// Configuration for the isolated broker daemon.
///
/// This configuration is readable ONLY by the broker daemon's dedicated OS UID
/// and must never be accessible to the control-plane HTTP process (`arkhe-runtime`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerDaemonConfig {
    pub tenant_id: String,
    /// Dedicated non-root OS UID required to run the broker daemon.
    #[serde(default)]
    pub expected_uid: Option<u32>,
    /// Refuse to run as root (UID 0). Defaults to `true`.
    #[serde(default = "default_true")]
    pub forbid_root: bool,
    /// Optional directory containing external provider credentials (must not be
    /// group- or world-readable on Unix: `mode & 0o077 == 0`).
    #[serde(default)]
    pub credential_dir: Option<PathBuf>,
    /// Path to the restricted Unix domain socket for global kill-switch control.
    pub kill_switch_socket: PathBuf,
    /// Path to the local SQLite journal storing persisted kill-switch state & audit.
    pub kill_switch_db_path: PathBuf,
    /// OS UIDs authorized to toggle the global kill switch over `SO_PEERCRED`.
    pub allowed_operator_uids: Vec<u32>,
    /// Checkpoint persistence mode (`Kind::Atomic` or `Kind::Journal`).
    pub state_kind: StateKind,
    /// Filesystem directory or WAL path for `arkhe-state`.
    pub state_path: PathBuf,
    /// Secondary fail-closed capability rules enforced via `arkhe-gate::Gate::decide`.
    #[serde(default)]
    pub capabilities: Vec<CapabilitySpec>,
    /// Explicit mediated channel policy binding enforced via `arkhe-barrier`.
    #[serde(default)]
    pub channel_binding: Option<ChannelPolicyBinding>,
    /// Independent Ed25519 verifying key for `BarrierQualification`.
    pub qualification_key: [u8; 32],
    /// Signed barrier qualification document.
    #[serde(default)]
    pub qualification: Option<BarrierQualification>,
    /// Observed container engine identity digest.
    pub observed_engine: [u8; 32],
    /// Observed broker executor binary digest.
    pub observed_binary: [u8; 32],
    /// Lease duration in seconds (10..=300).
    #[serde(default = "default_lease_seconds")]
    pub lease_seconds: i32,
    /// Asynchronous reconciliation poll interval in milliseconds.
    #[serde(default = "default_reconcile_interval_ms")]
    pub reconcile_interval_ms: u64,
    /// Maximum reconciliation attempts before escalating to `manual_reconciliation_requests`.
    #[serde(default = "default_max_reconcile_attempts")]
    pub max_reconcile_attempts: u32,
    /// Maximum concurrent reconciliation jobs (provider probes & store updates) per sweep.
    #[serde(default = "default_reconcile_concurrency")]
    pub reconcile_concurrency: usize,
    /// Maximum number of `UNCERTAIN` jobs fetched per reconciliation sweep.
    #[serde(default = "default_reconcile_batch_limit")]
    pub reconcile_batch_limit: usize,
    /// Configured external provider adapters (action + scope -> execute & idempotency URLs).
    /// Any action/scope not present in this list fails closed.
    #[serde(default)]
    pub providers: Vec<ProviderAdapterConfig>,
    /// Optional AP2 payment channel configuration for isolated payment execution & status probing.
    #[serde(default)]
    pub payment_channels: Option<Ap2PaymentChannelConfig>,
    /// Required KMS/HSM receipt signer handle (non-exportable key custody).
    #[serde(default)]
    pub kms_signer: Option<KmsSignerConfig>,
    /// Operator-pinned sealed BLAKE3 digest (64 hex chars) of `BarrierQualification`.
    #[serde(default)]
    pub sealed_qualification_digest_hex: Option<String>,
    /// Host kernel isolation policy (Linux Landlock LSM or Firecracker microVM).
    #[serde(default)]
    pub host_isolation: Option<HostIsolationPolicy>,
    /// Caminho do socket Unix do daemon isolado `arkhe-warden` (`W1–W4`).
    /// Obrigatório em produção: todo despacho do broker verifica `W1` (`check_grant`)
    /// em modo *fail-closed* via IPC.
    #[serde(default)]
    pub warden_socket: Option<PathBuf>,
    /// IPC timeout in milliseconds for `arkhe-warden` calls (defaults to 1000ms).
    #[serde(default = "default_warden_timeout_ms")]
    pub warden_timeout_ms: u64,
    /// Intervalo em milissegundos da varredura periódica de limites zumbi (`R-I37`)
    /// no `arkhe-warden` via `WardenClient::check_zombie_bounds()` (padrão: 1000ms).
    #[serde(default = "default_warden_zombie_sweep_interval_ms")]
    pub warden_zombie_sweep_interval_ms: u64,
    /// Flag explícita restrita a builds de teste (`cfg(test)` ou feature `test-utils`)
    /// para permitir testes isolados de outros subsistemas sem daemon `arkhe-warden`.
    /// Inexistente em builds de produção.
    #[cfg(any(test, feature = "test-utils"))]
    #[serde(default)]
    pub allow_insecure_no_warden_for_tests: bool,
    /// Flag explícita restrita a builds de teste (`cfg(test)` ou feature `test-utils`)
    /// para permitir testes isolados de outros subsistemas sem `AgiProtocolDispatchEnvelope`.
    /// Inexistente em builds de produção (*fail-closed*).
    #[cfg(any(test, feature = "test-utils"))]
    #[serde(default)]
    pub allow_insecure_no_agi_envelope_for_tests: bool,
}

fn default_true() -> bool {
    true
}

fn default_lease_seconds() -> i32 {
    30
}

fn default_reconcile_interval_ms() -> u64 {
    1_000
}

fn default_max_reconcile_attempts() -> u32 {
    3
}

fn default_reconcile_concurrency() -> usize {
    crate::reconciler::DEFAULT_RECONCILE_CONCURRENCY
}

fn default_reconcile_batch_limit() -> usize {
    crate::reconciler::DEFAULT_RECONCILE_BATCH_LIMIT
}

/// Intervalo padrão (em milissegundos) da varredura periódica de limites zumbi (`R-I37`)
/// no `arkhe-warden` via `WardenClient::check_zombie_bounds()`.
pub const DEFAULT_WARDEN_ZOMBIE_SWEEP_INTERVAL_MS: u64 = 1_000;

fn default_warden_timeout_ms() -> u64 {
    1_000
}

fn default_warden_zombie_sweep_interval_ms() -> u64 {
    DEFAULT_WARDEN_ZOMBIE_SWEEP_INTERVAL_MS
}

impl BrokerDaemonConfig {
    /// Construct the fail-closed [`arkhe_gate::Gate`] from configured capabilities.
    pub fn build_gate(&self) -> Gate {
        Gate {
            capabilities: self.capabilities.iter().map(Capability::from).collect(),
        }
    }

    /// Indica se o bypass inseguro de Warden para testes está explicitamente habilitado.
    /// Em builds de produção retorna sempre `false` (*fail-closed*).
    pub fn is_warden_bypass_allowed_for_tests(&self) -> bool {
        #[cfg(any(test, feature = "test-utils"))]
        {
            self.allow_insecure_no_warden_for_tests
        }
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            false
        }
    }

    /// Indica se o bypass inseguro de `AgiProtocolDispatchEnvelope` para testes isolados
    /// está explicitamente habilitado. Em builds de produção retorna sempre `false` (*fail-closed*).
    pub fn is_agi_envelope_bypass_allowed_for_tests(&self) -> bool {
        #[cfg(any(test, feature = "test-utils"))]
        {
            self.allow_insecure_no_agi_envelope_for_tests
        }
        #[cfg(not(any(test, feature = "test-utils")))]
        {
            false
        }
    }

    /// Retorna o intervalo efetivo de varredura periódica de limites zumbi (`R-I37`)
    /// no `arkhe-warden`, aplicando fallback seguro para [`DEFAULT_WARDEN_ZOMBIE_SWEEP_INTERVAL_MS`]
    /// quando configurado como `0`.
    pub fn warden_zombie_sweep_interval(&self) -> std::time::Duration {
        let interval_ms = if self.warden_zombie_sweep_interval_ms == 0 {
            DEFAULT_WARDEN_ZOMBIE_SWEEP_INTERVAL_MS
        } else {
            self.warden_zombie_sweep_interval_ms
        };
        std::time::Duration::from_millis(interval_ms)
    }

    /// Construct the fail-closed [`arkhe_warden::UnixSocketWardenClient`] when `warden_socket` is configured.
    pub fn build_warden_client(&self) -> Option<std::sync::Arc<dyn arkhe_warden::WardenClient>> {
        let path = self.warden_socket.clone()?;
        let timeout_ms = if self.warden_timeout_ms == 0 {
            default_warden_timeout_ms()
        } else {
            self.warden_timeout_ms
        };
        Some(std::sync::Arc::new(
            arkhe_warden::UnixSocketWardenClient::new(
                path,
                std::time::Duration::from_millis(timeout_ms),
            ),
        ))
    }

    /// Constrói o cliente obrigatório [`arkhe_warden::WardenClient`] em modo *fail-closed*,
    /// rejeitando ausência de `warden_socket`.
    pub fn require_warden_client(
        &self,
    ) -> Result<std::sync::Arc<dyn arkhe_warden::WardenClient>, String> {
        self.build_warden_client().ok_or_else(|| {
            "FAIL_CLOSED: arkhe-warden obrigatório ausente (warden_socket não configurado; FREEZE = NOT_AUTHORIZED)".to_owned()
        })
    }

    /// Verify the operator-pinned sealed [`BarrierQualification`] digest when configured.
    pub fn verify_sealed_qualification(&self) -> Result<(), String> {
        let Some(expected_hex) = self.sealed_qualification_digest_hex.as_deref() else {
            return Ok(());
        };
        let expected = parse_sealed_digest_hex(expected_hex)?;
        verify_sealed_qualification_digest(self.qualification.as_ref(), &expected).map_err(
            |r| {
                format!(
                    "FAIL_CLOSED: sealed BarrierQualification digest verification failed: {r:?}"
                )
            },
        )?;
        Ok(())
    }

    /// Enforce the configured host isolation backend in production fail-closed mode
    /// (rejecting missing policies, permissive fallback env vars, Landlock without
    /// ABI v4 `restrict_network`, or Firecracker launch failures).
    pub fn enforce_host_isolation(&self) -> Result<HostIsolationAttestation, String> {
        self.enforce_host_isolation_for_mode(SandboxRuntimeMode::Production)
    }

    /// Enforce the configured host isolation backend under an explicit [`SandboxRuntimeMode`].
    pub fn enforce_host_isolation_for_mode(
        &self,
        mode: SandboxRuntimeMode,
    ) -> Result<HostIsolationAttestation, String> {
        arkhe_barrier::enforce_host_isolation_for_mode(self.host_isolation.as_ref(), mode)
    }

    /// Enforce OS process UID isolation and credential directory permissions.
    pub fn verify_process_isolation(&self) -> Result<u32, String> {
        let uid = current_effective_uid()?;
        if self.forbid_root && uid == 0 {
            return Err("broker daemon refuses to run as root (UID 0)".into());
        }
        if let Some(expected) = self.expected_uid {
            if uid != expected {
                return Err(format!(
                    "broker daemon UID mismatch: expected {expected}, running as {uid}"
                ));
            }
        }
        #[cfg(unix)]
        if let Some(cred_dir) = &self.credential_dir {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(cred_dir)
                .map_err(|e| format!("credential_dir {} inaccessible: {e}", cred_dir.display()))?;
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                return Err(format!(
                    "credential_dir {} permissions {:o} are too permissive (must be owner-only, e.g. 0700)",
                    cred_dir.display(),
                    mode
                ));
            }
        }
        Ok(uid)
    }
}

/// Read the current process's effective OS UID on Linux without `unsafe`.
pub fn current_effective_uid() -> Result<u32, String> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| format!("failed to read /proc/self/status: {e}"))?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                // Fields: real, effective, saved-set, filesystem
                let mut parts = rest.split_whitespace();
                let _real = parts.next();
                if let Some(eff) = parts.next() {
                    return eff
                        .parse::<u32>()
                        .map_err(|e| format!("invalid effective UID '{eff}': {e}"));
                }
            }
        }
        Err("effective UID not found in /proc/self/status".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err("OS UID verification requires Linux /proc/self/status".into())
    }
}
