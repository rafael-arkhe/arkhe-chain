//! Bounded, isolated Rust-Python IPC bridge behind `arkhe-cognition-sdk`.
//!
//! Spawns a short-lived Python worker with a cleared environment (no host
//! credentials, signing keys, or database URLs), enforces strict wall-clock
//! and CPU timeouts, and emits a `WorkerExecutionRecord` that carries zero
//! authorization authority until validated by `ContainmentGate`.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arkhe_cognition_sdk::{work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use wait_timeout::ChildExt;

/// Default wall-clock timeout for a single Python cognitive proposal call.
pub const DEFAULT_WALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Default Unix `RLIMIT_CPU` bound in seconds for the Python worker.
pub const DEFAULT_CPU_LIMIT_SECS: u64 = 2;
/// Número padrão de falhas consecutivas antes de abrir o circuit breaker do sidecar.
pub const DEFAULT_CIRCUIT_FAILURE_THRESHOLD: u32 = 3;
/// Janela padrão de abertura do circuit breaker antes de tentar reconectar ao sidecar.
pub const DEFAULT_CIRCUIT_OPEN_COOLDOWN: Duration = Duration::from_secs(10);

/// Configuração do circuit breaker aplicado ao transporte persistente por socket Unix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Quantidade de falhas consecutivas para abrir o circuito.
    pub failure_threshold: u32,
    /// Tempo mínimo em estado aberto antes de permitir nova tentativa (half-open).
    pub open_cooldown: Duration,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            failure_threshold: DEFAULT_CIRCUIT_FAILURE_THRESHOLD,
            open_cooldown: DEFAULT_CIRCUIT_OPEN_COOLDOWN,
        }
    }
}

/// Configuration for the isolated Python cognition IPC worker / persistent sidecar.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Path or executable name of the Python 3 interpreter.
    pub python_bin: PathBuf,
    /// Directory containing the `arkhe_runtime` Python package (`cognition/arkhe-runtime`).
    pub runtime_dir: PathBuf,
    /// Maximum wall-clock time before killing the worker process or timing out the UDS call.
    pub wall_timeout: Duration,
    /// Maximum CPU seconds enforced inside the worker (`RLIMIT_CPU`).
    pub cpu_limit_secs: u64,
    /// Worker module invoked via `python -s -m <module>` when `sidecar_socket` is not set.
    pub worker_module: String,
    /// Caminho opcional do Unix Domain Socket do sidecar JAX persistente (`ARKHE_COGNITION_SIDECAR_SOCKET`).
    pub sidecar_socket: Option<PathBuf>,
    /// Política de circuit breaker aplicada às chamadas ao sidecar Unix.
    pub circuit_breaker: CircuitBreakerConfig,
}

impl Default for BridgeConfig {
    fn default() -> Self {
        let python_bin = std::env::var_os("ARKHE_PYTHON_BIN")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("python3"));
        let runtime_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .map(|p| p.join("arkhe-runtime"))
            .unwrap_or_else(|| PathBuf::from("cognition/arkhe-runtime"));
        let sidecar_socket = std::env::var("ARKHE_COGNITION_SIDECAR_SOCKET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            python_bin,
            runtime_dir,
            wall_timeout: DEFAULT_WALL_TIMEOUT,
            cpu_limit_secs: DEFAULT_CPU_LIMIT_SECS,
            worker_module: "arkhe_runtime.bridge_worker".to_string(),
            sidecar_socket,
            circuit_breaker: CircuitBreakerConfig::default(),
        }
    }
}

/// Telemetry snapshot passed from Rust orchestration into the Python cognitive engine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryInput {
    pub cpu_usage: f64,
    pub network_latency: f64,
    pub active_connections: f64,
    pub memory_usage: f64,
    #[serde(default)]
    pub external_goal: Option<String>,
}

impl TelemetryInput {
    /// Deterministic safe fallback action when the Python bridge is unavailable.
    pub fn deterministic_fallback_action(&self) -> &'static str {
        if self.cpu_usage > 85.0 || self.network_latency > 400.0 {
            "SHED_LIGHT_LOAD"
        } else {
            "MAINTAIN_STEADY_STATE"
        }
    }

    /// Deterministic cognitive anchor matching `arkhe_runtime.perception.cognitive_anchor`.
    pub fn deterministic_anchor(&self) -> &'static str {
        if self.cpu_usage > 85.0 || self.network_latency > 400.0 {
            "CRITICAL_STRESS"
        } else if self.cpu_usage < 15.0 && self.network_latency < 50.0 {
            "NOMINAL_IDLE"
        } else {
            "NOMINAL_ACTIVE"
        }
    }
}

#[derive(Debug, Serialize)]
struct WorkerRequest<'a> {
    op: &'static str,
    telemetry: &'a TelemetryInput,
    external_goal: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct SnapshotWorkerRequest<'a> {
    op: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    telemetry: Option<&'a TelemetryInput>,
    advance_step: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_goal: Option<&'a str>,
}

#[derive(Debug, Serialize)]
struct RestoreWorkerRequest<'a> {
    op: &'static str,
    checkpoint_handle: &'a str,
    target_layer_states: &'a BTreeMap<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    simulate_corrupt_layer: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct WorkerResponse {
    anchor: String,
    action: String,
    saturation: f64,
    goal: String,
    prediction_error: f64,
    horizon: u32,
    #[serde(default)]
    env_keys_seen: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct SnapshotWorkerResponse {
    layer_names: Vec<String>,
    layer_states: BTreeMap<String, Value>,
    #[serde(default)]
    env_keys_seen: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct RestoreWorkerResponse {
    checkpoint_handle: String,
    restored_layer_names: Vec<String>,
    post_restore_layer_states: BTreeMap<String, Value>,
    #[serde(default)]
    env_keys_seen: Vec<String>,
}

/// Read-only opaque checkpoint handle token issued by Rust authority for Python IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckpointHandleToken {
    pub checkpoint_id: String,
    pub handle_token: String,
    pub live_state_digest: Digest32,
    pub layer_names: Vec<String>,
}

/// Canonical layer snapshot captured from the isolated Python worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LayerSnapshot {
    pub layer_names: Vec<String>,
    pub layer_states: BTreeMap<String, Value>,
    pub live_state_digest: Digest32,
    pub env_keys_seen: Vec<String>,
}

/// Verified post-restore outcome returned by the isolated Python worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreOutcome {
    pub checkpoint_handle: String,
    pub restored_layer_names: Vec<String>,
    pub post_restore_layer_states: BTreeMap<String, Value>,
    pub post_restore_digest: Digest32,
    pub env_keys_seen: Vec<String>,
}

/// Computes the canonical BLAKE3 digest over a sorted layer-state map.
pub fn compute_layer_states_digest(
    layer_states: &BTreeMap<String, Value>,
) -> Result<Digest32, BridgeError> {
    let canonical = serde_json::to_vec(layer_states)
        .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
    Ok(Digest32::blake3(
        b"AKG:COGNITIVE:LAYER-STATE:v1\0",
        &canonical,
    ))
}

/// Issues a read-only opaque `CheckpointHandleToken` bound to `checkpoint_id` and `live_state_digest`.
pub fn issue_checkpoint_handle_token(
    checkpoint_id: &str,
    layer_states: &BTreeMap<String, Value>,
) -> Result<CheckpointHandleToken, BridgeError> {
    let live_state_digest = compute_layer_states_digest(layer_states)?;
    let handle_payload = format!("{checkpoint_id}|{}", live_state_digest.to_hex());
    let handle_digest = Digest32::blake3(
        b"AKG:COGNITIVE:CHECKPOINT:HANDLE:v1\0",
        handle_payload.as_bytes(),
    );
    Ok(CheckpointHandleToken {
        checkpoint_id: checkpoint_id.to_string(),
        handle_token: format!("chk:{}", handle_digest.to_hex()),
        live_state_digest,
        layer_names: layer_states.keys().cloned().collect(),
    })
}

/// Proposal returned by the cognitive bridge. Proposals are never authorizations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CognitiveProposal {
    pub anchor: String,
    pub action: String,
    pub saturation: f64,
    pub goal: String,
    pub prediction_error: f64,
    pub horizon: u32,
    pub fallback_used: bool,
    pub fallback_reason: Option<String>,
    pub env_keys_seen: Vec<String>,
    pub proposal_digest: Digest32,
}

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("failed to spawn python cognition worker: {0}")]
    SpawnFailed(String),
    #[error("python cognition worker exceeded wall-clock timeout ({0:?})")]
    Timeout(Duration),
    #[error("python cognition worker exited unsuccessfully: {0}")]
    WorkerFailed(String),
    #[error("python cognition worker returned invalid response: {0}")]
    InvalidResponse(String),
    #[error("sidecar Unix socket transport failed: {0}")]
    SidecarTransport(String),
    #[error("sidecar circuit breaker open (cooldown remaining: {remaining:?})")]
    CircuitOpen { remaining: Duration },
    #[error(
        "post-restore live-state digest mismatch: expected {expected:?}, observed {observed:?}"
    )]
    DigestMismatch {
        expected: Digest32,
        observed: Digest32,
    },
}

#[derive(Debug, Default)]
struct CircuitBreakerState {
    consecutive_failures: u32,
    opened_at: Option<Instant>,
}

/// Bounded IPC adapter executing `arkhe_runtime` via persistent Unix Domain Socket
/// sidecar (with circuit breaker and timeout) or isolated subprocess fallback.
#[derive(Debug, Clone)]
pub struct PythonCognitionBridge {
    config: BridgeConfig,
    circuit: Arc<Mutex<CircuitBreakerState>>,
}

impl PythonCognitionBridge {
    pub fn new(config: BridgeConfig) -> Self {
        Self {
            config,
            circuit: Arc::new(Mutex::new(CircuitBreakerState::default())),
        }
    }

    pub fn config(&self) -> &BridgeConfig {
        &self.config
    }

    /// Indica se o circuit breaker do sidecar está aberto neste instante.
    pub fn circuit_is_open(&self) -> bool {
        let Ok(guard) = self.circuit.lock() else {
            return false;
        };
        guard
            .opened_at
            .is_some_and(|opened| opened.elapsed() < self.config.circuit_breaker.open_cooldown)
    }

    /// Retorna o contador atual de falhas consecutivas registradas pelo circuit breaker.
    pub fn consecutive_failures(&self) -> u32 {
        self.circuit
            .lock()
            .map(|g| g.consecutive_failures)
            .unwrap_or(0)
    }

    fn check_circuit(&self) -> Result<(), BridgeError> {
        let Ok(mut guard) = self.circuit.lock() else {
            return Ok(());
        };
        if let Some(opened_at) = guard.opened_at {
            let elapsed = opened_at.elapsed();
            if elapsed < self.config.circuit_breaker.open_cooldown {
                return Err(BridgeError::CircuitOpen {
                    remaining: self.config.circuit_breaker.open_cooldown - elapsed,
                });
            }
            // Cooldown expirado: permite tentativa half-open.
            guard.opened_at = None;
        }
        Ok(())
    }

    fn record_circuit_success(&self) {
        if let Ok(mut guard) = self.circuit.lock() {
            guard.consecutive_failures = 0;
            guard.opened_at = None;
        }
    }

    fn record_circuit_failure(&self) {
        if let Ok(mut guard) = self.circuit.lock() {
            guard.consecutive_failures = guard.consecutive_failures.saturating_add(1);
            let threshold = self.config.circuit_breaker.failure_threshold.max(1);
            if guard.consecutive_failures >= threshold {
                guard.opened_at = Some(Instant::now());
            }
        }
    }

    #[cfg(unix)]
    fn invoke_sidecar_unix(
        &self,
        socket_path: &std::path::Path,
        payload: &[u8],
    ) -> Result<Vec<u8>, BridgeError> {
        use std::os::unix::net::UnixStream;

        self.check_circuit()?;

        let result: Result<Vec<u8>, BridgeError> = (|| {
            let mut stream = UnixStream::connect(socket_path)
                .map_err(|err| BridgeError::SidecarTransport(err.to_string()))?;
            stream
                .set_read_timeout(Some(self.config.wall_timeout))
                .map_err(|err| BridgeError::SidecarTransport(err.to_string()))?;
            stream
                .set_write_timeout(Some(self.config.wall_timeout))
                .map_err(|err| BridgeError::SidecarTransport(err.to_string()))?;

            stream
                .write_all(payload)
                .and_then(|_| stream.write_all(b"\n"))
                .and_then(|_| stream.flush())
                .map_err(|err| {
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                    ) {
                        BridgeError::Timeout(self.config.wall_timeout)
                    } else {
                        BridgeError::SidecarTransport(err.to_string())
                    }
                })?;

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let n = reader.read_line(&mut line).map_err(|err| {
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) {
                    BridgeError::Timeout(self.config.wall_timeout)
                } else {
                    BridgeError::SidecarTransport(err.to_string())
                }
            })?;
            if n == 0 || line.trim().is_empty() {
                return Err(BridgeError::InvalidResponse(
                    "sidecar returned empty response".into(),
                ));
            }
            if let Ok(val) = serde_json::from_str::<Value>(&line) {
                if let Some(err_msg) = val.get("error").and_then(Value::as_str) {
                    return Err(BridgeError::WorkerFailed(err_msg.to_string()));
                }
            }
            Ok(line.into_bytes())
        })();

        match result {
            Ok(bytes) => {
                self.record_circuit_success();
                Ok(bytes)
            }
            Err(err) => {
                self.record_circuit_failure();
                Err(err)
            }
        }
    }

    #[cfg(not(unix))]
    fn invoke_sidecar_unix(
        &self,
        _socket_path: &std::path::Path,
        _payload: &[u8],
    ) -> Result<Vec<u8>, BridgeError> {
        Err(BridgeError::SidecarTransport(
            "Unix domain socket sidecar requires a Unix host".into(),
        ))
    }

    fn invoke_worker(&self, payload: &[u8]) -> Result<Vec<u8>, BridgeError> {
        let mut cmd = Command::new(&self.config.python_bin);
        // Strip all inherited host environment variables so credentials, signing keys,
        // and PostgreSQL connection strings cannot leak into Python cognition.
        cmd.env_clear()
            .env("PYTHONPATH", &self.config.runtime_dir)
            .env(
                "ARKHE_BRIDGE_CPU_LIMIT_SECS",
                self.config.cpu_limit_secs.to_string(),
            )
            .arg("-s")
            .arg("-m")
            .arg(&self.config.worker_module)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|err| BridgeError::SpawnFailed(err.to_string()))?;

        if let Some(mut stdin) = child.stdin.take() {
            if let Err(err) = stdin.write_all(payload) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(BridgeError::WorkerFailed(format!(
                    "failed to write request: {err}"
                )));
            }
        }

        let status = match child.wait_timeout(self.config.wall_timeout) {
            Ok(Some(status)) => status,
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(BridgeError::Timeout(self.config.wall_timeout));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(BridgeError::WorkerFailed(err.to_string()));
            }
        };

        let mut stdout_buf = Vec::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_end(&mut stdout_buf);
        }
        let mut stderr_buf = Vec::new();
        if let Some(mut stderr) = child.stderr.take() {
            let _ = stderr.read_to_end(&mut stderr_buf);
        }

        if !status.success() {
            let stderr_text = String::from_utf8_lossy(&stderr_buf).trim().to_string();
            return Err(BridgeError::WorkerFailed(format!(
                "status={status} stderr={stderr_text}"
            )));
        }
        Ok(stdout_buf)
    }

    /// Invokes the persistent Unix sidecar (when configured) or the isolated Python
    /// worker and returns a `CognitiveProposal` plus an unprivileged
    /// `WorkerExecutionRecord` bound to `intent.digest()`.
    pub fn propose(
        &self,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
    ) -> Result<(CognitiveProposal, WorkerExecutionRecord), BridgeError> {
        let request = WorkerRequest {
            op: "propose",
            telemetry,
            external_goal: telemetry.external_goal.as_deref(),
        };
        let payload = serde_json::to_vec(&request)
            .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
        let stdout_buf = match self.config.sidecar_socket.as_deref() {
            Some(socket_path) => self.invoke_sidecar_unix(socket_path, &payload)?,
            None => self.invoke_worker(&payload)?,
        };

        let parsed: WorkerResponse = serde_json::from_slice(&stdout_buf)
            .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;

        if !parsed.saturation.is_finite()
            || !(0.0..=1.0).contains(&parsed.saturation)
            || parsed.action.trim().is_empty()
            || parsed.anchor.trim().is_empty()
            || parsed.horizon == 0
        {
            return Err(BridgeError::InvalidResponse(
                "worker returned non-finite saturation or empty proposal fields".into(),
            ));
        }

        let proposal = build_proposal(
            parsed.anchor,
            parsed.action,
            parsed.saturation,
            parsed.goal,
            parsed.prediction_error,
            parsed.horizon,
            false,
            None,
            parsed.env_keys_seen,
        );
        let record = build_record(intent, &proposal);
        Ok((proposal, record))
    }

    /// Captures a canonical snapshot of all `RestorableLayer` instances in the
    /// isolated Python worker and computes the authoritative Rust BLAKE3 digest.
    pub fn snapshot_layers(
        &self,
        telemetry: Option<&TelemetryInput>,
        advance_step: bool,
    ) -> Result<LayerSnapshot, BridgeError> {
        let request = SnapshotWorkerRequest {
            op: "snapshot_layers",
            telemetry,
            advance_step,
            external_goal: telemetry.and_then(|t| t.external_goal.as_deref()),
        };
        let payload = serde_json::to_vec(&request)
            .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
        let stdout_buf = self.invoke_worker(&payload)?;

        let parsed: SnapshotWorkerResponse = serde_json::from_slice(&stdout_buf)
            .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
        if parsed.layer_states.is_empty() {
            return Err(BridgeError::InvalidResponse(
                "worker returned empty layer_states snapshot".into(),
            ));
        }
        let live_state_digest = compute_layer_states_digest(&parsed.layer_states)?;
        Ok(LayerSnapshot {
            layer_names: parsed.layer_names,
            layer_states: parsed.layer_states,
            live_state_digest,
            env_keys_seen: parsed.env_keys_seen,
        })
    }

    /// Applies a checkpoint restore inside the isolated Python worker and verifies
    /// the post-restore live-state BLAKE3 digest in Rust against `handle.live_state_digest`.
    pub fn apply_restore(
        &self,
        handle: &CheckpointHandleToken,
        target_layer_states: &BTreeMap<String, Value>,
    ) -> Result<RestoreOutcome, BridgeError> {
        self.apply_restore_with_fault_injection(handle, target_layer_states, None)
    }

    fn apply_restore_with_fault_injection(
        &self,
        handle: &CheckpointHandleToken,
        target_layer_states: &BTreeMap<String, Value>,
        simulate_corrupt_layer: Option<&str>,
    ) -> Result<RestoreOutcome, BridgeError> {
        let request = RestoreWorkerRequest {
            op: "apply_restore",
            checkpoint_handle: &handle.handle_token,
            target_layer_states,
            simulate_corrupt_layer,
        };
        let payload = serde_json::to_vec(&request)
            .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
        let stdout_buf = self.invoke_worker(&payload)?;

        let parsed: RestoreWorkerResponse = serde_json::from_slice(&stdout_buf)
            .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
        if parsed.checkpoint_handle != handle.handle_token {
            return Err(BridgeError::InvalidResponse(format!(
                "worker echoed unexpected checkpoint_handle: {}",
                parsed.checkpoint_handle
            )));
        }
        let post_restore_digest = compute_layer_states_digest(&parsed.post_restore_layer_states)?;
        if post_restore_digest != handle.live_state_digest {
            return Err(BridgeError::DigestMismatch {
                expected: handle.live_state_digest,
                observed: post_restore_digest,
            });
        }
        Ok(RestoreOutcome {
            checkpoint_handle: parsed.checkpoint_handle,
            restored_layer_names: parsed.restored_layer_names,
            post_restore_layer_states: parsed.post_restore_layer_states,
            post_restore_digest,
            env_keys_seen: parsed.env_keys_seen,
        })
    }

    /// Invokes the isolated Python worker and falls back deterministically on any
    /// spawn error, timeout, crash, or malformed payload.
    pub fn propose_or_fallback(
        &self,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
    ) -> (CognitiveProposal, WorkerExecutionRecord) {
        match self.propose(intent, telemetry) {
            Ok(result) => result,
            Err(err) => {
                let proposal = build_proposal(
                    telemetry.deterministic_anchor().to_string(),
                    telemetry.deterministic_fallback_action().to_string(),
                    if telemetry.deterministic_anchor() == "CRITICAL_STRESS" {
                        1.0
                    } else {
                        0.0
                    },
                    "VIABILITY".to_string(),
                    0.0,
                    1,
                    true,
                    Some(err.to_string()),
                    Vec::new(),
                );
                let record = build_record(intent, &proposal);
                (proposal, record)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_proposal(
    anchor: String,
    action: String,
    saturation: f64,
    goal: String,
    prediction_error: f64,
    horizon: u32,
    fallback_used: bool,
    fallback_reason: Option<String>,
    env_keys_seen: Vec<String>,
) -> CognitiveProposal {
    let repr = format!(
        "{anchor}|{action}|{saturation:.6}|{goal}|{prediction_error:.6}|{horizon}|{fallback_used}"
    );
    let proposal_digest = Digest32::blake3(b"AKG:COGNITION_BRIDGE:PROPOSAL:v1\0", repr.as_bytes());
    CognitiveProposal {
        anchor,
        action,
        saturation,
        goal,
        prediction_error,
        horizon,
        fallback_used,
        fallback_reason,
        env_keys_seen,
        proposal_digest,
    }
}

fn build_record(intent: &WorkIntent, proposal: &CognitiveProposal) -> WorkerExecutionRecord {
    let input_digest = intent.digest();
    let note = if proposal.fallback_used {
        "cognitive bridge fallback proposal, not authorization"
    } else {
        "cognitive bridge proposal, not authorization"
    };
    WorkerExecutionRecord {
        classification: None,
        operation: None,
        module_id: "arkhe-cognition-bridge".into(),
        module_version: env!("CARGO_PKG_VERSION").into(),
        input_digest,
        output_digest: proposal.proposal_digest,
        evidence_refs: vec![],
        confidence_bps: None,
        uncertainty_note: Some(note.into()),
        execution_id: format!("cognition-bridge:{}", proposal.proposal_digest.to_hex()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use arkhe_cognition_sdk::work::{RequestIdentity, WorkIntentType};

    fn sample_intent() -> WorkIntent {
        WorkIntent {
            requested_by: "bridge-test".into(),
            intent_type: WorkIntentType::Publish,
            target: Digest32::ZERO,
            parameters_digest: Digest32::ZERO,
            context: vec![],
            context_refs: vec![],
            request_identity: RequestIdentity(Digest32::ZERO),
            claimed_created_at: 0,
        }
    }

    fn nominal_telemetry() -> TelemetryInput {
        TelemetryInput {
            cpu_usage: 35.0,
            network_latency: 25.0,
            active_connections: 150.0,
            memory_usage: 45.0,
            external_goal: None,
        }
    }

    #[test]
    fn bridge_executes_isolated_python_worker_and_strips_host_env() {
        let bridge = PythonCognitionBridge::new(BridgeConfig::default());
        let intent = sample_intent();
        let (proposal, record) = bridge
            .propose(&intent, &nominal_telemetry())
            .expect("python cognition worker should succeed");
        assert!(!proposal.fallback_used);
        assert_eq!(proposal.anchor, "NOMINAL_ACTIVE");
        assert!(proposal.horizon >= 1);
        assert_eq!(record.input_digest, intent.digest());
        assert_eq!(record.output_digest, proposal.proposal_digest);
        assert_eq!(record.module_id, "arkhe-cognition-bridge");
        // Verify host secrets are never exposed to the Python subprocess.
        for forbidden in [
            "DATABASE_URL",
            "ARKHE_SIGNING_KEY",
            "HOME",
            "USER",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(
                !proposal.env_keys_seen.iter().any(|k| k == forbidden),
                "host env var {forbidden} leaked into Python worker"
            );
        }
    }

    #[test]
    fn bridge_returns_deterministic_fallback_on_spawn_error() {
        let cfg = BridgeConfig {
            python_bin: PathBuf::from("/nonexistent/arkhe-python-binary"),
            ..BridgeConfig::default()
        };
        let bridge = PythonCognitionBridge::new(cfg);
        let intent = sample_intent();

        let (nominal_prop, nominal_rec) = bridge.propose_or_fallback(&intent, &nominal_telemetry());
        assert!(nominal_prop.fallback_used);
        assert_eq!(nominal_prop.action, "MAINTAIN_STEADY_STATE");
        assert_eq!(nominal_rec.input_digest, intent.digest());

        let critical = TelemetryInput {
            cpu_usage: 96.0,
            network_latency: 450.0,
            active_connections: 950.0,
            memory_usage: 89.5,
            external_goal: None,
        };
        let (crit_prop, _) = bridge.propose_or_fallback(&intent, &critical);
        assert!(crit_prop.fallback_used);
        assert_eq!(crit_prop.action, "SHED_LIGHT_LOAD");
    }

    #[test]
    fn bridge_enforces_wall_clock_timeout_and_falls_back() {
        // Use a stdlib module that sleeps longer than wall_timeout to verify kill+fallback.
        let cfg = BridgeConfig {
            wall_timeout: Duration::from_millis(50),
            worker_module: "http.server".to_string(),
            ..BridgeConfig::default()
        };
        let bridge = PythonCognitionBridge::new(cfg);
        let intent = sample_intent();

        let err = bridge
            .propose(&intent, &nominal_telemetry())
            .expect_err("long-running worker must fail or time out");
        assert!(matches!(
            err,
            BridgeError::Timeout(_) | BridgeError::WorkerFailed(_)
        ));

        let (fallback, record) = bridge.propose_or_fallback(&intent, &nominal_telemetry());
        assert!(fallback.fallback_used);
        assert_eq!(fallback.action, "MAINTAIN_STEADY_STATE");
        assert_eq!(record.input_digest, intent.digest());
    }

    #[test]
    fn bridge_snapshot_and_apply_restore_verifies_canonical_digest() {
        let bridge = PythonCognitionBridge::new(BridgeConfig::default());
        let snapshot = bridge
            .snapshot_layers(Some(&nominal_telemetry()), true)
            .expect("snapshot_layers should succeed");
        assert!(
            snapshot
                .layer_names
                .iter()
                .any(|name| name == "cognitive_cycle"),
            "snapshot must include cognitive_cycle RestorableLayer"
        );
        assert!(
            !snapshot.env_keys_seen.iter().any(|k| k == "DATABASE_URL"),
            "host env must remain cleared"
        );

        let handle = issue_checkpoint_handle_token("bridge-cp-1", &snapshot.layer_states)
            .expect("handle issuance should succeed");
        assert!(handle.handle_token.starts_with("chk:"));
        assert_eq!(handle.live_state_digest, snapshot.live_state_digest);

        let restored = bridge
            .apply_restore(&handle, &snapshot.layer_states)
            .expect("verified apply_restore should succeed");
        assert_eq!(restored.checkpoint_handle, handle.handle_token);
        assert_eq!(restored.post_restore_digest, handle.live_state_digest);
        assert_eq!(restored.restored_layer_names, snapshot.layer_names);
    }

    #[test]
    fn bridge_apply_restore_rejects_missing_layer_coverage_and_digest_mismatch() {
        let bridge = PythonCognitionBridge::new(BridgeConfig::default());
        let snapshot = bridge
            .snapshot_layers(Some(&nominal_telemetry()), true)
            .expect("snapshot_layers should succeed");
        let handle = issue_checkpoint_handle_token("bridge-cp-2", &snapshot.layer_states)
            .expect("handle issuance should succeed");

        // 1. Corrupt post-restore live state must fail with DigestMismatch in Rust.
        let mismatch = bridge
            .apply_restore_with_fault_injection(
                &handle,
                &snapshot.layer_states,
                Some("cognitive_cycle"),
            )
            .expect_err("corrupted post-restore live state must be rejected");
        assert!(matches!(mismatch, BridgeError::DigestMismatch { .. }));

        // 2. Unregistered layer in target_layer_states must fail coverage check before mutation.
        let mut missing_layer_states = snapshot.layer_states.clone();
        missing_layer_states.insert(
            "unregistered_layer".to_string(),
            serde_json::json!({"x": 1}),
        );
        let bad_handle = issue_checkpoint_handle_token("bridge-cp-missing", &missing_layer_states)
            .expect("handle issuance should succeed");
        let coverage_err = bridge
            .apply_restore(&bad_handle, &missing_layer_states)
            .expect_err("missing layer coverage must fail closed");
        assert!(matches!(coverage_err, BridgeError::WorkerFailed(_)));
    }

    #[cfg(unix)]
    #[test]
    fn bridge_uses_persistent_unix_sidecar_across_consecutive_calls() {
        use std::os::unix::net::UnixListener;

        let sock_path = std::env::temp_dir().join(format!(
            "arkhe-bridge-uds-test-{}-{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).expect("bind test Unix socket");

        let server = std::thread::spawn(move || {
            for stream in listener.incoming().take(12) {
                let mut stream = stream.expect("accept client");
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    continue;
                }
                let req: Value = serde_json::from_str(&line).unwrap();
                let cpu = req["telemetry"]["cpu_usage"].as_f64().unwrap_or(0.0);
                let (anchor, action) = if cpu > 85.0 {
                    ("CRITICAL_STRESS", "SHED_LIGHT_LOAD")
                } else {
                    ("NOMINAL_ACTIVE", "MAINTAIN_STEADY_STATE")
                };
                let resp = serde_json::json!({
                    "anchor": anchor,
                    "action": action,
                    "saturation": (cpu / 100.0).clamp(0.0, 1.0),
                    "goal": "VIABILITY",
                    "prediction_error": 0.01,
                    "horizon": 2,
                    "env_keys_seen": ["PYTHONPATH"],
                });
                writeln!(stream, "{resp}").unwrap();
                stream.flush().unwrap();
            }
        });

        let cfg = BridgeConfig {
            sidecar_socket: Some(sock_path.clone()),
            wall_timeout: Duration::from_secs(2),
            ..BridgeConfig::default()
        };
        let bridge = PythonCognitionBridge::new(cfg);
        let intent = sample_intent();

        for i in 0..12 {
            let mut telemetry = nominal_telemetry();
            if i % 3 == 0 {
                telemetry.cpu_usage = 92.0;
            }
            let (proposal, record) = bridge
                .propose(&intent, &telemetry)
                .expect("persistent UDS sidecar should serve proposal");
            assert!(!proposal.fallback_used);
            assert_eq!(record.input_digest, intent.digest());
            assert_eq!(record.output_digest, proposal.proposal_digest);
            if i % 3 == 0 {
                assert_eq!(proposal.anchor, "CRITICAL_STRESS");
                assert_eq!(proposal.action, "SHED_LIGHT_LOAD");
            } else {
                assert_eq!(proposal.anchor, "NOMINAL_ACTIVE");
                assert_eq!(proposal.action, "MAINTAIN_STEADY_STATE");
            }
        }
        assert!(!bridge.circuit_is_open());
        assert_eq!(bridge.consecutive_failures(), 0);

        server.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
    }

    #[cfg(unix)]
    #[test]
    fn bridge_trips_circuit_breaker_and_falls_back_when_sidecar_fails() {
        let missing_sock =
            std::env::temp_dir().join(format!("arkhe-bridge-missing-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&missing_sock);

        let cfg = BridgeConfig {
            sidecar_socket: Some(missing_sock),
            wall_timeout: Duration::from_millis(200),
            circuit_breaker: CircuitBreakerConfig {
                failure_threshold: 2,
                open_cooldown: Duration::from_secs(30),
            },
            ..BridgeConfig::default()
        };
        let bridge = PythonCognitionBridge::new(cfg);
        let intent = sample_intent();

        let err1 = bridge
            .propose(&intent, &nominal_telemetry())
            .expect_err("first call to dead socket must fail");
        assert!(matches!(err1, BridgeError::SidecarTransport(_)));
        assert!(!bridge.circuit_is_open());

        let err2 = bridge
            .propose(&intent, &nominal_telemetry())
            .expect_err("second call to dead socket must trip circuit");
        assert!(matches!(err2, BridgeError::SidecarTransport(_)));
        assert!(bridge.circuit_is_open());

        let err3 = bridge
            .propose(&intent, &nominal_telemetry())
            .expect_err("third call must fail fast with CircuitOpen");
        assert!(matches!(err3, BridgeError::CircuitOpen { .. }));

        // propose_or_fallback aplica fallback determinístico mesmo com o circuito aberto.
        let (fallback, record) = bridge.propose_or_fallback(&intent, &nominal_telemetry());
        assert!(fallback.fallback_used);
        assert_eq!(fallback.action, "MAINTAIN_STEADY_STATE");
        assert_eq!(record.input_digest, intent.digest());
    }
}
