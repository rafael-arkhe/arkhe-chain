//! Bounded, isolated Rust-Python IPC bridge behind `arkhe-cognition-sdk`.
//!
//! Spawns a short-lived Python worker with a cleared environment (no host
//! credentials, signing keys, or database URLs), enforces strict wall-clock
//! and CPU timeouts, and emits a `WorkerExecutionRecord` that carries zero
//! authorization authority until validated by `ContainmentGate`.
#![forbid(unsafe_code)]

pub mod acal;
pub mod invariant_gate;

pub use acal::{
    validate_acal_telemetry_ipc_keys, AcalAttestationRef, AcalBridgeAdapter,
    AcalBridgeIngestReport, AcalBroadcastEventIpc, AcalCompetingSignalIpc, AcalLesionMode,
    AcalProcessObservationIpc, AcalProvenance, AcalSchemaError, AcalSelfReportIpc, AcalTauLabel,
    AcalTelemetryIpc, ContextPolicy, ACAL_IPC_SCHEMA_VERSION, ACAL_TAU_STATUS_HARDWARE_ATTESTED,
    ACAL_TAU_STATUS_IN_MEMORY, ACAL_TAU_STATUS_RUNTIME_UNATTESTED, ACAL_TELEMETRY_FIPS204_CONTEXT,
    ACAL_TELEMETRY_FIPS204_CONTEXT_STR, ACAL_TELEMETRY_IPC_ALLOWED_KEYS,
};
pub use arkhe_agi_lean_bridge::{
    default_library_path, AgiBridgeError, AgiCausalInterventionMetrics,
    AgiMetaGeneralizationMetrics, AgiNeuralCertificateMetrics, AgiPerturbedStateMetrics,
    AgiPreferenceConsistencyMetrics, AgiRsiStepDeltaBounds, AgiRsiStepDeltaMetrics,
    AgiStateMetrics, AgiTransitionMetrics, AgiVerdictCode, ABI_VERSION, FIXED_POINT_SCALE,
    MAX_SAFE_FIXED,
};
pub use invariant_gate::{AgiInvariantGate, GateError, LeanFfiInvariantGate};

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
/// Limite máximo em bytes aceito por resposta IPC do sidecar Unix ou `stdout` do worker Python.
pub const MAX_COGNITION_IPC_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Limite máximo em bytes capturado do fluxo `stderr` do worker Python para diagnóstico.
pub const MAX_WORKER_STDERR_BYTES: usize = 64 * 1024;

/// Lê uma única linha delimitada por `\n` até `max_bytes` bytes em modo fail-closed.
fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    wall_timeout: Duration,
) -> Result<String, BridgeError> {
    let mut line = String::new();
    let limit = (max_bytes as u64).saturating_add(1);
    let n = reader.take(limit).read_line(&mut line).map_err(|err| {
        if matches!(
            err.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            BridgeError::Timeout(wall_timeout)
        } else if err.kind() == std::io::ErrorKind::InvalidData {
            BridgeError::InvalidResponse(format!("sidecar returned invalid UTF-8: {err}"))
        } else {
            BridgeError::SidecarTransport(err.to_string())
        }
    })?;
    if n == 0 || line.trim().is_empty() {
        return Err(BridgeError::InvalidResponse(
            "sidecar returned empty response".into(),
        ));
    }
    if n > max_bytes {
        return Err(BridgeError::InvalidResponse(format!(
            "sidecar response exceeded maximum allowed size ({max_bytes} bytes)"
        )));
    }
    if !line.ends_with('\n') {
        return Err(BridgeError::InvalidResponse(
            "sidecar response missing newline delimiter".into(),
        ));
    }
    Ok(line)
}

/// Lê um fluxo de bytes limitado a `max_bytes`, sinalizando se houve truncamento (`exceeded`).
fn read_bounded_stream<R: Read>(
    reader: R,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), std::io::Error> {
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    reader.take(limit).read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        buf.truncate(max_bytes);
        Ok((buf, true))
    } else {
        Ok((buf, false))
    }
}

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

/// Backend cognitive engine selected for the isolated Python IPC worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CognitionBackend {
    /// Default local `AgenticCognitiveCycle` in `arkhe_runtime`.
    #[default]
    AgenticCycle,
    /// `arkhe-rsi-jax` world-model + learning handoff adapter.
    RsiJax,
}

impl CognitionBackend {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgenticCycle => "agentic_cycle",
            Self::RsiJax => "rsi_jax",
        }
    }
}

/// Configuration for the isolated Python cognition IPC worker.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Path or executable name of the Python 3 interpreter.
    pub python_bin: PathBuf,
    /// Directory containing the `arkhe_runtime` Python package (`cognition/arkhe-runtime`).
    pub runtime_dir: PathBuf,
    /// Optional directory containing the `arkhe-rsi-jax` Python modules.
    pub rsi_jax_dir: Option<PathBuf>,
    /// Selected cognitive backend (`agentic_cycle` or `rsi_jax`).
    pub cognition_backend: CognitionBackend,
    /// Maximum wall-clock time before killing the worker process.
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
        let rsi_jax_dir = std::env::var_os("ARKHE_RSI_JAX_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let cognition_backend = match std::env::var("ARKHE_COGNITION_BACKEND")
            .ok()
            .as_deref()
            .map(str::trim)
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            Some("rsi_jax") | Some("rsi-jax") | Some("jax") => CognitionBackend::RsiJax,
            _ => CognitionBackend::AgenticCycle,
        };
        let sidecar_socket = std::env::var_os("ARKHE_COGNITION_SIDECAR_SOCKET")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        Self {
            python_bin,
            runtime_dir,
            rsi_jax_dir,
            cognition_backend,
            wall_timeout: DEFAULT_WALL_TIMEOUT,
            cpu_limit_secs: DEFAULT_CPU_LIMIT_SECS,
            worker_module: "arkhe_runtime.bridge_worker".to_string(),
            sidecar_socket,
            circuit_breaker: CircuitBreakerConfig::default(),
        }
    }
}

/// Telemetry snapshot passed from Rust orchestration into the Python cognitive engine.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryInput {
    pub cpu_usage: f64,
    pub network_latency: f64,
    pub active_connections: f64,
    pub memory_usage: f64,
    #[serde(default)]
    pub external_goal: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scenario_metadata: Option<BTreeMap<String, Value>>,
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
    backend: &'static str,
    telemetry: &'a TelemetryInput,
    external_goal: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acal_lesion: Option<AcalLesionMode>,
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
#[serde(deny_unknown_fields)]
struct WorkerResponse {
    anchor: String,
    action: String,
    saturation: f64,
    goal: String,
    prediction_error: f64,
    horizon: u32,
    #[serde(default)]
    #[allow(dead_code)]
    l4_gate: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    backend: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    scenario_id: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    world_model_forecast: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    world_model_record: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    worker_record: Option<Value>,
    #[serde(default)]
    acal_telemetry: Option<AcalTelemetryIpc>,
    #[serde(default)]
    env_keys_seen: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SnapshotWorkerResponse {
    layer_names: Vec<String>,
    layer_states: BTreeMap<String, Value>,
    #[serde(default)]
    #[allow(dead_code)]
    live_state_digest: Option<String>,
    #[serde(default)]
    env_keys_seen: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreWorkerResponse {
    checkpoint_handle: String,
    restored_layer_names: Vec<String>,
    post_restore_layer_states: BTreeMap<String, Value>,
    #[serde(default)]
    #[allow(dead_code)]
    post_restore_digest: Option<String>,
    #[serde(default)]
    env_keys_seen: Vec<String>,
}

/// Decodifica um payload JSON IPC sob disciplina estrita F0.1 (UTF-8 válido,
/// sem chaves duplicadas nem colisões Unicode NFC em qualquer profundidade).
pub fn decode_strict_f01_json_slice<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
) -> Result<T, BridgeError> {
    let text = acal::scan_strict_f01_json_slice(bytes).map_err(BridgeError::InvalidResponse)?;
    serde_json::from_str(text).map_err(|err| BridgeError::InvalidResponse(err.to_string()))
}

fn decode_strict_worker_response(bytes: &[u8]) -> Result<WorkerResponse, BridgeError> {
    let text = acal::scan_strict_f01_json_slice(bytes).map_err(BridgeError::InvalidResponse)?;
    let raw: Value =
        serde_json::from_str(text).map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
    if let Some(Value::Object(acal_obj)) = raw.get("acal_telemetry") {
        validate_acal_telemetry_ipc_keys(acal_obj)?;
    }
    serde_json::from_str(text).map_err(|err| BridgeError::InvalidResponse(err.to_string()))
}

/// Read-only opaque checkpoint handle token issued by Rust authority for Python IPC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acal_telemetry: Option<AcalTelemetryIpc>,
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
    #[error("telemetria IPC ACAL inválida (fail-closed): {0}")]
    AcalSchema(#[from] AcalSchemaError),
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
            let line = read_bounded_line(
                &mut reader,
                MAX_COGNITION_IPC_RESPONSE_BYTES,
                self.config.wall_timeout,
            )?;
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
        let mut python_paths = vec![self.config.runtime_dir.clone()];
        if let Some(rsi_dir) = &self.config.rsi_jax_dir {
            python_paths.push(rsi_dir.clone());
        }
        let pythonpath = std::env::join_paths(&python_paths)
            .map_err(|err| BridgeError::SpawnFailed(err.to_string()))?;

        let mut cmd = Command::new(&self.config.python_bin);
        // Strip all inherited host environment variables so credentials, signing keys,
        // and PostgreSQL connection strings cannot leak into Python cognition.
        cmd.env_clear()
            .env("PYTHONPATH", pythonpath)
            .env(
                "ARKHE_BRIDGE_CPU_LIMIT_SECS",
                self.config.cpu_limit_secs.to_string(),
            )
            .env(
                "ARKHE_COGNITION_BACKEND",
                self.config.cognition_backend.as_str(),
            );
        if self.config.cognition_backend == CognitionBackend::RsiJax {
            cmd.env("JAX_PLATFORMS", "cpu");
        }
        cmd.arg("-s")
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

        let stdout_handle = child.stdout.take().map(|stdout| {
            std::thread::spawn(move || {
                read_bounded_stream(stdout, MAX_COGNITION_IPC_RESPONSE_BYTES)
            })
        });
        let stderr_handle = child.stderr.take().map(|stderr| {
            std::thread::spawn(move || read_bounded_stream(stderr, MAX_WORKER_STDERR_BYTES))
        });

        let status = match child.wait_timeout(self.config.wall_timeout) {
            Ok(Some(status)) => status,
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(BridgeError::Timeout(self.config.wall_timeout));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                if let Some(h) = stdout_handle {
                    let _ = h.join();
                }
                if let Some(h) = stderr_handle {
                    let _ = h.join();
                }
                return Err(BridgeError::WorkerFailed(err.to_string()));
            }
        };

        let (stdout_buf, stdout_exceeded) = match stdout_handle {
            Some(handle) => handle
                .join()
                .map_err(|_| BridgeError::WorkerFailed("stdout reader thread panicked".into()))?
                .map_err(|err| {
                    BridgeError::WorkerFailed(format!("failed to read worker stdout: {err}"))
                })?,
            None => (Vec::new(), false),
        };
        let (stderr_buf, stderr_exceeded) = match stderr_handle {
            Some(handle) => handle
                .join()
                .map_err(|_| BridgeError::WorkerFailed("stderr reader thread panicked".into()))?
                .unwrap_or_else(|_| (Vec::new(), false)),
            None => (Vec::new(), false),
        };

        if stdout_exceeded {
            return Err(BridgeError::InvalidResponse(format!(
                "python cognition worker stdout exceeded maximum allowed size ({MAX_COGNITION_IPC_RESPONSE_BYTES} bytes)"
            )));
        }

        if !status.success() {
            let mut stderr_text = String::from_utf8_lossy(&stderr_buf).trim().to_string();
            if stderr_exceeded {
                if !stderr_text.is_empty() {
                    stderr_text.push(' ');
                }
                stderr_text.push_str(&format!("[truncated at {MAX_WORKER_STDERR_BYTES} bytes]"));
            }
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
        self.propose_with_lesion(intent, telemetry, None)
    }

    /// Variant of [`Self::propose`] that requests an explicit read-only ACAL lesion
    /// mode inside the isolated Python worker and validates returned ACAL telemetry
    /// in fail-closed mode.
    pub fn propose_with_lesion(
        &self,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        acal_lesion: Option<AcalLesionMode>,
    ) -> Result<(CognitiveProposal, WorkerExecutionRecord), BridgeError> {
        let effective_lesion = match acal_lesion {
            Some(AcalLesionMode::None) | None => None,
            other => other,
        };
        let request = WorkerRequest {
            backend: self.config.cognition_backend.as_str(),
            telemetry,
            external_goal: telemetry.external_goal.as_deref(),
            acal_lesion: effective_lesion,
        };
        let payload = serde_json::to_vec(&request)
            .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;
        let stdout_buf = match self.config.sidecar_socket.as_deref() {
            Some(socket_path) => self.invoke_sidecar_unix(socket_path, &payload)?,
            None => self.invoke_worker(&payload)?,
        };

        let parsed = decode_strict_worker_response(&stdout_buf)?;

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

        if let Some(ref acal) = parsed.acal_telemetry {
            acal.validate()?;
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
            parsed.acal_telemetry,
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

        let parsed: SnapshotWorkerResponse = decode_strict_f01_json_slice(&stdout_buf)?;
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

        let parsed: RestoreWorkerResponse = decode_strict_f01_json_slice(&stdout_buf)?;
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
        self.propose_or_fallback_with_lesion(intent, telemetry, None)
    }

    /// Variant of [`Self::propose_or_fallback`] that propagates [`AcalSchemaError`]
    /// fail-closed instead of masking malformed or unattested ACAL IPC telemetry behind
    /// a deterministic fallback.
    pub fn propose_or_fallback_checked(
        &self,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        acal_lesion: Option<AcalLesionMode>,
    ) -> Result<(CognitiveProposal, WorkerExecutionRecord), AcalSchemaError> {
        match self.propose_with_lesion(intent, telemetry, acal_lesion) {
            Ok(result) => Ok(result),
            Err(BridgeError::AcalSchema(err)) => Err(err),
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
                    None,
                );
                let record = build_record(intent, &proposal);
                Ok((proposal, record))
            }
        }
    }

    /// Variant of [`Self::propose_or_fallback`] forwarding an explicit read-only ACAL
    /// lesion mode to the isolated Python worker.
    pub fn propose_or_fallback_with_lesion(
        &self,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
        acal_lesion: Option<AcalLesionMode>,
    ) -> (CognitiveProposal, WorkerExecutionRecord) {
        match self.propose_with_lesion(intent, telemetry, acal_lesion) {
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
                    None,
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
    acal_telemetry: Option<AcalTelemetryIpc>,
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
        acal_telemetry,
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
        formal_invariant_proof: None,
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
            scenario_id: None,
            scenario_metadata: None,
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
            scenario_id: None,
            scenario_metadata: None,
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

    #[test]
    fn bridge_executes_rsi_jax_backend_without_env_leak_and_falls_back_on_timeout() {
        let rsi_dir = std::env::var_os("ARKHE_RSI_JAX_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/app/arkhe/arkhe-rsi-jax"));
        if !rsi_dir.is_dir() {
            // Skip only when sibling arkhe-rsi-jax checkout is absent in standalone CI.
            return;
        }

        let mut metadata = BTreeMap::new();
        metadata.insert("baseline_ref".to_string(), Value::String("a".repeat(64)));
        metadata.insert("candidate_ref".to_string(), Value::String("b".repeat(64)));
        let telemetry = TelemetryInput {
            cpu_usage: 42.0,
            network_latency: 30.0,
            active_connections: 180.0,
            memory_usage: 50.0,
            external_goal: Some("OPTIMIZE_STABILITY".to_string()),
            scenario_id: Some("rsi-ipc-test-1".to_string()),
            scenario_metadata: Some(metadata),
        };

        let cfg = BridgeConfig {
            cognition_backend: CognitionBackend::RsiJax,
            rsi_jax_dir: Some(rsi_dir.clone()),
            ..BridgeConfig::default()
        };
        let bridge = PythonCognitionBridge::new(cfg);
        let intent = sample_intent();

        let (proposal, record) = bridge
            .propose(&intent, &telemetry)
            .expect("rsi_jax cognition worker should succeed");
        assert!(!proposal.fallback_used);
        assert_eq!(proposal.anchor, "NOMINAL_ACTIVE");
        assert_eq!(proposal.action, "RSI_WORLD_MODEL_PROPOSE");
        assert_eq!(proposal.goal, "OPTIMIZE_STABILITY");
        assert_eq!(record.input_digest, intent.digest());
        assert_eq!(record.output_digest, proposal.proposal_digest);
        for forbidden in [
            "DATABASE_URL",
            "ARKHE_SIGNING_KEY",
            "HOME",
            "USER",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(
                !proposal.env_keys_seen.iter().any(|k| k == forbidden),
                "host env var {forbidden} leaked into rsi_jax Python worker"
            );
        }

        // Timeout under RsiJax backend must trigger deterministic fallback.
        let timeout_cfg = BridgeConfig {
            cognition_backend: CognitionBackend::RsiJax,
            rsi_jax_dir: Some(rsi_dir),
            wall_timeout: Duration::from_millis(25),
            worker_module: "http.server".to_string(),
            ..BridgeConfig::default()
        };
        let timeout_bridge = PythonCognitionBridge::new(timeout_cfg);
        let (fallback, fallback_rec) = timeout_bridge.propose_or_fallback(&intent, &telemetry);
        assert!(fallback.fallback_used);
        assert_eq!(fallback.action, "MAINTAIN_STEADY_STATE");
        assert_eq!(fallback_rec.input_digest, intent.digest());
    }

    #[test]
    fn strict_f01_ipc_decode_rejects_duplicate_keys_nfc_collision_and_unknown_fields() {
        // 1. WorkerResponse: chave duplicada e campo extra desconhecido
        let dup_worker = br#"{"anchor":"NOMINAL_ACTIVE","action":"MAINTAIN_STEADY_STATE","action":"HALT","saturation":0.2,"goal":"VIABILITY","prediction_error":0.1,"horizon":2}"#;
        assert!(
            decode_strict_worker_response(dup_worker).is_err(),
            "WorkerResponse com chave duplicada deve falhar fechado"
        );

        let extra_worker = br#"{"anchor":"NOMINAL_ACTIVE","action":"MAINTAIN_STEADY_STATE","saturation":0.2,"goal":"VIABILITY","prediction_error":0.1,"horizon":2,"rogue_field":123}"#;
        assert!(
            decode_strict_worker_response(extra_worker).is_err(),
            "WorkerResponse com campo extra desconhecido deve falhar fechado"
        );

        // 2. WorkerResponse com campo extra dentro de acal_telemetry (contorno de #[serde(flatten)])
        let worker_extra_acal = br#"{"anchor":"NOMINAL_ACTIVE","action":"MAINTAIN_STEADY_STATE","saturation":0.2,"goal":"VIABILITY","prediction_error":0.1,"horizon":2,"acal_telemetry":{"schema_version":"acal-ipc/v2","provenance":"in_memory_simulation","tau_status":"DERIVADO","modeling_scope":"ProcessDynamics","observation":{"step_index":1,"competing_signals":[{"signal_id":"s1","label":"l1","salience_bps":5000,"noise_level":0.1}],"attended_focus_id":"s1","actual_focus_share_bps":7000,"actual_competition_bps":2000,"actual_transition":"Acquire","first_order_task_succeeded":true},"self_report":{"modeling_scope":"ProcessDynamics","reported_focus_id":"s1","reported_focus_share_bps":7000,"reported_competition_bps":2000,"reported_transition":"Acquire","process_confidence_bps":7500,"schema_active":true,"process_model_active":true,"reported_dwell_steps":1},"broadcast_event":{"broadcast_id":"b1","source_module":"m1","salience_bps":5000,"noise_level":0.1,"effective_noise":0.1,"calibrated_confidence_bps":7500,"broadcast_active":true,"metacognition_active":true},"focus_dwell_steps":1,"focus_transitions_tracked":1,"injected_acal_key":true}}"#;
        assert!(
            decode_strict_worker_response(worker_extra_acal).is_err(),
            "WorkerResponse com campo desconhecido em acal_telemetry deve falhar fechado"
        );

        // 3. SnapshotWorkerResponse: chave duplicada, colisão NFC e campo extra desconhecido
        let dup_snap = br#"{"layer_names":["a"],"layer_states":{"a":1,"a":2}}"#;
        assert!(
            decode_strict_f01_json_slice::<SnapshotWorkerResponse>(dup_snap).is_err(),
            "SnapshotWorkerResponse com chave duplicada aninhada deve falhar fechado"
        );

        let nfc_snap = br#"{"layer_names":["a"],"layer_states":{"caf\u00e9":1,"cafe\u0301":2}}"#;
        assert!(
            decode_strict_f01_json_slice::<SnapshotWorkerResponse>(nfc_snap).is_err(),
            "SnapshotWorkerResponse com colisão NFC deve falhar fechado"
        );

        let extra_snap = br#"{"layer_names":["a"],"layer_states":{"a":1},"unknown_snap_key":true}"#;
        assert!(
            decode_strict_f01_json_slice::<SnapshotWorkerResponse>(extra_snap).is_err(),
            "SnapshotWorkerResponse com campo extra desconhecido deve falhar fechado"
        );

        // 4. RestoreWorkerResponse: chave duplicada e campo extra desconhecido
        let dup_restore = br#"{"checkpoint_handle":"chk:1","checkpoint_handle":"chk:2","restored_layer_names":["a"],"post_restore_layer_states":{"a":1}}"#;
        assert!(
            decode_strict_f01_json_slice::<RestoreWorkerResponse>(dup_restore).is_err(),
            "RestoreWorkerResponse com chave duplicada deve falhar fechado"
        );

        let extra_restore = br#"{"checkpoint_handle":"chk:1","restored_layer_names":["a"],"post_restore_layer_states":{"a":1},"unexpected":true}"#;
        assert!(
            decode_strict_f01_json_slice::<RestoreWorkerResponse>(extra_restore).is_err(),
            "RestoreWorkerResponse com campo extra desconhecido deve falhar fechado"
        );

        // 5. TelemetryInput e CheckpointHandleToken com campo extra desconhecido
        let extra_telemetry = br#"{"cpu_usage":10.0,"network_latency":5.0,"active_connections":1.0,"memory_usage":20.0,"rogue":1}"#;
        assert!(
            decode_strict_f01_json_slice::<TelemetryInput>(extra_telemetry).is_err(),
            "TelemetryInput com campo extra desconhecido deve falhar fechado"
        );

        let extra_token = format!(
            "{{\"checkpoint_id\":\"cp1\",\"handle_token\":\"chk:abc\",\"live_state_digest\":{},\"layer_names\":[],\"extra\":true}}",
            serde_json::to_string(&Digest32::ZERO).expect("serializar Digest32")
        );
        assert!(
            decode_strict_f01_json_slice::<CheckpointHandleToken>(extra_token.as_bytes()).is_err(),
            "CheckpointHandleToken com campo extra desconhecido deve falhar fechado"
        );
    }

    #[test]
    fn sidecar_and_worker_reject_oversized_responses_fail_closed() {
        struct TempCleanup(PathBuf);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                let _ = if self.0.is_dir() {
                    std::fs::remove_dir_all(&self.0)
                } else {
                    std::fs::remove_file(&self.0)
                };
            }
        }

        let intent = sample_intent();
        let telemetry = nominal_telemetry();
        let valid_json_prefix = r#"{"anchor":"NOMINAL_ACTIVE","action":"MAINTAIN_STEADY_STATE","saturation":0.2,"goal":"VIABILITY","prediction_error":0.1,"horizon":2}"#;
        let oversized_len = MAX_COGNITION_IPC_RESPONSE_BYTES + 4096;

        // 1. Sidecar UnixListener emitindo > MAX_COGNITION_IPC_RESPONSE_BYTES sem '\n'.
        #[cfg(unix)]
        {
            use std::os::unix::net::UnixListener;

            let socket_path = std::env::temp_dir().join(format!(
                "arkhe-cognition-bridge-oversized-{}-{:?}.sock",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_file(&socket_path);
            let _sock_cleanup = TempCleanup(socket_path.clone());

            let listener = UnixListener::bind(&socket_path).expect("bind local UnixListener");
            let prefix_bytes = valid_json_prefix.as_bytes().to_vec();
            let server_handle = std::thread::spawn(move || {
                let chunk = vec![b' '; 8192];
                for _ in 0..2 {
                    let (mut stream, _) = listener.accept().expect("accept sidecar client");
                    let mut req_reader = BufReader::new(&stream);
                    let mut req_line = String::new();
                    let _ = req_reader.read_line(&mut req_line);

                    if stream.write_all(&prefix_bytes).is_err() {
                        continue;
                    }
                    let mut remaining = oversized_len.saturating_sub(prefix_bytes.len());
                    while remaining > 0 {
                        let to_write = remaining.min(chunk.len());
                        if stream.write_all(&chunk[..to_write]).is_err() {
                            break;
                        }
                        remaining -= to_write;
                    }
                    let _ = stream.flush();
                }
            });

            let sidecar_cfg = BridgeConfig {
                sidecar_socket: Some(socket_path),
                wall_timeout: Duration::from_secs(5),
                circuit_breaker: CircuitBreakerConfig {
                    failure_threshold: 2,
                    open_cooldown: Duration::from_secs(30),
                },
                ..BridgeConfig::default()
            };
            let sidecar_bridge = PythonCognitionBridge::new(sidecar_cfg);

            let err = sidecar_bridge.propose(&intent, &telemetry).expect_err(
                "sidecar response above MAX_COGNITION_IPC_RESPONSE_BYTES must fail closed",
            );
            assert!(
                matches!(err, BridgeError::InvalidResponse(_)),
                "expected BridgeError::InvalidResponse from oversized sidecar, got: {err:?}"
            );
            assert_eq!(sidecar_bridge.consecutive_failures(), 1);

            let (fallback, record) = sidecar_bridge.propose_or_fallback(&intent, &telemetry);
            assert!(
                fallback.fallback_used,
                "propose_or_fallback must fall back deterministically on oversized sidecar response"
            );
            assert_eq!(fallback.action, "MAINTAIN_STEADY_STATE");
            assert_eq!(record.input_digest, intent.digest());
            assert!(
                sidecar_bridge.circuit_is_open(),
                "circuit breaker must open after consecutive oversized sidecar failures"
            );

            server_handle
                .join()
                .expect("sidecar server thread should finish cleanly");
        }

        // 2. Worker Python emitindo > MAX_COGNITION_IPC_RESPONSE_BYTES em stdout e
        //    > MAX_WORKER_STDERR_BYTES em stderr.
        let temp_runtime = std::env::temp_dir().join(format!(
            "arkhe-cognition-bridge-worker-oversized-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&temp_runtime);
        std::fs::create_dir_all(&temp_runtime).expect("create temp worker runtime dir");
        let _dir_cleanup = TempCleanup(temp_runtime.clone());

        let stdout_worker_src = [
            "import sys".to_string(),
            format!("prefix = {valid_json_prefix:?}.encode('utf-8')"),
            "chunk = b' ' * 8192".to_string(),
            format!("remaining = {oversized_len} - len(prefix)"),
            "try:".to_string(),
            "    sys.stdout.buffer.write(prefix)".to_string(),
            "    while remaining > 0:".to_string(),
            "        n = min(remaining, len(chunk))".to_string(),
            "        sys.stdout.buffer.write(chunk[:n])".to_string(),
            "        remaining -= n".to_string(),
            "    sys.stdout.buffer.flush()".to_string(),
            "except BrokenPipeError:".to_string(),
            "    pass".to_string(),
        ]
        .join("\n");
        std::fs::write(
            temp_runtime.join("oversized_stdout_worker.py"),
            stdout_worker_src,
        )
        .expect("write oversized_stdout_worker.py");

        let worker_cfg = BridgeConfig {
            runtime_dir: temp_runtime.clone(),
            worker_module: "oversized_stdout_worker".to_string(),
            wall_timeout: Duration::from_secs(5),
            sidecar_socket: None,
            ..BridgeConfig::default()
        };
        let worker_bridge = PythonCognitionBridge::new(worker_cfg);

        let err = worker_bridge
            .propose(&intent, &telemetry)
            .expect_err("worker stdout above MAX_COGNITION_IPC_RESPONSE_BYTES must fail closed");
        assert!(
            matches!(err, BridgeError::InvalidResponse(_)),
            "expected BridgeError::InvalidResponse from oversized worker stdout, got: {err:?}"
        );

        let (fallback, record) = worker_bridge.propose_or_fallback(&intent, &telemetry);
        assert!(
            fallback.fallback_used,
            "propose_or_fallback must fall back deterministically on oversized worker stdout"
        );
        assert_eq!(fallback.action, "MAINTAIN_STEADY_STATE");
        assert_eq!(record.input_digest, intent.digest());

        let stderr_oversized_len = MAX_WORKER_STDERR_BYTES + 4096;
        let stderr_worker_src = [
            "import sys".to_string(),
            "chunk = b'E' * 4096".to_string(),
            format!("remaining = {stderr_oversized_len}"),
            "try:".to_string(),
            "    while remaining > 0:".to_string(),
            "        n = min(remaining, len(chunk))".to_string(),
            "        sys.stderr.buffer.write(chunk[:n])".to_string(),
            "        remaining -= n".to_string(),
            "    sys.stderr.buffer.flush()".to_string(),
            "except BrokenPipeError:".to_string(),
            "    pass".to_string(),
            "sys.exit(1)".to_string(),
        ]
        .join("\n");
        std::fs::write(
            temp_runtime.join("oversized_stderr_worker.py"),
            stderr_worker_src,
        )
        .expect("write oversized_stderr_worker.py");

        let stderr_cfg = BridgeConfig {
            runtime_dir: temp_runtime,
            worker_module: "oversized_stderr_worker".to_string(),
            wall_timeout: Duration::from_secs(5),
            sidecar_socket: None,
            ..BridgeConfig::default()
        };
        let stderr_bridge = PythonCognitionBridge::new(stderr_cfg);

        let stderr_err = stderr_bridge
            .propose(&intent, &telemetry)
            .expect_err("worker exiting non-zero with oversized stderr must fail");
        match stderr_err {
            BridgeError::WorkerFailed(msg) => {
                assert!(
                    msg.contains("truncated"),
                    "oversized stderr error must include explicit truncation marker, got: {msg}"
                );
                assert!(
                    msg.len() <= MAX_WORKER_STDERR_BYTES + 256,
                    "oversized stderr error must stay bounded, got len={}",
                    msg.len()
                );
            }
            other => {
                panic!("expected BridgeError::WorkerFailed with truncated stderr, got: {other:?}")
            }
        }
    }
}
