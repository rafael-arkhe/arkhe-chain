//! Bounded, isolated Rust-Python IPC bridge behind `arkhe-cognition-sdk`.
//!
//! Spawns a short-lived Python worker with a cleared environment (no host
//! credentials, signing keys, or database URLs), enforces strict wall-clock
//! and CPU timeouts, and emits a `WorkerExecutionRecord` that carries zero
//! authorization authority until validated by `ContainmentGate`.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use arkhe_cognition_sdk::{work::WorkIntent, worker::WorkerExecutionRecord, Digest32};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wait_timeout::ChildExt;

/// Default wall-clock timeout for a single Python cognitive proposal call.
pub const DEFAULT_WALL_TIMEOUT: Duration = Duration::from_secs(5);
/// Default Unix `RLIMIT_CPU` bound in seconds for the Python worker.
pub const DEFAULT_CPU_LIMIT_SECS: u64 = 2;

/// Configuration for the isolated Python cognition IPC worker.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Path or executable name of the Python 3 interpreter.
    pub python_bin: PathBuf,
    /// Directory containing the `arkhe_runtime` Python package (`cognition/arkhe-runtime`).
    pub runtime_dir: PathBuf,
    /// Maximum wall-clock time before killing the worker process.
    pub wall_timeout: Duration,
    /// Maximum CPU seconds enforced inside the worker (`RLIMIT_CPU`).
    pub cpu_limit_secs: u64,
    /// Worker module invoked via `python -s -m <module>`.
    pub worker_module: String,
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
        Self {
            python_bin,
            runtime_dir,
            wall_timeout: DEFAULT_WALL_TIMEOUT,
            cpu_limit_secs: DEFAULT_CPU_LIMIT_SECS,
            worker_module: "arkhe_runtime.bridge_worker".to_string(),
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
    telemetry: &'a TelemetryInput,
    external_goal: Option<&'a str>,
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
}

/// Bounded IPC adapter executing `arkhe_runtime` in an isolated subprocess.
#[derive(Debug, Clone)]
pub struct PythonCognitionBridge {
    config: BridgeConfig,
}

impl PythonCognitionBridge {
    pub fn new(config: BridgeConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &BridgeConfig {
        &self.config
    }

    /// Invokes the isolated Python worker and returns a `CognitiveProposal` plus
    /// an unprivileged `WorkerExecutionRecord` bound to `intent.digest()`.
    pub fn propose(
        &self,
        intent: &WorkIntent,
        telemetry: &TelemetryInput,
    ) -> Result<(CognitiveProposal, WorkerExecutionRecord), BridgeError> {
        let request = WorkerRequest {
            telemetry,
            external_goal: telemetry.external_goal.as_deref(),
        };
        let payload = serde_json::to_vec(&request)
            .map_err(|err| BridgeError::InvalidResponse(err.to_string()))?;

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
            if let Err(err) = stdin.write_all(&payload) {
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
}
