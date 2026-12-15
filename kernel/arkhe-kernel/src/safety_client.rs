//! Fail-closed Unix IPC client for `arkhe-safety-daemon` (`CG-1`, `CG-5`).
//!
//! Extends the `SO_PEERCRED` Unix domain socket channel with:
//! - Live watchdog and E-stop state queries (`fetch_status`).
//! - Pre-dispatch deterministic clamp checks (`check_pre_dispatch_clamp`).
//! - Post-execution Ed25519 + BLAKE3 signed receipt verification (`verify_signed_receipt`).

use crate::{kill_switch_model::EStopState, CapabilityChecker, UnixSocketCapabilityChecker};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical domain separator for BLAKE3 digests of [`SignedSafetyReceipt`].
pub const SAFETY_RECEIPT_DOMAIN: &[u8] = b"ARKHE:SAFETY:RECEIPT:v1\0";

/// Errors returned by [`SafetyPlaneClient`] operations (always fail-closed).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SafetyClientError {
    #[error("safety daemon socket is not configured")]
    Unconfigured,
    #[error("safety daemon IPC unsupported on this platform")]
    UnsupportedPlatform,
    #[error("safety daemon IPC transport failed: {0}")]
    Transport(String),
    #[error("safety daemon IPC timed out")]
    Timeout,
    #[error("safety daemon returned invalid IPC payload: {0}")]
    InvalidResponse(String),
    #[error("safety receipt verifying key is not configured")]
    VerifierUnavailable,
    #[error("safety receipt digest mismatch")]
    ReceiptDigestMismatch,
    #[error("safety receipt signature invalid: {0}")]
    InvalidSignature(String),
    #[error("safety plane rejected actuation: {0}")]
    Rejected(String),
}

fn default_true() -> bool {
    true
}

/// Live status snapshot returned by `arkhe-safety-daemon`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafetyPlaneStatus {
    pub ok: bool,
    pub code: String,
    pub safety_state: EStopState,
    pub watchdog_level: String,
    #[serde(default)]
    pub watchdog_stage: Option<String>,
    #[serde(default)]
    pub hardware_estop_active: bool,
    #[serde(default)]
    pub sto_latched: bool,
    #[serde(default)]
    pub quick_stop_latched: bool,
    #[serde(default)]
    pub audit_events: usize,
    #[serde(default = "default_true")]
    pub external_heartbeat_fresh: bool,
    #[serde(default)]
    pub external_heartbeat_ttl_remaining_secs: Option<u64>,
}

impl SafetyPlaneStatus {
    /// Returns `true` iff the safety plane is healthy, in `Nominal` state, with no
    /// hardware E-stop, no STO latch, fresh external heartbeat, and a healthy/nominal watchdog.
    pub fn is_nominal_for_actuation(&self) -> bool {
        let stage_nominal = match self.watchdog_stage.as_deref() {
            Some(stage) => stage == "NOMINAL",
            None => true,
        };
        self.ok
            && self.safety_state == EStopState::Nominal
            && self.watchdog_level == "HEALTHY"
            && stage_nominal
            && !self.hardware_estop_active
            && !self.sto_latched
            && self.external_heartbeat_fresh
    }
}

/// Pre-dispatch actuator command submitted to `arkhe-safety-daemon` for deterministic clamping
/// and cryptographic token verification (`CG-1`, `CG-2`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreDispatchActuatorCommand {
    pub joint_id: String,
    pub torque_nm: f64,
    pub velocity_rad_s: f64,
    pub position_rad: f64,
    pub payload_nonce: u64,
    pub auth_token_hex: Option<String>,
}

/// Ed25519-signed, BLAKE3-bound receipt emitted by `arkhe-safety-daemon` for pre-dispatch
/// clamp checks and post-execution verification (`CG-1`, `CG-5`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignedSafetyReceipt {
    pub phase: String,
    pub monotonic_ns: u64,
    pub joint_id: String,
    pub payload_nonce: u64,
    pub applied_torque_nm: f64,
    pub released_to_wbc: bool,
    pub safety_state: EStopState,
    pub watchdog_stage: String,
    pub hardware_estop_active: bool,
    pub receipt_digest_hex: String,
    pub signature_hex: String,
    pub verifying_key_hex: String,
}

impl SignedSafetyReceipt {
    /// Computes the canonical BLAKE3 digest over all semantic receipt fields.
    pub fn canonical_digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SAFETY_RECEIPT_DOMAIN);
        hasher.update(self.phase.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&self.monotonic_ns.to_le_bytes());
        hasher.update(self.joint_id.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&self.payload_nonce.to_le_bytes());
        hasher.update(&self.applied_torque_nm.to_bits().to_le_bytes());
        hasher.update(&[u8::from(self.released_to_wbc)]);
        let state_tag = match self.safety_state {
            EStopState::Nominal => 0u8,
            EStopState::ActiveStop => 1u8,
            EStopState::StablePosture => 2u8,
            EStopState::DeEnergized => 3u8,
        };
        hasher.update(&[state_tag]);
        hasher.update(self.watchdog_stage.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(&[u8::from(self.hardware_estop_active)]);
        *hasher.finalize().as_bytes()
    }

    /// Verifies both the BLAKE3 canonical digest and the Ed25519 signature against `expected_vk`.
    pub fn verify(&self, expected_vk: &VerifyingKey) -> Result<(), SafetyClientError> {
        let expected_digest = self.canonical_digest();
        let expected_digest_hex = hex::encode(expected_digest);
        if self.receipt_digest_hex != expected_digest_hex {
            return Err(SafetyClientError::ReceiptDigestMismatch);
        }
        let expected_vk_hex = hex::encode(expected_vk.as_bytes());
        if self.verifying_key_hex != expected_vk_hex {
            return Err(SafetyClientError::InvalidSignature(
                "verifying_key_mismatch".into(),
            ));
        }
        let sig_bytes = hex::decode(self.signature_hex.trim())
            .map_err(|_| SafetyClientError::InvalidSignature("invalid_hex".into()))?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| SafetyClientError::InvalidSignature("invalid_length".into()))?;
        let signature = Signature::from_bytes(&sig_arr);
        expected_vk
            .verify(&expected_digest, &signature)
            .map_err(|e| SafetyClientError::InvalidSignature(e.to_string()))
    }
}

/// Result of a pre-dispatch clamp check against `arkhe-safety-daemon`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreDispatchClampResult {
    pub ok: bool,
    pub code: String,
    pub safety_state: EStopState,
    pub watchdog_level: String,
    pub watchdog_stage: Option<String>,
    pub hardware_estop_active: bool,
    pub released_to_wbc: bool,
    pub applied_torque_nm: f64,
    pub pre_token_clamp_applied: bool,
    pub receipt: Option<SignedSafetyReceipt>,
}

/// Async client trait for live `arkhe-safety-daemon` supervision (`CG-1`, `CG-5`).
#[async_trait::async_trait]
pub trait SafetyPlaneClient: CapabilityChecker + Send + Sync {
    /// Fetches live watchdog, E-stop, and hardware E-stop status over `SO_PEERCRED` Unix IPC.
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError>;

    /// Synchronous fail-closed status query over `SO_PEERCRED` Unix IPC for non-async callers.
    fn fetch_status_blocking(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        Err(SafetyClientError::UnsupportedPlatform)
    }

    /// Submits a pre-dispatch actuator command for deterministic clamping and token checks.
    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError>;

    /// Verifies a signed pre-dispatch or post-execution safety receipt fail-closed.
    fn verify_signed_receipt(&self, receipt: &SignedSafetyReceipt)
        -> Result<(), SafetyClientError>;

    /// Executes a fail-closed `pre_dispatch` authorization gate check against `arkhe-safety-daemon`.
    async fn pre_dispatch(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError>;

    /// Records a fail-closed `post_execution` audit receipt in `arkhe-safety-daemon`.
    async fn record_post_execution(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError>;

    /// Synchronous `pre_dispatch` check for non-async authorization paths.
    fn pre_dispatch_blocking(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError>;

    /// Synchronous `post_execution` audit receipt recording for non-async authorization paths.
    fn record_post_execution_blocking(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError>;
}

/// Backwards-compatible alias highlighting the unified `SafetyPlaneClient` role.
pub type UnixSocketSafetyPlaneClient = UnixSocketCapabilityChecker;

#[derive(Serialize)]
struct IpcStatusRequest {
    command: &'static str,
}

#[derive(Serialize)]
struct IpcActuatorRequest<'a> {
    command: &'static str,
    payload: &'a PreDispatchActuatorCommand,
}

#[derive(Serialize)]
struct IpcPreDispatchRequest<'a> {
    command: &'static str,
    intent_digest: &'a str,
    action: &'a str,
    principal: &'a str,
}

#[derive(Serialize)]
struct IpcPostExecutionRequest<'a> {
    command: &'static str,
    intent_digest: &'a str,
    authorization_ref: &'a str,
    outcome: &'a str,
}

#[derive(Deserialize)]
struct IpcReceiptResponseWire {
    ok: bool,
    code: String,
    safety_state: EStopState,
    watchdog_level: String,
    #[serde(default)]
    watchdog_stage: Option<String>,
    #[serde(default)]
    hardware_estop_active: bool,
    #[serde(default)]
    sto_latched: bool,
    #[serde(default = "default_true")]
    external_heartbeat_fresh: bool,
    #[serde(default)]
    receipt: Option<SignedSafetyReceipt>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
struct IpcCommandEvaluationWire {
    pre_token_clamp_applied: bool,
    released_to_wbc: bool,
    applied_torque_nm: f64,
}

#[derive(Deserialize)]
struct IpcActuatorResponseWire {
    ok: bool,
    code: String,
    safety_state: EStopState,
    watchdog_level: String,
    #[serde(default)]
    watchdog_stage: Option<String>,
    #[serde(default)]
    hardware_estop_active: bool,
    #[serde(default)]
    command_evaluation: Option<IpcCommandEvaluationWire>,
    #[serde(default)]
    receipt: Option<SignedSafetyReceipt>,
}

#[async_trait::async_trait]
impl SafetyPlaneClient for UnixSocketCapabilityChecker {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        #[cfg(not(unix))]
        {
            return Err(SafetyClientError::UnsupportedPlatform);
        }

        #[cfg(unix)]
        {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            use tokio::net::UnixStream;

            let socket_path = self.socket_path().ok_or(SafetyClientError::Unconfigured)?;

            let mut payload = serde_json::to_vec(&IpcStatusRequest { command: "status" })
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            payload.push(b'\n');

            let fut = async {
                let mut stream = UnixStream::connect(socket_path)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                stream
                    .write_all(&payload)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let read = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                if read == 0 {
                    return Err(SafetyClientError::InvalidResponse("empty_response".into()));
                }
                serde_json::from_str::<SafetyPlaneStatus>(line.trim())
                    .map_err(|e| SafetyClientError::InvalidResponse(e.to_string()))
            };

            tokio::time::timeout(self.timeout(), fut)
                .await
                .map_err(|_| SafetyClientError::Timeout)?
        }
    }

    fn fetch_status_blocking(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        #[cfg(not(unix))]
        {
            return Err(SafetyClientError::UnsupportedPlatform);
        }

        #[cfg(unix)]
        {
            use std::io::{BufRead, BufReader, ErrorKind, Write};
            use std::os::unix::net::UnixStream;

            let socket_path = self.socket_path().ok_or(SafetyClientError::Unconfigured)?;

            let mut payload = serde_json::to_vec(&IpcStatusRequest { command: "status" })
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            payload.push(b'\n');

            let mut stream = UnixStream::connect(socket_path)
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .set_read_timeout(Some(self.timeout()))
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .set_write_timeout(Some(self.timeout()))
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .write_all(&payload)
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .flush()
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let read = reader.read_line(&mut line).map_err(|e| {
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) {
                    SafetyClientError::Timeout
                } else {
                    SafetyClientError::Transport(e.to_string())
                }
            })?;
            if read == 0 {
                return Err(SafetyClientError::InvalidResponse("empty_response".into()));
            }
            serde_json::from_str::<SafetyPlaneStatus>(line.trim())
                .map_err(|e| SafetyClientError::InvalidResponse(e.to_string()))
        }
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        #[cfg(not(unix))]
        {
            let _ = cmd;
            return Err(SafetyClientError::UnsupportedPlatform);
        }

        #[cfg(unix)]
        {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            use tokio::net::UnixStream;

            let socket_path = self.socket_path().ok_or(SafetyClientError::Unconfigured)?;

            let mut payload = serde_json::to_vec(&IpcActuatorRequest {
                command: "actuator_command",
                payload: cmd,
            })
            .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            payload.push(b'\n');

            let fut = async {
                let mut stream = UnixStream::connect(socket_path)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                stream
                    .write_all(&payload)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let read = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                if read == 0 {
                    return Err(SafetyClientError::InvalidResponse("empty_response".into()));
                }
                serde_json::from_str::<IpcActuatorResponseWire>(line.trim())
                    .map_err(|e| SafetyClientError::InvalidResponse(e.to_string()))
            };

            let wire = tokio::time::timeout(self.timeout(), fut)
                .await
                .map_err(|_| SafetyClientError::Timeout)??;

            let (pre_token_clamp_applied, released_to_wbc, applied_torque_nm) =
                match wire.command_evaluation {
                    Some(eval) => (
                        eval.pre_token_clamp_applied,
                        eval.released_to_wbc,
                        eval.applied_torque_nm,
                    ),
                    None => (false, false, 0.0),
                };

            Ok(PreDispatchClampResult {
                ok: wire.ok,
                code: wire.code,
                safety_state: wire.safety_state,
                watchdog_level: wire.watchdog_level,
                watchdog_stage: wire.watchdog_stage,
                hardware_estop_active: wire.hardware_estop_active,
                released_to_wbc,
                applied_torque_nm,
                pre_token_clamp_applied,
                receipt: wire.receipt,
            })
        }
    }

    fn verify_signed_receipt(
        &self,
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        let vk = self
            .verifying_key()
            .ok_or(SafetyClientError::VerifierUnavailable)?;
        receipt.verify(vk)
    }

    async fn pre_dispatch(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let req = IpcPreDispatchRequest {
            command: "pre_dispatch",
            intent_digest,
            action,
            principal,
        };
        let wire = self.send_receipt_request_async(&req).await?;
        self.validate_pre_dispatch_wire(wire)
    }

    async fn record_post_execution(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let req = IpcPostExecutionRequest {
            command: "post_execution",
            intent_digest,
            authorization_ref,
            outcome,
        };
        let wire = self.send_receipt_request_async(&req).await?;
        self.validate_post_execution_wire(wire)
    }

    fn pre_dispatch_blocking(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let req = IpcPreDispatchRequest {
            command: "pre_dispatch",
            intent_digest,
            action,
            principal,
        };
        let wire = self.send_receipt_request_blocking(&req)?;
        self.validate_pre_dispatch_wire(wire)
    }

    fn record_post_execution_blocking(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let req = IpcPostExecutionRequest {
            command: "post_execution",
            intent_digest,
            authorization_ref,
            outcome,
        };
        let wire = self.send_receipt_request_blocking(&req)?;
        self.validate_post_execution_wire(wire)
    }
}

impl UnixSocketCapabilityChecker {
    async fn send_receipt_request_async<T: Serialize>(
        &self,
        req: &T,
    ) -> Result<IpcReceiptResponseWire, SafetyClientError> {
        #[cfg(not(unix))]
        {
            let _ = req;
            Err(SafetyClientError::UnsupportedPlatform)
        }

        #[cfg(unix)]
        {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            use tokio::net::UnixStream;

            let socket_path = self.socket_path().ok_or(SafetyClientError::Unconfigured)?;
            let mut payload =
                serde_json::to_vec(req).map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            payload.push(b'\n');

            let fut = async {
                let mut stream = UnixStream::connect(socket_path)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                stream
                    .write_all(&payload)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                stream
                    .flush()
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                let read = reader
                    .read_line(&mut line)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                if read == 0 {
                    return Err(SafetyClientError::InvalidResponse("empty_response".into()));
                }
                serde_json::from_str::<IpcReceiptResponseWire>(line.trim())
                    .map_err(|e| SafetyClientError::InvalidResponse(e.to_string()))
            };

            tokio::time::timeout(self.timeout(), fut)
                .await
                .map_err(|_| SafetyClientError::Timeout)?
        }
    }

    fn send_receipt_request_blocking<T: Serialize>(
        &self,
        req: &T,
    ) -> Result<IpcReceiptResponseWire, SafetyClientError> {
        #[cfg(not(unix))]
        {
            let _ = req;
            Err(SafetyClientError::UnsupportedPlatform)
        }

        #[cfg(unix)]
        {
            use std::io::{BufRead, BufReader, Write};
            use std::os::unix::net::UnixStream;

            let socket_path = self.socket_path().ok_or(SafetyClientError::Unconfigured)?;
            let mut payload =
                serde_json::to_vec(req).map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            payload.push(b'\n');

            let mut stream = UnixStream::connect(socket_path)
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .set_read_timeout(Some(self.timeout()))
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .set_write_timeout(Some(self.timeout()))
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .write_all(&payload)
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
            stream
                .flush()
                .map_err(|e| SafetyClientError::Transport(e.to_string()))?;

            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            let read = reader.read_line(&mut line).map_err(|e| {
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut
                {
                    SafetyClientError::Timeout
                } else {
                    SafetyClientError::Transport(e.to_string())
                }
            })?;
            if read == 0 {
                return Err(SafetyClientError::InvalidResponse("empty_response".into()));
            }
            serde_json::from_str::<IpcReceiptResponseWire>(line.trim())
                .map_err(|e| SafetyClientError::InvalidResponse(e.to_string()))
        }
    }

    fn validate_pre_dispatch_wire(
        &self,
        wire: IpcReceiptResponseWire,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let stage_nominal = match wire.watchdog_stage.as_deref() {
            Some(stage) => stage == "NOMINAL",
            None => true,
        };
        if !wire.ok
            || wire.safety_state != EStopState::Nominal
            || wire.watchdog_level != "HEALTHY"
            || !stage_nominal
            || wire.hardware_estop_active
            || wire.sto_latched
            || !wire.external_heartbeat_fresh
        {
            let detail = wire.error.unwrap_or_else(|| {
                format!(
                    "code={}, state={:?}, watchdog={}, stage={:?}, hw_estop={}, sto={}, heartbeat_fresh={}",
                    wire.code,
                    wire.safety_state,
                    wire.watchdog_level,
                    wire.watchdog_stage,
                    wire.hardware_estop_active,
                    wire.sto_latched,
                    wire.external_heartbeat_fresh
                )
            });
            return Err(SafetyClientError::Rejected(detail));
        }
        let receipt = wire.receipt.ok_or_else(|| {
            SafetyClientError::InvalidResponse("missing_pre_dispatch_receipt".into())
        })?;
        let vk = arkhe_safety_transport::require_verifying_key(self.verifying_key())
            .map_err(|_| SafetyClientError::VerifierUnavailable)?;
        receipt.verify(vk)?;
        Ok(receipt)
    }

    fn validate_post_execution_wire(
        &self,
        wire: IpcReceiptResponseWire,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        if !wire.ok {
            let detail = wire
                .error
                .unwrap_or_else(|| format!("code={}, state={:?}", wire.code, wire.safety_state));
            return Err(SafetyClientError::Rejected(detail));
        }
        let receipt = wire.receipt.ok_or_else(|| {
            SafetyClientError::InvalidResponse("missing_post_execution_receipt".into())
        })?;
        let vk = arkhe_safety_transport::require_verifying_key(self.verifying_key())
            .map_err(|_| SafetyClientError::VerifierUnavailable)?;
        receipt.verify(vk)?;
        Ok(receipt)
    }
}

#[cfg(test)]
pub(crate) struct NominalTestSafetyPlaneClient {
    signing_key: ed25519_dalek::SigningKey,
}

#[cfg(test)]
impl NominalTestSafetyPlaneClient {
    pub(crate) fn new() -> Self {
        Self {
            signing_key: ed25519_dalek::SigningKey::from_bytes(&[0x71u8; 32]),
        }
    }

    fn sign_receipt(&self, phase: &str, joint_id: &str) -> SignedSafetyReceipt {
        use ed25519_dalek::Signer;
        let mut receipt = SignedSafetyReceipt {
            phase: phase.to_string(),
            monotonic_ns: 1_000_000,
            joint_id: joint_id.to_string(),
            payload_nonce: 1,
            applied_torque_nm: 0.0,
            released_to_wbc: true,
            safety_state: EStopState::Nominal,
            watchdog_stage: "NOMINAL".into(),
            hardware_estop_active: false,
            receipt_digest_hex: String::new(),
            signature_hex: String::new(),
            verifying_key_hex: hex::encode(self.signing_key.verifying_key().as_bytes()),
        };
        let digest = receipt.canonical_digest();
        let sig = self.signing_key.sign(&digest);
        receipt.receipt_digest_hex = hex::encode(digest);
        receipt.signature_hex = hex::encode(sig.to_bytes());
        receipt
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl CapabilityChecker for NominalTestSafetyPlaneClient {
    async fn check_capability(
        &self,
        _principal: &str,
        action: &str,
        _scope: &str,
        _now: u64,
    ) -> arkhe_gate::Decision {
        arkhe_gate::Decision::Allow {
            action: action.to_string(),
        }
    }
}

#[cfg(test)]
#[async_trait::async_trait]
impl SafetyPlaneClient for NominalTestSafetyPlaneClient {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        Ok(SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_events: 1,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
        })
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        let receipt = self.sign_receipt("pre_dispatch_clamp", &cmd.joint_id);
        self.verify_signed_receipt(&receipt)?;
        Ok(PreDispatchClampResult {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            released_to_wbc: true,
            applied_torque_nm: cmd.torque_nm,
            pre_token_clamp_applied: true,
            receipt: Some(receipt),
        })
    }

    fn verify_signed_receipt(
        &self,
        receipt: &SignedSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        receipt.verify(&self.signing_key.verifying_key())
    }

    async fn pre_dispatch(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let receipt = self.sign_receipt("pre_dispatch", action);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    async fn record_post_execution(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let receipt = self.sign_receipt("post_execution", outcome);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    fn pre_dispatch_blocking(
        &self,
        _intent_digest: &str,
        action: &str,
        _principal: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let receipt = self.sign_receipt("pre_dispatch", action);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }

    fn record_post_execution_blocking(
        &self,
        _intent_digest: &str,
        _authorization_ref: &str,
        outcome: &str,
    ) -> Result<SignedSafetyReceipt, SafetyClientError> {
        let receipt = self.sign_receipt("post_execution", outcome);
        self.verify_signed_receipt(&receipt)?;
        Ok(receipt)
    }
}
