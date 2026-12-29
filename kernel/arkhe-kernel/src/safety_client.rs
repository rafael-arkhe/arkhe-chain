//! Fail-closed canonical Unix IPC client for `arkhe-safety-daemon` (`CG-1`, `CG-5`).
//!
//! Single canonical client backed by `arkhe-safety-protocol` over `SO_PEERCRED` Unix domain
//! sockets:
//! - Live watchdog, on-chain heartbeat TTL, and E-stop state queries (`fetch_status`).
//! - Pre-dispatch intent authorization and signed receipt verification (`pre_dispatch`).
//! - Post-execution signed audit recording (`record_post_execution`).
//! - Pre-dispatch deterministic actuator clamp checks (`check_pre_dispatch_clamp`).
//! - Ed25519 + BLAKE3 hash-chained [`CanonicalSafetyReceipt`] verification (`verify_signed_receipt`).

use crate::{kill_switch_model::EStopState, CapabilityChecker, UnixSocketCapabilityChecker};
#[cfg(unix)]
use arkhe_safety_protocol::{decode_json_line, encode_json_line};
use arkhe_safety_protocol::{
    ActuatorCommandPayload, CanonicalSafetyCommand, CanonicalSafetyReceipt,
    CanonicalSafetyResponse, SafetyEStopState, SafetyWatchdogLevel,
    CANONICAL_SAFETY_RECEIPT_DOMAIN,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical domain separator for BLAKE3 digests of [`CanonicalSafetyReceipt`].
pub const SAFETY_RECEIPT_DOMAIN: &[u8] = CANONICAL_SAFETY_RECEIPT_DOMAIN;

/// Limite máximo de bytes por resposta IPC delimitada por `\n` em [`UnixSocketCapabilityChecker`].
pub const MAX_SAFETY_IPC_RESPONSE_BYTES: usize = 64 * 1024;

/// Lê uma linha JSON IPC de forma assíncrona com limite estrito de `max_bytes` bytes (fail-closed).
///
/// Consome no máximo `max_bytes + 1` bytes do leitor e exige `bytes_read > 0`,
/// `bytes_read <= max_bytes` e terminador `'\n'`.
#[cfg(unix)]
pub(crate) async fn read_bounded_ipc_line_async<R>(
    reader: R,
    max_bytes: usize,
) -> Result<String, SafetyClientError>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};

    let mut limited = BufReader::new(reader.take(max_bytes.saturating_add(1) as u64));
    let mut line = String::new();
    let bytes_read = limited.read_line(&mut line).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidData {
            SafetyClientError::InvalidResponse(e.to_string())
        } else {
            SafetyClientError::Transport(e.to_string())
        }
    })?;
    if bytes_read == 0 {
        return Err(SafetyClientError::InvalidResponse("empty_response".into()));
    }
    if bytes_read > max_bytes || !line.ends_with('\n') {
        return Err(SafetyClientError::InvalidResponse(format!(
            "resposta IPC excede o limite de {max_bytes} bytes ou não possui delimitador '\\n'"
        )));
    }
    Ok(line)
}

/// Lê uma linha JSON IPC de forma síncrona com limite estrito de `max_bytes` bytes (fail-closed).
///
/// Consome no máximo `max_bytes + 1` bytes do leitor e exige `bytes_read > 0`,
/// `bytes_read <= max_bytes` e terminador `'\n'`.
#[cfg(unix)]
pub(crate) fn read_bounded_ipc_line_sync<R>(
    reader: R,
    max_bytes: usize,
) -> Result<String, SafetyClientError>
where
    R: std::io::Read,
{
    use std::io::{BufRead, BufReader};

    let mut limited = BufReader::new(reader.take(max_bytes.saturating_add(1) as u64));
    let mut line = String::new();
    let bytes_read = limited.read_line(&mut line).map_err(|e| {
        if matches!(
            e.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ) {
            SafetyClientError::Timeout
        } else if e.kind() == std::io::ErrorKind::InvalidData {
            SafetyClientError::InvalidResponse(e.to_string())
        } else {
            SafetyClientError::Transport(e.to_string())
        }
    })?;
    if bytes_read == 0 {
        return Err(SafetyClientError::InvalidResponse("empty_response".into()));
    }
    if bytes_read > max_bytes || !line.ends_with('\n') {
        return Err(SafetyClientError::InvalidResponse(format!(
            "resposta IPC excede o limite de {max_bytes} bytes ou não possui delimitador '\\n'"
        )));
    }
    Ok(line)
}

/// Backwards-compatible alias for the canonical Ed25519 + BLAKE3 hash-chained receipt.
pub type SignedSafetyReceipt = CanonicalSafetyReceipt;

/// Converts kernel [`EStopState`] to protocol [`SafetyEStopState`].
pub const fn to_protocol_estop_state(state: EStopState) -> SafetyEStopState {
    match state {
        EStopState::Nominal => SafetyEStopState::Nominal,
        EStopState::ActiveStop => SafetyEStopState::ActiveStop,
        EStopState::StablePosture => SafetyEStopState::StablePosture,
        EStopState::DeEnergized => SafetyEStopState::DeEnergized,
    }
}

/// Converts protocol [`SafetyEStopState`] to kernel [`EStopState`].
pub const fn from_protocol_estop_state(state: SafetyEStopState) -> EStopState {
    match state {
        SafetyEStopState::Nominal => EStopState::Nominal,
        SafetyEStopState::ActiveStop => EStopState::ActiveStop,
        SafetyEStopState::StablePosture => EStopState::StablePosture,
        SafetyEStopState::DeEnergized => EStopState::DeEnergized,
    }
}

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

impl From<arkhe_safety_protocol::ProtocolError> for SafetyClientError {
    fn from(err: arkhe_safety_protocol::ProtocolError) -> Self {
        match err {
            arkhe_safety_protocol::ProtocolError::DigestMismatch => Self::ReceiptDigestMismatch,
            arkhe_safety_protocol::ProtocolError::VerifyingKeyMismatch => {
                Self::InvalidSignature("verifying_key_mismatch".into())
            }
            arkhe_safety_protocol::ProtocolError::InvalidSignature(msg) => {
                Self::InvalidSignature(msg)
            }
            other => Self::InvalidResponse(other.to_string()),
        }
    }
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
    #[serde(default = "default_true")]
    pub audit_healthy: bool,
    #[serde(default = "default_true")]
    pub onchain_heartbeat_fresh: bool,
    #[serde(default)]
    pub audit_events: usize,
    #[serde(default = "default_true")]
    pub external_heartbeat_fresh: bool,
    #[serde(default)]
    pub external_heartbeat_ttl_remaining_secs: Option<u64>,
}

fn default_true() -> bool {
    true
}

impl From<CanonicalSafetyResponse> for SafetyPlaneStatus {
    fn from(resp: CanonicalSafetyResponse) -> Self {
        let watchdog_level = match resp.watchdog_level {
            SafetyWatchdogLevel::Healthy => "HEALTHY",
            SafetyWatchdogLevel::TickWarning => "TICK_WARNING",
            SafetyWatchdogLevel::ActiveStopEscalated => "ACTIVE_STOP_ESCALATED",
            SafetyWatchdogLevel::CertifiedDeEnergized => "CERTIFIED_DE_ENERGIZED",
            SafetyWatchdogLevel::ClockFault => "CLOCK_FAULT",
        }
        .to_string();
        Self {
            ok: resp.ok,
            code: resp.code,
            safety_state: from_protocol_estop_state(resp.safety_state),
            watchdog_level,
            watchdog_stage: resp.watchdog_stage,
            hardware_estop_active: resp.hardware_estop_active,
            sto_latched: resp.sto_latched,
            quick_stop_latched: resp.quick_stop_latched,
            audit_healthy: resp.audit_healthy,
            onchain_heartbeat_fresh: resp.onchain_heartbeat_fresh,
            audit_events: resp.audit_events,
            external_heartbeat_fresh: resp.external_heartbeat_fresh,
            external_heartbeat_ttl_remaining_secs: resp.external_heartbeat_ttl_remaining_secs,
        }
    }
}

impl SafetyPlaneStatus {
    /// Returns `true` iff the safety plane is healthy, in `Nominal` state, with no
    /// hardware E-stop, no STO latch, healthy audit journal, fresh on-chain/external heartbeat,
    /// and a healthy/nominal watchdog.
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
            && self.audit_healthy
            && self.onchain_heartbeat_fresh
            && self.external_heartbeat_fresh
    }
}

/// Pre-dispatch actuator command submitted to `arkhe-safety-daemon` for deterministic clamping
/// and cryptographic token verification (`CG-1`, `CG-2`).
pub type PreDispatchActuatorCommand = ActuatorCommandPayload;

/// Result of a pre-dispatch clamp check against `arkhe-safety-daemon`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PreDispatchClampResult {
    pub ok: bool,
    #[serde(default)]
    pub allowed: bool,
    pub code: String,
    pub safety_state: EStopState,
    pub watchdog_level: String,
    pub watchdog_stage: Option<String>,
    pub hardware_estop_active: bool,
    pub released_to_wbc: bool,
    pub applied_torque_nm: f64,
    pub pre_token_clamp_applied: bool,
    pub receipt: Option<CanonicalSafetyReceipt>,
}

/// Unified async + sync fail-closed client trait for `arkhe-safety-daemon` (`CG-1`, `CG-5`).
#[async_trait::async_trait]
pub trait SafetyPlaneClient: CapabilityChecker + Send + Sync {
    /// Fetches live watchdog, E-stop, on-chain heartbeat, and hardware E-stop status.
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
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError>;

    /// Records canonical `post_execution` outcome and returns the signed receipt.
    async fn record_post_execution(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError>;

    /// Blocking `pre_dispatch` helper for synchronous `ContainmentGate` entrypoints.
    fn pre_dispatch_blocking(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError>;

    /// Blocking `post_execution` helper for synchronous `ContainmentGate` entrypoints.
    fn record_post_execution_blocking(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError>;
}

/// Canonical alias highlighting the unified `SafetyPlaneClient` role.
pub type UnixSocketSafetyPlaneClient = UnixSocketCapabilityChecker;

fn validate_pre_dispatch_response(
    resp: CanonicalSafetyResponse,
    verifier: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
    if !resp.is_nominal_for_actuation() || !resp.allowed {
        let detail = resp.error.unwrap_or_else(|| {
            format!(
                "code={}, state={:?}, watchdog={:?}, stage={:?}, hw_estop={}, audit_healthy={}, onchain_hb={}, ext_hb={}",
                resp.code,
                resp.safety_state,
                resp.watchdog_level,
                resp.watchdog_stage,
                resp.hardware_estop_active,
                resp.audit_healthy,
                resp.onchain_heartbeat_fresh,
                resp.external_heartbeat_fresh,
            )
        });
        return Err(SafetyClientError::Rejected(detail));
    }
    let receipt = resp
        .receipt
        .ok_or_else(|| SafetyClientError::InvalidResponse("missing_pre_dispatch_receipt".into()))?;
    let vk = arkhe_safety_transport::require_verifying_key(verifier)
        .map_err(|_| SafetyClientError::VerifierUnavailable)?;
    receipt.verify(vk)?;
    Ok(receipt)
}

fn validate_post_execution_response(
    resp: CanonicalSafetyResponse,
    verifier: Option<&ed25519_dalek::VerifyingKey>,
) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
    if !resp.ok || !resp.audit_healthy {
        let detail = resp.error.unwrap_or_else(|| {
            format!(
                "code={}, state={:?}, audit_healthy={}",
                resp.code, resp.safety_state, resp.audit_healthy
            )
        });
        return Err(SafetyClientError::Rejected(detail));
    }
    let receipt = resp.receipt.ok_or_else(|| {
        SafetyClientError::InvalidResponse("missing_post_execution_receipt".into())
    })?;
    let vk = arkhe_safety_transport::require_verifying_key(verifier)
        .map_err(|_| SafetyClientError::VerifierUnavailable)?;
    receipt.verify(vk)?;
    Ok(receipt)
}

impl UnixSocketCapabilityChecker {
    async fn send_canonical_async(
        &self,
        cmd: &CanonicalSafetyCommand,
    ) -> Result<CanonicalSafetyResponse, SafetyClientError> {
        #[cfg(not(unix))]
        {
            let _ = cmd;
            return Err(SafetyClientError::UnsupportedPlatform);
        }

        #[cfg(unix)]
        {
            use tokio::io::AsyncWriteExt;
            use tokio::net::UnixStream;

            let socket_path = self.socket_path().ok_or(SafetyClientError::Unconfigured)?;
            let payload =
                encode_json_line(cmd).map_err(|e| SafetyClientError::Transport(e.to_string()))?;

            let fut = async {
                let mut stream = UnixStream::connect(socket_path)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                stream
                    .write_all(&payload)
                    .await
                    .map_err(|e| SafetyClientError::Transport(e.to_string()))?;
                let line =
                    read_bounded_ipc_line_async(stream, MAX_SAFETY_IPC_RESPONSE_BYTES).await?;
                decode_json_line::<CanonicalSafetyResponse>(&line)
                    .map_err(|e| SafetyClientError::InvalidResponse(e.to_string()))
            };

            tokio::time::timeout(self.timeout(), fut)
                .await
                .map_err(|_| SafetyClientError::Timeout)?
        }
    }

    fn send_canonical_blocking(
        &self,
        cmd: &CanonicalSafetyCommand,
    ) -> Result<CanonicalSafetyResponse, SafetyClientError> {
        #[cfg(not(unix))]
        {
            let _ = cmd;
            return Err(SafetyClientError::UnsupportedPlatform);
        }

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::net::UnixStream;

            let socket_path = self.socket_path().ok_or(SafetyClientError::Unconfigured)?;
            let payload =
                encode_json_line(cmd).map_err(|e| SafetyClientError::Transport(e.to_string()))?;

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

            let line = read_bounded_ipc_line_sync(stream, MAX_SAFETY_IPC_RESPONSE_BYTES)?;
            decode_json_line::<CanonicalSafetyResponse>(&line)
                .map_err(|e| SafetyClientError::InvalidResponse(e.to_string()))
        }
    }
}

#[async_trait::async_trait]
impl SafetyPlaneClient for UnixSocketCapabilityChecker {
    async fn fetch_status(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        let resp = self
            .send_canonical_async(&CanonicalSafetyCommand::Status)
            .await?;
        Ok(SafetyPlaneStatus::from(resp))
    }

    async fn pre_dispatch(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        let resp = self
            .send_canonical_async(&CanonicalSafetyCommand::PreDispatch {
                intent_digest: intent_digest.to_string(),
                action: action.to_string(),
                principal: principal.to_string(),
                policy_digest: None,
                semantic_payload: None,
            })
            .await?;
        validate_pre_dispatch_response(resp, self.verifying_key())
    }

    async fn record_post_execution(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        let resp = self
            .send_canonical_async(&CanonicalSafetyCommand::PostExecution {
                intent_digest: intent_digest.to_string(),
                authorization_ref: authorization_ref.to_string(),
                outcome: outcome.to_string(),
            })
            .await?;
        validate_post_execution_response(resp, self.verifying_key())
    }

    fn fetch_status_blocking(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        let resp = self.send_canonical_blocking(&CanonicalSafetyCommand::Status)?;
        Ok(SafetyPlaneStatus::from(resp))
    }

    fn pre_dispatch_blocking(
        &self,
        intent_digest: &str,
        action: &str,
        principal: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        let resp = self.send_canonical_blocking(&CanonicalSafetyCommand::PreDispatch {
            intent_digest: intent_digest.to_string(),
            action: action.to_string(),
            principal: principal.to_string(),
            policy_digest: None,
            semantic_payload: None,
        })?;
        validate_pre_dispatch_response(resp, self.verifying_key())
    }

    fn record_post_execution_blocking(
        &self,
        intent_digest: &str,
        authorization_ref: &str,
        outcome: &str,
    ) -> Result<CanonicalSafetyReceipt, SafetyClientError> {
        let resp = self.send_canonical_blocking(&CanonicalSafetyCommand::PostExecution {
            intent_digest: intent_digest.to_string(),
            authorization_ref: authorization_ref.to_string(),
            outcome: outcome.to_string(),
        })?;
        validate_post_execution_response(resp, self.verifying_key())
    }

    async fn check_pre_dispatch_clamp(
        &self,
        cmd: &PreDispatchActuatorCommand,
    ) -> Result<PreDispatchClampResult, SafetyClientError> {
        let wire = self
            .send_canonical_async(&CanonicalSafetyCommand::ActuatorCommand {
                payload: cmd.clone(),
            })
            .await?;

        let (pre_token_clamp_applied, released_to_wbc, applied_torque_nm) =
            match wire.command_evaluation {
                Some(ref eval) => (
                    eval.pre_token_clamp_applied,
                    eval.released_to_wbc,
                    eval.applied_torque_nm,
                ),
                None => (false, false, 0.0),
            };
        let status = SafetyPlaneStatus::from(wire.clone());

        Ok(PreDispatchClampResult {
            ok: wire.ok,
            allowed: wire.allowed,
            code: wire.code,
            safety_state: status.safety_state,
            watchdog_level: status.watchdog_level,
            watchdog_stage: wire.watchdog_stage,
            hardware_estop_active: wire.hardware_estop_active,
            released_to_wbc,
            applied_torque_nm,
            pre_token_clamp_applied,
            receipt: wire.receipt,
        })
    }

    fn verify_signed_receipt(
        &self,
        receipt: &CanonicalSafetyReceipt,
    ) -> Result<(), SafetyClientError> {
        let vk = self
            .verifying_key()
            .ok_or(SafetyClientError::VerifierUnavailable)?;
        receipt.verify(vk).map_err(SafetyClientError::from)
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
            seq: 1,
            prev_hash_hex: arkhe_safety_protocol::GENESIS_RECEIPT_HASH_HEX.to_string(),
            phase: phase.to_string(),
            monotonic_ns: 1_000_000,
            subject: joint_id.to_string(),
            payload_nonce: 1,
            applied_torque_nm: 0.0,
            released_to_wbc: true,
            allowed: true,
            safety_state: SafetyEStopState::Nominal,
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
            audit_healthy: true,
            onchain_heartbeat_fresh: true,
            audit_events: 1,
            external_heartbeat_fresh: true,
            external_heartbeat_ttl_remaining_secs: Some(30),
        })
    }

    fn fetch_status_blocking(&self) -> Result<SafetyPlaneStatus, SafetyClientError> {
        Ok(SafetyPlaneStatus {
            ok: true,
            code: "OK".into(),
            safety_state: EStopState::Nominal,
            watchdog_level: "HEALTHY".into(),
            watchdog_stage: Some("NOMINAL".into()),
            hardware_estop_active: false,
            sto_latched: false,
            quick_stop_latched: false,
            audit_healthy: true,
            onchain_heartbeat_fresh: true,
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
            allowed: true,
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
        receipt
            .verify(&self.signing_key.verifying_key())
            .map_err(SafetyClientError::from)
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

#[cfg(all(test, unix))]
mod bounded_ipc_tests {
    use super::*;
    use crate::{DenyReason, GateDecision};
    use std::io::Cursor;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    static TEST_SOCKET_NONCE: AtomicU64 = AtomicU64::new(0);

    fn unique_test_socket_path(label: &str) -> std::path::PathBuf {
        let nonce = TEST_SOCKET_NONCE.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "arkhe-safety-bounded-ipc-{label}-{}-{nonce}.sock",
            std::process::id()
        ))
    }

    /// Teste consumidor/integração fail-closed: rejeita resposta IPC acima de
    /// `MAX_SAFETY_IPC_RESPONSE_BYTES` sem `\n` nos três leitores de `UnixSocketCapabilityChecker`
    /// (`check_capability`, `fetch_status` e `pre_dispatch_blocking`) sem consumir além de
    /// `MAX_SAFETY_IPC_RESPONSE_BYTES + 1` bytes.
    #[tokio::test]
    async fn unix_capability_checker_rejects_oversized_ipc_response_without_newline_fail_closed() {
        let socket_path = unique_test_socket_path("oversized");
        let _ = std::fs::remove_file(&socket_path);
        let listener =
            UnixListener::bind(&socket_path).expect("bind socket Unix local para teste IPC");

        let server = tokio::spawn(async move {
            let oversized = vec![b'x'; MAX_SAFETY_IPC_RESPONSE_BYTES + 4096];
            for _ in 0..3 {
                let (stream, _) = listener
                    .accept()
                    .await
                    .expect("aceitar conexão do cliente IPC");
                let payload = oversized.clone();
                tokio::spawn(async move {
                    let (read_half, mut write_half) = stream.into_split();
                    let mut req_reader = BufReader::new(read_half);
                    let mut req_line = String::new();
                    let _ = req_reader.read_line(&mut req_line).await;
                    let _ = write_half.write_all(&payload).await;
                    let _ = write_half.flush().await;
                    // Mantém a conexão aberta até o cliente encerrar (fail-closed imediato)
                    // para distinguir rejeição limitada de timeout sob leitura ilimitada.
                    let mut eof_probe = [0u8; 1];
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        req_reader.read(&mut eof_probe),
                    )
                    .await;
                });
            }
        });

        let timeout = Duration::from_millis(500);
        let checker = UnixSocketCapabilityChecker::new(socket_path.clone(), timeout);

        // 1. Caminho assíncrono `check_capability` (`lib.rs`): deve negar fail-closed
        // imediatamente ao atingir `MAX_SAFETY_IPC_RESPONSE_BYTES + 1`, antes do timeout.
        let started = Instant::now();
        let decision = checker
            .check_capability("agent-1", "Publish", "scope-1", 1_700_000_000)
            .await;
        let elapsed = started.elapsed();
        assert_eq!(
            decision,
            GateDecision::Deny {
                reason: DenyReason::NoCapability,
            }
        );
        assert!(
            elapsed < timeout,
            "check_capability atingiu timeout ({elapsed:?} >= {timeout:?}) em vez de rejeitar fail-closed por limite de bytes"
        );

        // 2. Caminho assíncrono `fetch_status` (`safety_client.rs`): deve retornar
        // `Err(SafetyClientError::InvalidResponse(_))`, e não `Timeout`.
        let async_err = checker
            .fetch_status()
            .await
            .expect_err("fetch_status deve rejeitar payload IPC acima do limite sem '\\n'");
        assert!(
            matches!(async_err, SafetyClientError::InvalidResponse(_)),
            "fetch_status esperava InvalidResponse fail-closed, obteve {async_err:?}"
        );

        // 3. Caminho síncrono `pre_dispatch_blocking` (`safety_client.rs`): deve retornar
        // `Err(SafetyClientError::InvalidResponse(_))`, e não `Timeout`.
        let blocking_checker = checker.clone();
        let sync_err = tokio::task::spawn_blocking(move || {
            blocking_checker.pre_dispatch_blocking(
                "0000000000000000000000000000000000000000000000000000000000000000",
                "Publish",
                "agent-1",
            )
        })
        .await
        .expect("execução blocking não deve entrar em panic")
        .expect_err("pre_dispatch_blocking deve rejeitar payload IPC acima do limite sem '\\n'");
        assert!(
            matches!(sync_err, SafetyClientError::InvalidResponse(_)),
            "pre_dispatch_blocking esperava InvalidResponse fail-closed, obteve {sync_err:?}"
        );

        // 4. Verificação direta do teto exato de consumo (`MAX_SAFETY_IPC_RESPONSE_BYTES + 1` bytes)
        // nos helpers assíncrono e síncrono.
        let oversized = vec![b'x'; MAX_SAFETY_IPC_RESPONSE_BYTES + 4096];

        let mut async_cursor = Cursor::new(oversized.clone());
        let helper_async_err =
            read_bounded_ipc_line_async(&mut async_cursor, MAX_SAFETY_IPC_RESPONSE_BYTES)
                .await
                .expect_err("helper assíncrono deve rejeitar stream sem '\\n' acima do limite");
        assert!(
            matches!(helper_async_err, SafetyClientError::InvalidResponse(_)),
            "helper assíncrono esperava InvalidResponse, obteve {helper_async_err:?}"
        );
        assert_eq!(
            async_cursor.position(),
            (MAX_SAFETY_IPC_RESPONSE_BYTES + 1) as u64,
            "helper assíncrono não deve consumir além de MAX_SAFETY_IPC_RESPONSE_BYTES + 1 bytes"
        );

        let mut sync_cursor = Cursor::new(oversized);
        let helper_sync_err =
            read_bounded_ipc_line_sync(&mut sync_cursor, MAX_SAFETY_IPC_RESPONSE_BYTES)
                .expect_err("helper síncrono deve rejeitar stream sem '\\n' acima do limite");
        assert!(
            matches!(helper_sync_err, SafetyClientError::InvalidResponse(_)),
            "helper síncrono esperava InvalidResponse, obteve {helper_sync_err:?}"
        );
        assert_eq!(
            sync_cursor.position(),
            (MAX_SAFETY_IPC_RESPONSE_BYTES + 1) as u64,
            "helper síncrono não deve consumir além de MAX_SAFETY_IPC_RESPONSE_BYTES + 1 bytes"
        );

        let _ = server.await;
        let _ = std::fs::remove_file(&socket_path);
    }
}
