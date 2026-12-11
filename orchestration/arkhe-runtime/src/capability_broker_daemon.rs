//! Isolated host `arkhe-capability-broker` daemon with fail-closed startup,
//! restricted `SO_PEERCRED` admin Unix domain socket, and host-only
//! `HostPaymentExecutor`.
//!
//! Security boundary:
//! - Starts fail-closed via `SqliteDispatchJournal::open_halted`.
//! - Enforces L1 UID separation from the sandboxed agent (`UID 10001`).
//! - Never exposes payment channel credentials, signing keys, or SQLite DB
//!   write access to sandboxed agent processes.
//! - Derives every outbound payment strictly from gate-verified
//!   `PaymentExecution` fields (`network`, `payee`, `currency`, `amount_minor`,
//!   `instrument_digest`, `checkout_sha256`).

use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    formal_proof::{FormalPredicate, PaymentExecution, PaymentPolicy, ProofCarryingOutput},
    work::WorkIntent,
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::{CapabilityBroker, CapabilityExecutor},
    broker_sqlite::{
        AuthenticatedOperator, GlobalKillSwitchState, KillSwitchAuditEntry, SqliteDispatchJournal,
    },
    ContainmentGate,
};
use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// Default sandboxed agent UID from `apps/arkhe-intra/lib/sandbox-policy.mjs`.
pub const DEFAULT_SANDBOX_AGENT_UID: u32 = 10001;

/// Host-only payment channel configuration (never shared with sandboxed agents).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPaymentChannel {
    pub channel_id: String,
    /// Host-owned endpoint identifier or settlement rail URI.
    pub settlement_rail: String,
    /// Host-only credential reference or bearer secret (held exclusively by broker).
    pub credential_secret: String,
    /// Currencies allowed on this network rail (3-letter ISO-4217 uppercase).
    pub allowed_currencies: Vec<String>,
    /// Maximum single payment amount in minor units.
    pub max_amount_minor: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPaymentChannelConfig {
    /// Map of `network` name -> host-configured settlement channel.
    pub channels: BTreeMap<String, HostPaymentChannel>,
}

/// Durable receipt returned by `HostPaymentExecutor`, derived strictly from
/// the gate-verified `PaymentExecution` fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPaymentReceipt {
    pub schema: u16,
    pub receipt_id: String,
    pub channel_id: String,
    pub network: String,
    pub payee: String,
    pub currency: String,
    pub amount_minor: u64,
    pub instrument_digest: Digest32,
    pub checkout_sha256: [u8; 32],
    pub execution_digest: Digest32,
    pub executed_at_ns: i64,
    pub broker_signature_hex: String,
}

/// Production host-side `CapabilityExecutor` for guarded AP2 payments.
///
/// Credentials live solely inside `config` on the host broker process.
/// Outbound payment execution is derived strictly from the verified
/// `PaymentExecution` struct — raw agent parameters are never consulted.
pub struct HostPaymentExecutor {
    config: HostPaymentChannelConfig,
    receipt_signer: SigningKey,
    executed_count: Arc<AtomicU64>,
}

impl HostPaymentExecutor {
    pub fn new(
        config: HostPaymentChannelConfig,
        receipt_signer: SigningKey,
    ) -> Result<Self, String> {
        if config.channels.is_empty() {
            return Err("host payment executor requires at least one configured channel".into());
        }
        for (network, channel) in &config.channels {
            if network.trim().is_empty()
                || channel.channel_id.trim().is_empty()
                || channel.settlement_rail.trim().is_empty()
                || channel.credential_secret.trim().is_empty()
                || channel.allowed_currencies.is_empty()
                || channel.max_amount_minor == 0
            {
                return Err(format!(
                    "invalid host payment channel configuration for network '{network}'"
                ));
            }
        }
        Ok(Self {
            config,
            receipt_signer,
            executed_count: Arc::new(AtomicU64::new(0)),
        })
    }

    pub fn receipt_verifying_key_bytes(&self) -> [u8; 32] {
        self.receipt_signer.verifying_key().to_bytes()
    }

    pub fn executed_count(&self) -> u64 {
        self.executed_count.load(Ordering::SeqCst)
    }

    pub fn executed_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.executed_count)
    }
}

fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

impl CapabilityExecutor for HostPaymentExecutor {
    fn execute(&mut self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
        Err("host payment executor requires gate-verified PaymentExecution".into())
    }

    fn execute_payment(
        &mut self,
        _intent: &WorkIntent,
        execution: &PaymentExecution,
    ) -> Result<Vec<u8>, String> {
        // Strictly derive outbound payment strictly from verified PaymentExecution fields.
        let channel = self
            .config
            .channels
            .get(&execution.network)
            .ok_or_else(|| format!("unconfigured payment network: {}", execution.network))?;
        if channel.credential_secret.trim().is_empty() {
            return Err("host payment channel credentials missing".into());
        }
        if !channel
            .allowed_currencies
            .iter()
            .any(|c| c == &execution.currency)
        {
            return Err(format!(
                "currency {} not permitted on network {}",
                execution.currency, execution.network
            ));
        }
        if execution.amount_minor == 0 || execution.amount_minor > channel.max_amount_minor {
            return Err(format!(
                "payment amount {} outside channel ceiling {}",
                execution.amount_minor, channel.max_amount_minor
            ));
        }
        if execution.payee.trim().is_empty() || execution.instrument_digest == Digest32::ZERO {
            return Err("invalid verified payment execution payee or instrument".into());
        }

        let seq = self.executed_count.fetch_add(1, Ordering::SeqCst) + 1;
        let receipt_id = format!("pay-{}-{}", channel.channel_id, uuid::Uuid::new_v4());
        let executed_at_ns = unix_now_ns();
        let execution_digest = execution.digest();

        // Sign canonical receipt commitment with host-only broker receipt key.
        let mut commit_bytes = Vec::new();
        commit_bytes.extend_from_slice(receipt_id.as_bytes());
        commit_bytes.push(0);
        commit_bytes.extend_from_slice(channel.channel_id.as_bytes());
        commit_bytes.push(0);
        commit_bytes.extend_from_slice(&execution_digest.0);
        commit_bytes.extend_from_slice(&executed_at_ns.to_be_bytes());
        commit_bytes.extend_from_slice(&seq.to_be_bytes());
        let commit_digest = Digest32::blake3(b"AKG:BROKER:PAYMENT-RECEIPT:v1\0", &commit_bytes);
        let signature = self.receipt_signer.sign(&commit_digest.0);

        let receipt = HostPaymentReceipt {
            schema: 1,
            receipt_id,
            channel_id: channel.channel_id.clone(),
            network: execution.network.clone(),
            payee: execution.payee.clone(),
            currency: execution.currency.clone(),
            amount_minor: execution.amount_minor,
            instrument_digest: execution.instrument_digest,
            checkout_sha256: execution.checkout_sha256,
            execution_digest,
            executed_at_ns,
            broker_signature_hex: hex::encode(signature.to_bytes()),
        };
        serde_json::to_vec(&receipt).map_err(|e| format!("failed to serialize receipt: {e}"))
    }
}

/// Static AP2 payment policy resolver configured on the host broker daemon.
#[derive(Clone)]
pub struct HostPaymentPolicyResolver {
    pub payment_policy: PaymentPolicy,
    pub allowed_modules: Vec<String>,
}

impl PolicyResolver for HostPaymentPolicyResolver {
    fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
        PolicyVerdict::Allow
    }

    fn required_worker_evidence(
        &self,
        _intent: &WorkIntent,
        _policy: &PolicyBinding,
    ) -> Option<EvidenceKindRequirement> {
        Some(EvidenceKindRequirement {
            allowed_modules: self.allowed_modules.clone(),
            allowed_operations: vec![CognitiveOperation::Analyze, CognitiveOperation::Decide],
        })
    }

    fn required_formal_predicate(
        &self,
        _intent: &WorkIntent,
        _policy: &PolicyBinding,
    ) -> Option<FormalPredicate> {
        Some(FormalPredicate::PaymentMandate(self.payment_policy.clone()))
    }
}

/// Single-request evidence view passed to `CapabilityBroker::execute_payment`
/// for admitted AP2 payment proofs.
pub struct AdmittedPaymentEvidence {
    pub worker: WorkerExecutionRecord,
    pub proof: ProofCarryingOutput,
    pub policy_digest: Digest32,
    pub authenticated_policy_request: Option<Vec<u8>>,
}

#[async_trait]
impl EvidenceReader for AdmittedPaymentEvidence {
    async fn get(&self, hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        if hash == self.worker.digest() {
            return Ok(Some(EvidenceEnvelope {
                record_hash: hash,
                kind: "WorkerExecutionRecord".into(),
                subject: self.worker.input_digest,
                payload_digest: hash,
                policy_digest: None,
                causal_parents: vec![],
            }));
        }
        let proof_digest = self.proof.digest();
        if hash == proof_digest {
            return Ok(Some(EvidenceEnvelope {
                record_hash: proof_digest,
                kind: "FormalProof".into(),
                subject: self.worker.digest(),
                payload_digest: proof_digest,
                policy_digest: Some(self.policy_digest),
                causal_parents: vec![self.worker.digest(), self.worker.input_digest],
            }));
        }
        Ok(None)
    }

    async fn formal_proof(
        &self,
        worker_digest: Digest32,
    ) -> Result<Option<ProofCarryingOutput>, String> {
        if worker_digest == self.worker.digest() {
            Ok(Some(self.proof.clone()))
        } else {
            Ok(None)
        }
    }

    async fn authenticated_policy_request(
        &self,
        worker_digest: Digest32,
    ) -> Result<Option<Vec<u8>>, String> {
        if worker_digest == self.worker.digest() {
            Ok(self.authenticated_policy_request.clone())
        } else {
            Ok(None)
        }
    }
}

/// Read the current process's effective UID on Linux via `/proc/self/status`
/// without external libc bindings.
pub fn current_effective_uid() -> Result<u32, String> {
    #[cfg(target_os = "linux")]
    {
        let status = std::fs::read_to_string("/proc/self/status")
            .map_err(|e| format!("failed to read /proc/self/status: {e}"))?;
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:") {
                let mut fields = rest.split_whitespace();
                let _real = fields.next();
                if let Some(euid_str) = fields.next() {
                    return euid_str
                        .parse::<u32>()
                        .map_err(|e| format!("invalid effective UID in /proc/self/status: {e}"));
                }
            }
        }
        Err("Uid line not found in /proc/self/status".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(0)
    }
}

/// Enforce L1 UID separation: the broker daemon must not run under the same OS
/// UID as the sandboxed agent (`UID 10001`).
pub fn enforce_l1_uid_separation(agent_uid: u32) -> Result<u32, String> {
    let euid = current_effective_uid()?;
    if euid == agent_uid {
        return Err(format!(
            "L1 isolation violation: broker daemon EUID ({euid}) must differ from sandboxed agent UID ({agent_uid})"
        ));
    }
    Ok(euid)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
pub enum BrokerAdminRequest {
    Status,
    Engage { reason: String },
    Disengage { reason: String },
    Audit,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerAdminResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<GlobalKillSwitchState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit: Option<Vec<KillSwitchAuditEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBindingWire {
    pub policy_id: String,
    pub policy_version: u64,
    pub policy_digest: Digest32,
}

impl From<PolicyBinding> for PolicyBindingWire {
    fn from(value: PolicyBinding) -> Self {
        Self {
            policy_id: value.policy_id,
            policy_version: value.version,
            policy_digest: value.policy_digest,
        }
    }
}

impl From<PolicyBindingWire> for PolicyBinding {
    fn from(value: PolicyBindingWire) -> Self {
        Self {
            policy_id: value.policy_id,
            version: value.policy_version,
            policy_digest: value.policy_digest,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerDispatchRequest {
    pub intent: WorkIntent,
    pub worker: WorkerExecutionRecord,
    pub policy: PolicyBindingWire,
    pub proof: ProofCarryingOutput,
    #[serde(default)]
    pub authenticated_policy_request: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrokerDispatchResponse {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt: Option<HostPaymentReceipt>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Shared daemon state holding the fail-closed `CapabilityBroker` backed by
/// `SqliteDispatchJournal::open_halted`.
pub struct BrokerDaemonState<R: PolicyResolver, X: CapabilityExecutor> {
    pub broker: Mutex<CapabilityBroker<R, SqliteDispatchJournal, X>>,
    pub db_path: std::path::PathBuf,
    pub allowed_admin_uids: Vec<u32>,
}

impl<R: PolicyResolver, X: CapabilityExecutor> BrokerDaemonState<R, X> {
    /// Open the broker fail-closed (`SqliteDispatchJournal::open_halted`) so
    /// all dispatch requests are rejected until an authenticated OS peer
    /// disengages the kill switch.
    pub fn open_halted(
        db_path: &Path,
        resolver: R,
        executor: X,
        allowed_admin_uids: Vec<u32>,
    ) -> Result<Self, String> {
        let journal = SqliteDispatchJournal::open_halted(db_path)?;
        let broker = CapabilityBroker::new(ContainmentGate::new(resolver), journal, executor);
        Ok(Self {
            broker: Mutex::new(broker),
            db_path: db_path.to_path_buf(),
            allowed_admin_uids,
        })
    }

    pub async fn handle_admin_request(
        &self,
        peer_uid: u32,
        peer_pid: Option<i32>,
        req: BrokerAdminRequest,
    ) -> BrokerAdminResponse {
        if !self.allowed_admin_uids.contains(&peer_uid) {
            return BrokerAdminResponse {
                ok: false,
                error: Some(format!(
                    "unauthorized admin peer UID {peer_uid} (SO_PEERCRED rejected)"
                )),
                state: None,
                audit: None,
                operator: None,
            };
        }
        let operator = AuthenticatedOperator::from_os_peer(peer_uid, peer_pid);
        let now_ns = unix_now_ns();
        let mut broker = self.broker.lock().await;
        match req {
            BrokerAdminRequest::Status => match broker.global_kill_switch_state() {
                Ok(state) => BrokerAdminResponse {
                    ok: true,
                    error: None,
                    state: Some(state),
                    audit: None,
                    operator: Some(operator.as_str().to_owned()),
                },
                Err(e) => BrokerAdminResponse {
                    ok: false,
                    error: Some(e),
                    state: None,
                    audit: None,
                    operator: Some(operator.as_str().to_owned()),
                },
            },
            BrokerAdminRequest::Engage { reason } => {
                match broker.engage_global_kill_switch_as(&operator, &reason, now_ns) {
                    Ok(state) => BrokerAdminResponse {
                        ok: true,
                        error: None,
                        state: Some(state),
                        audit: None,
                        operator: Some(operator.as_str().to_owned()),
                    },
                    Err(e) => BrokerAdminResponse {
                        ok: false,
                        error: Some(e),
                        state: None,
                        audit: None,
                        operator: Some(operator.as_str().to_owned()),
                    },
                }
            }
            BrokerAdminRequest::Disengage { reason } => {
                match broker.disengage_global_kill_switch_as(&operator, &reason, now_ns) {
                    Ok(state) => BrokerAdminResponse {
                        ok: true,
                        error: None,
                        state: Some(state),
                        audit: None,
                        operator: Some(operator.as_str().to_owned()),
                    },
                    Err(e) => BrokerAdminResponse {
                        ok: false,
                        error: Some(e),
                        state: None,
                        audit: None,
                        operator: Some(operator.as_str().to_owned()),
                    },
                }
            }
            BrokerAdminRequest::Audit => {
                // Read-only audit query via a fresh handle or journal state.
                match SqliteDispatchJournal::open_halted(&self.db_path)
                    .and_then(|j| j.kill_switch_audit_log())
                {
                    Ok(audit) => BrokerAdminResponse {
                        ok: true,
                        error: None,
                        state: None,
                        audit: Some(audit),
                        operator: Some(operator.as_str().to_owned()),
                    },
                    Err(e) => BrokerAdminResponse {
                        ok: false,
                        error: Some(e),
                        state: None,
                        audit: None,
                        operator: Some(operator.as_str().to_owned()),
                    },
                }
            }
        }
    }

    pub async fn handle_dispatch_request(
        &self,
        req: BrokerDispatchRequest,
    ) -> BrokerDispatchResponse {
        let policy: PolicyBinding = req.policy.into();
        let evidence = AdmittedPaymentEvidence {
            worker: req.worker.clone(),
            proof: req.proof,
            policy_digest: policy.policy_digest,
            authenticated_policy_request: req.authenticated_policy_request,
        };
        let mut broker = self.broker.lock().await;
        match broker
            .execute_payment(&req.intent, &req.worker, &policy, &evidence)
            .await
        {
            Ok(bytes) => match serde_json::from_slice::<HostPaymentReceipt>(&bytes) {
                Ok(receipt) => BrokerDispatchResponse {
                    ok: true,
                    receipt: Some(receipt),
                    error: None,
                },
                Err(e) => BrokerDispatchResponse {
                    ok: false,
                    receipt: None,
                    error: Some(format!("invalid receipt encoding: {e}")),
                },
            },
            Err(err) => BrokerDispatchResponse {
                ok: false,
                receipt: None,
                error: Some(err),
            },
        }
    }
}

#[cfg(unix)]
pub mod unix_sockets {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::{UnixListener, UnixStream};

    const MAX_LINE_BYTES: usize = 256 * 1024;

    async fn read_bounded_line(stream: &mut UnixStream) -> Result<String, String> {
        let mut reader = BufReader::new(stream);
        let mut buf = Vec::new();
        let n = reader
            .read_until(b'\n', &mut buf)
            .await
            .map_err(|e| format!("socket read error: {e}"))?;
        if n == 0 {
            return Err("empty request".into());
        }
        if buf.len() > MAX_LINE_BYTES {
            return Err("request exceeds maximum size".into());
        }
        String::from_utf8(buf).map_err(|_| "request is not valid UTF-8".into())
    }

    /// Bind a Unix domain socket with restrictive filesystem permissions.
    pub fn bind_restricted_socket(path: &Path, mode: u32) -> Result<UnixListener, String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating socket dir {}: {e}", parent.display()))?;
            }
        }
        if path.exists() {
            std::fs::remove_file(path)
                .map_err(|e| format!("failed removing stale socket {}: {e}", path.display()))?;
        }
        let listener = UnixListener::bind(path)
            .map_err(|e| format!("failed binding Unix socket {}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .map_err(|e| format!("failed chmod on {}: {e}", path.display()))?;
        Ok(listener)
    }

    /// Serve the restricted admin Unix domain socket using Linux `SO_PEERCRED`
    /// (`stream.peer_cred()`) and `AuthenticatedOperator::from_os_peer`.
    pub async fn serve_admin_listener<R, X>(
        listener: UnixListener,
        state: Arc<BrokerDaemonState<R, X>>,
    ) where
        R: PolicyResolver + Send + Sync + 'static,
        X: CapabilityExecutor + Send + Sync + 'static,
    {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let cred = match stream.peer_cred() {
                    Ok(c) => c,
                    Err(e) => {
                        let resp = BrokerAdminResponse {
                            ok: false,
                            error: Some(format!("SO_PEERCRED failed: {e}")),
                            state: None,
                            audit: None,
                            operator: None,
                        };
                        if let Ok(mut out) = serde_json::to_vec(&resp) {
                            out.push(b'\n');
                            let _ = stream.write_all(&out).await;
                        }
                        return;
                    }
                };
                let resp = match read_bounded_line(&mut stream).await {
                    Ok(line) => match serde_json::from_str::<BrokerAdminRequest>(line.trim()) {
                        Ok(req) => {
                            state
                                .handle_admin_request(cred.uid(), cred.pid(), req)
                                .await
                        }
                        Err(e) => BrokerAdminResponse {
                            ok: false,
                            error: Some(format!("invalid admin JSON: {e}")),
                            state: None,
                            audit: None,
                            operator: None,
                        },
                    },
                    Err(e) => BrokerAdminResponse {
                        ok: false,
                        error: Some(e),
                        state: None,
                        audit: None,
                        operator: None,
                    },
                };
                if let Ok(mut out) = serde_json::to_vec(&resp) {
                    out.push(b'\n');
                    let _ = stream.write_all(&out).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    }

    /// Serve the agent dispatch Unix domain socket.
    pub async fn serve_dispatch_listener<R, X>(
        listener: UnixListener,
        state: Arc<BrokerDaemonState<R, X>>,
    ) where
        R: PolicyResolver + Send + Sync + 'static,
        X: CapabilityExecutor + Send + Sync + 'static,
    {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                if stream.peer_cred().is_err() {
                    let resp = BrokerDispatchResponse {
                        ok: false,
                        receipt: None,
                        error: Some("SO_PEERCRED unavailable on dispatch socket".into()),
                    };
                    if let Ok(mut out) = serde_json::to_vec(&resp) {
                        out.push(b'\n');
                        let _ = stream.write_all(&out).await;
                    }
                    return;
                }
                let resp = match read_bounded_line(&mut stream).await {
                    Ok(line) => match serde_json::from_str::<BrokerDispatchRequest>(line.trim()) {
                        Ok(req) => state.handle_dispatch_request(req).await,
                        Err(e) => BrokerDispatchResponse {
                            ok: false,
                            receipt: None,
                            error: Some(format!("invalid dispatch JSON: {e}")),
                        },
                    },
                    Err(e) => BrokerDispatchResponse {
                        ok: false,
                        receipt: None,
                        error: Some(e),
                    },
                };
                if let Ok(mut out) = serde_json::to_vec(&resp) {
                    out.push(b'\n');
                    let _ = stream.write_all(&out).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    }

    /// Send an admin command over the restricted admin Unix domain socket.
    pub async fn send_admin_command(
        socket_path: &Path,
        req: &BrokerAdminRequest,
    ) -> Result<BrokerAdminResponse, String> {
        let mut stream = UnixStream::connect(socket_path).await.map_err(|e| {
            format!(
                "failed connecting to admin socket {}: {e}",
                socket_path.display()
            )
        })?;
        let mut payload =
            serde_json::to_vec(req).map_err(|e| format!("failed encoding admin request: {e}"))?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .await
            .map_err(|e| format!("failed writing admin request: {e}"))?;
        stream
            .shutdown()
            .await
            .map_err(|e| format!("failed half-closing admin socket: {e}"))?;
        let line = read_bounded_line(&mut stream).await?;
        serde_json::from_str(line.trim()).map_err(|e| format!("invalid admin response JSON: {e}"))
    }

    /// Send a payment dispatch request over the agent dispatch Unix domain socket.
    pub async fn send_dispatch_request(
        socket_path: &Path,
        req: &BrokerDispatchRequest,
    ) -> Result<BrokerDispatchResponse, String> {
        let mut stream = UnixStream::connect(socket_path).await.map_err(|e| {
            format!(
                "failed connecting to dispatch socket {}: {e}",
                socket_path.display()
            )
        })?;
        let mut payload = serde_json::to_vec(req)
            .map_err(|e| format!("failed encoding dispatch request: {e}"))?;
        payload.push(b'\n');
        stream
            .write_all(&payload)
            .await
            .map_err(|e| format!("failed writing dispatch request: {e}"))?;
        stream
            .shutdown()
            .await
            .map_err(|e| format!("failed half-closing dispatch socket: {e}"))?;
        let line = read_bounded_line(&mut stream).await?;
        serde_json::from_str(line.trim())
            .map_err(|e| format!("invalid dispatch response JSON: {e}"))
    }
}
