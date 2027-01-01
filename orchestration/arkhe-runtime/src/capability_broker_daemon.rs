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

use crate::{
    pg_broker::{
        PgDispatchJournal, PgGlobalKillSwitchState, PgInitialKillSwitchMode, PgKillSwitchAuditEntry,
    },
    portable_wer::{InMemoryEd25519Signer, WerSigner},
    sqlite_actor::{SqliteWriterActor, WriterActorError},
};
use arkhe_core::{
    evidence::{EvidenceEnvelope, EvidenceReader},
    formal_proof::{FormalPredicate, PaymentExecution, PaymentPolicy, ProofCarryingOutput},
    work::WorkIntent,
    worker::{CognitiveOperation, WorkerExecutionRecord},
    Digest32,
};
use arkhe_governance::{EvidenceKindRequirement, PolicyBinding, PolicyResolver, PolicyVerdict};
use arkhe_kernel::{
    broker::{
        AsyncCapabilityBroker, AsyncCapabilityExecutor, AsyncDispatchJournal, CapabilityExecutor,
        DispatchJournal, Reservation,
    },
    broker_sqlite::{
        AuthenticatedOperator, GlobalKillSwitchState, KillSwitchAuditEntry, SqliteDispatchJournal,
    },
    ContainmentGate,
};
use async_trait::async_trait;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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

/// Outbound JSON payload sent to an external HTTPS settlement rail.
/// Contains strictly gate-verified `PaymentExecution` fields and the
/// deterministic `operation_id` idempotency key; never raw agent parameters or
/// host credentials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettlementRailRequest {
    pub operation_id: String,
    pub channel_id: String,
    pub network: String,
    pub payee: String,
    pub currency: String,
    pub amount_minor: u64,
    pub instrument_digest: String,
    pub checkout_sha256: String,
}

/// Expected JSON response from an external HTTPS settlement rail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementRailResponse {
    pub rail_receipt_id: String,
    #[serde(default)]
    pub status: Option<String>,
}

use arkhe_runtime_client::http_egress::{
    build_hardened_http_client, read_http_body_bounded, validate_service_url_with_loopback,
    MAX_HTTP_RESPONSE_BYTES,
};

/// Durable receipt returned by `HostPaymentExecutor`, derived strictly from
/// the gate-verified `PaymentExecution` fields and the external settlement rail
/// response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostPaymentReceipt {
    pub schema: u16,
    pub receipt_id: String,
    pub operation_id: Digest32,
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
/// `PaymentExecution` struct and dispatched over HTTPS to the configured
/// settlement rail — raw agent parameters are never consulted and no local
/// fake receipt fallback exists.
pub struct HostPaymentExecutor {
    config: HostPaymentChannelConfig,
    receipt_signer: Arc<dyn WerSigner>,
    client: reqwest::Client,
}

impl HostPaymentExecutor {
    /// Production constructor backed by a KMS/HSM [`WerSigner`] handle.
    /// Enforces `https://` on every settlement rail and fails closed if any
    /// rail URL or host credential is missing/too short.
    pub fn new_with_signer(
        config: HostPaymentChannelConfig,
        receipt_signer: Arc<dyn WerSigner>,
    ) -> Result<Self, String> {
        Self::new_with_signer_and_loopback(config, receipt_signer, false)
    }

    /// Construtor com controle explícito de `allow_loopback_http` utilizando o cliente HTTP endurecido.
    pub fn new_with_signer_and_loopback(
        config: HostPaymentChannelConfig,
        receipt_signer: Arc<dyn WerSigner>,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        let client = build_hardened_http_client(Some(Duration::from_secs(15)), "settlement rail")?;
        Self::new_with_client_and_signer(config, receipt_signer, client, allow_loopback_http)
    }

    /// Constructor accepting a pre-configured `reqwest::Client`, a KMS/HSM
    /// [`WerSigner`] handle, and an explicit `allow_loopback_http` flag for
    /// local loopback test rails.
    pub fn new_with_client_and_signer(
        config: HostPaymentChannelConfig,
        receipt_signer: Arc<dyn WerSigner>,
        client: reqwest::Client,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        if config.channels.is_empty() {
            return Err("host payment executor requires at least one configured channel".into());
        }
        for (network, channel) in &config.channels {
            if network.trim().is_empty()
                || channel.channel_id.trim().is_empty()
                || channel.allowed_currencies.is_empty()
                || channel.max_amount_minor == 0
            {
                return Err(format!(
                    "invalid host payment channel configuration for network '{network}'"
                ));
            }
            validate_service_url_with_loopback(&channel.settlement_rail, allow_loopback_http)
                .map_err(|e| format!("invalid settlement_rail for network '{network}': {e}"))?;
            if channel.credential_secret.trim().len() < 16 {
                return Err(format!(
                    "host payment channel credential_secret for network '{network}' must be at least 16 bytes"
                ));
            }
        }
        Ok(Self {
            config,
            receipt_signer,
            client,
        })
    }

    /// Compatibility constructor for local/test fixtures using an in-memory Ed25519 key.
    pub fn new(
        config: HostPaymentChannelConfig,
        receipt_signer: SigningKey,
    ) -> Result<Self, String> {
        Self::new_with_signer(config, Arc::new(InMemoryEd25519Signer::new(receipt_signer)))
    }

    /// Compatibility constructor accepting a pre-configured `reqwest::Client`
    /// and an explicit `allow_loopback_http` flag for local loopback test rails.
    pub fn new_with_client(
        config: HostPaymentChannelConfig,
        receipt_signer: SigningKey,
        client: reqwest::Client,
        allow_loopback_http: bool,
    ) -> Result<Self, String> {
        Self::new_with_client_and_signer(
            config,
            Arc::new(InMemoryEd25519Signer::new(receipt_signer)),
            client,
            allow_loopback_http,
        )
    }

    pub fn receipt_verifying_key_bytes(&self) -> [u8; 32] {
        self.receipt_signer.public_key()
    }

    async fn dispatch_to_rail_async(
        &self,
        url: &str,
        credential_secret: &str,
        idempotency_key: &str,
        payload: &SettlementRailRequest,
    ) -> Result<SettlementRailResponse, String> {
        let req = self
            .client
            .post(url)
            .bearer_auth(credential_secret)
            .header("Idempotency-Key", idempotency_key)
            .json(payload);
        let resp = arkhe_telemetry::apply_w3c_trace_headers(
            req,
            |_, _| false,
            |req, name, value| req.header(name, value),
        )
        .send()
        .await
        .map_err(|e| format!("settlement rail transport error: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("settlement rail rejected payment: HTTP {status}"));
        }
        let body = read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "settlement rail").await?;
        let parsed = serde_json::from_slice::<SettlementRailResponse>(&body)
            .map_err(|e| format!("invalid settlement rail response JSON: {e}"))?;
        if parsed.rail_receipt_id.trim().is_empty() {
            return Err("settlement rail returned empty rail_receipt_id".into());
        }
        Ok(parsed)
    }

    fn prepare_payment_dispatch<'a>(
        &'a self,
        intent: &WorkIntent,
        execution: &PaymentExecution,
    ) -> Result<(&'a HostPaymentChannel, Digest32, SettlementRailRequest), String> {
        // Strictly derive outbound payment from verified PaymentExecution fields.
        let channel = self
            .config
            .channels
            .get(&execution.network)
            .ok_or_else(|| format!("unconfigured payment network: {}", execution.network))?;
        if channel.credential_secret.trim().len() < 16 {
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

        let operation_id = intent.operation_id();
        let operation_id_hex = operation_id.to_hex();
        let rail_req = SettlementRailRequest {
            operation_id: operation_id_hex,
            channel_id: channel.channel_id.clone(),
            network: execution.network.clone(),
            payee: execution.payee.clone(),
            currency: execution.currency.clone(),
            amount_minor: execution.amount_minor,
            instrument_digest: execution.instrument_digest.to_hex(),
            checkout_sha256: hex::encode(execution.checkout_sha256),
        };
        Ok((channel, operation_id, rail_req))
    }

    async fn finalize_payment_receipt(
        &self,
        channel: &HostPaymentChannel,
        operation_id: Digest32,
        execution: &PaymentExecution,
        rail_resp: SettlementRailResponse,
    ) -> Result<Vec<u8>, String> {
        let receipt_id = rail_resp.rail_receipt_id;
        let executed_at_ns = unix_now_ns();
        let execution_digest = execution.digest();

        // Sign canonical receipt commitment with host-only broker receipt key.
        let mut commit_bytes = Vec::new();
        commit_bytes.extend_from_slice(receipt_id.as_bytes());
        commit_bytes.push(0);
        commit_bytes.extend_from_slice(&operation_id.0);
        commit_bytes.extend_from_slice(channel.channel_id.as_bytes());
        commit_bytes.push(0);
        commit_bytes.extend_from_slice(&execution_digest.0);
        commit_bytes.extend_from_slice(&executed_at_ns.to_be_bytes());
        let commit_digest = Digest32::blake3(b"AKG:BROKER:PAYMENT-RECEIPT:v1\0", &commit_bytes);
        let signature = self
            .receipt_signer
            .sign(&commit_digest.0)
            .await
            .map_err(|e| format!("FAIL_CLOSED: assinatura de recibo via KMS falhou: {e}"))?;

        let receipt = HostPaymentReceipt {
            schema: 1,
            receipt_id,
            operation_id,
            channel_id: channel.channel_id.clone(),
            network: execution.network.clone(),
            payee: execution.payee.clone(),
            currency: execution.currency.clone(),
            amount_minor: execution.amount_minor,
            instrument_digest: execution.instrument_digest,
            checkout_sha256: execution.checkout_sha256,
            execution_digest,
            executed_at_ns,
            broker_signature_hex: hex::encode(signature),
        };
        serde_json::to_vec(&receipt).map_err(|e| format!("failed to serialize receipt: {e}"))
    }

    /// Native async payment execution without `block_in_place` or `block_on`.
    pub async fn execute_payment_async(
        &self,
        intent: &WorkIntent,
        execution: &PaymentExecution,
    ) -> Result<Vec<u8>, String> {
        let (channel, operation_id, rail_req) = self.prepare_payment_dispatch(intent, execution)?;
        let rail_resp = self
            .dispatch_to_rail_async(
                &channel.settlement_rail,
                &channel.credential_secret,
                &rail_req.operation_id,
                &rail_req,
            )
            .await?;
        self.finalize_payment_receipt(channel, operation_id, execution, rail_resp)
            .await
    }

    fn dispatch_to_rail(
        &self,
        url: String,
        credential_secret: String,
        idempotency_key: String,
        payload: SettlementRailRequest,
    ) -> Result<SettlementRailResponse, String> {
        let client = self.client.clone();
        let fut = async move {
            let resp = client
                .post(&url)
                .bearer_auth(&credential_secret)
                .header("Idempotency-Key", &idempotency_key)
                .json(&payload)
                .send()
                .await
                .map_err(|e| format!("settlement rail transport error: {e}"))?;
            let status = resp.status();
            if !status.is_success() {
                return Err(format!("settlement rail rejected payment: HTTP {status}"));
            }
            let body =
                read_http_body_bounded(resp, MAX_HTTP_RESPONSE_BYTES, "settlement rail").await?;
            let parsed = serde_json::from_slice::<SettlementRailResponse>(&body)
                .map_err(|e| format!("invalid settlement rail response JSON: {e}"))?;
            if parsed.rail_receipt_id.trim().is_empty() {
                return Err("settlement rail returned empty rail_receipt_id".into());
            }
            Ok(parsed)
        };

        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| handle.block_on(fut))
            }
            _ => std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("failed creating settlement rail runtime: {e}"))?;
                rt.block_on(fut)
            })
            .join()
            .map_err(|_| "settlement rail dispatch thread panicked".to_owned())?,
        }
    }
}

fn unix_now_ns() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}

#[async_trait]
impl AsyncCapabilityExecutor for HostPaymentExecutor {
    async fn execute(&self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
        Err("host payment executor requires gate-verified PaymentExecution".into())
    }

    async fn execute_payment(
        &self,
        intent: &WorkIntent,
        execution: &PaymentExecution,
    ) -> Result<Vec<u8>, String> {
        self.execute_payment_async(intent, execution).await
    }
}

impl CapabilityExecutor for HostPaymentExecutor {
    fn execute(&mut self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
        Err("host payment executor requires gate-verified PaymentExecution".into())
    }

    fn execute_payment(
        &mut self,
        intent: &WorkIntent,
        execution: &PaymentExecution,
    ) -> Result<Vec<u8>, String> {
        let (channel, operation_id, rail_req) = self.prepare_payment_dispatch(intent, execution)?;
        let channel_owned = channel.clone();
        let execution_owned = execution.clone();
        let rail_resp = self.dispatch_to_rail(
            channel_owned.settlement_rail.clone(),
            channel_owned.credential_secret.clone(),
            rail_req.operation_id.clone(),
            rail_req,
        )?;
        let signer = Arc::clone(&self.receipt_signer);
        let fut = async move {
            let receipt_id = rail_resp.rail_receipt_id;
            let executed_at_ns = unix_now_ns();
            let execution_digest = execution_owned.digest();
            let mut commit_bytes = Vec::new();
            commit_bytes.extend_from_slice(receipt_id.as_bytes());
            commit_bytes.push(0);
            commit_bytes.extend_from_slice(&operation_id.0);
            commit_bytes.extend_from_slice(channel_owned.channel_id.as_bytes());
            commit_bytes.push(0);
            commit_bytes.extend_from_slice(&execution_digest.0);
            commit_bytes.extend_from_slice(&executed_at_ns.to_be_bytes());
            let commit_digest = Digest32::blake3(b"AKG:BROKER:PAYMENT-RECEIPT:v1\0", &commit_bytes);
            let signature = signer
                .sign(&commit_digest.0)
                .await
                .map_err(|e| format!("FAIL_CLOSED: assinatura de recibo via KMS falhou: {e}"))?;
            let receipt = HostPaymentReceipt {
                schema: 1,
                receipt_id,
                operation_id,
                channel_id: channel_owned.channel_id,
                network: execution_owned.network,
                payee: execution_owned.payee,
                currency: execution_owned.currency,
                amount_minor: execution_owned.amount_minor,
                instrument_digest: execution_owned.instrument_digest,
                checkout_sha256: execution_owned.checkout_sha256,
                execution_digest,
                executed_at_ns,
                broker_signature_hex: hex::encode(signature),
            };
            serde_json::to_vec(&receipt).map_err(|e| format!("failed to serialize receipt: {e}"))
        };
        match tokio::runtime::Handle::try_current() {
            Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| handle.block_on(fut))
            }
            _ => std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| format!("failed creating receipt signing runtime: {e}"))?;
                rt.block_on(fut)
            })
            .join()
            .map_err(|_| "receipt signing thread panicked".to_owned())?,
        }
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
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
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

fn pg_ks_to_global(ks: PgGlobalKillSwitchState) -> GlobalKillSwitchState {
    GlobalKillSwitchState {
        engaged: ks.engaged,
        reason: ks.reason,
        updated_by: ks.updated_by,
        updated_at_ns: ks.updated_at_ns,
        epoch: ks.epoch,
    }
}

fn pg_audit_to_global(entry: PgKillSwitchAuditEntry) -> KillSwitchAuditEntry {
    KillSwitchAuditEntry {
        seq: entry.seq,
        epoch: entry.epoch,
        engaged: entry.engaged,
        operator: entry.operator,
        reason: entry.reason,
        updated_at_ns: entry.updated_at_ns,
    }
}

/// Capacidade padrão da fila limitada (`mpsc`) do ator SQLite do broker.
pub const DEFAULT_SQLITE_JOURNAL_QUEUE_CAPACITY: usize = 256;

enum JournalReply<T> {
    Async(tokio::sync::oneshot::Sender<Result<T, String>>),
    Sync(std::sync::mpsc::SyncSender<Result<T, String>>),
}

impl<T> JournalReply<T> {
    fn send(self, value: Result<T, String>) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(value);
            }
            Self::Sync(tx) => {
                let _ = tx.send(value);
            }
        }
    }
}

enum SqliteJournalCmd {
    GlobalKillSwitchState {
        reply: JournalReply<GlobalKillSwitchState>,
    },
    EngageGlobalKillSwitch {
        operator: AuthenticatedOperator,
        reason: String,
        now_ns: i64,
        reply: JournalReply<GlobalKillSwitchState>,
    },
    DisengageGlobalKillSwitch {
        operator: AuthenticatedOperator,
        reason: String,
        now_ns: i64,
        reply: JournalReply<GlobalKillSwitchState>,
    },
    KillSwitchAuditLog {
        reply: JournalReply<Vec<KillSwitchAuditEntry>>,
    },
    CheckGlobalKillSwitch {
        reply: JournalReply<()>,
    },
    ReserveAuthenticated {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
        reply: JournalReply<Reservation>,
    },
    ReservePayment {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
        reply: JournalReply<Reservation>,
    },
    ReservePaymentAuthenticated {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
        reply: JournalReply<Reservation>,
    },
    Reserve {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        reply: JournalReply<Reservation>,
    },
    Complete {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        receipt: Vec<u8>,
        reply: JournalReply<()>,
    },
    CompleteReconciled {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: Vec<u8>,
        reply: JournalReply<()>,
    },
    EscalateManualReconciliation {
        caller: String,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: String,
        reply: JournalReply<()>,
    },
}

fn map_actor_err(err: WriterActorError<String>) -> String {
    match err {
        WriterActorError::Overloaded => "sqlite dispatch journal actor queue overloaded".to_owned(),
        WriterActorError::Closed => "sqlite dispatch journal actor shut down".to_owned(),
        WriterActorError::Inner(msg) => msg,
    }
}

/// Alça assíncrona para `SqliteDispatchJournal` executada em uma thread OS
/// dedicada (`SqliteWriterActor`) com canal `mpsc` limitado e respostas `oneshot`,
/// evitando bloqueio de workers do runtime Tokio em transações SQLite.
pub struct DispatchJournalHandle {
    actor: SqliteWriterActor<SqliteJournalCmd>,
}

impl DispatchJournalHandle {
    /// Inicia a thread dedicada do ator SQLite com a capacidade padrão de fila.
    pub fn spawn(journal: SqliteDispatchJournal) -> Self {
        Self::spawn_with_capacity(journal, DEFAULT_SQLITE_JOURNAL_QUEUE_CAPACITY)
    }

    /// Inicia a thread dedicada do ator SQLite com capacidade de fila configurável.
    pub fn spawn_with_capacity(journal: SqliteDispatchJournal, queue_capacity: usize) -> Self {
        let actor = SqliteWriterActor::spawn(
            "arkhe-capability-broker-sqlite",
            queue_capacity,
            journal,
            |journal, cmd| match cmd {
                SqliteJournalCmd::GlobalKillSwitchState { reply } => {
                    reply.send(journal.global_kill_switch_state());
                }
                SqliteJournalCmd::EngageGlobalKillSwitch {
                    operator,
                    reason,
                    now_ns,
                    reply,
                } => {
                    reply.send(journal.engage_global_kill_switch_as(&operator, &reason, now_ns));
                }
                SqliteJournalCmd::DisengageGlobalKillSwitch {
                    operator,
                    reason,
                    now_ns,
                    reply,
                } => {
                    reply.send(journal.disengage_global_kill_switch_as(&operator, &reason, now_ns));
                }
                SqliteJournalCmd::KillSwitchAuditLog { reply } => {
                    reply.send(journal.kill_switch_audit_log());
                }
                SqliteJournalCmd::CheckGlobalKillSwitch { reply } => {
                    reply.send(DispatchJournal::check_global_kill_switch(journal));
                }
                SqliteJournalCmd::ReserveAuthenticated {
                    caller,
                    operation,
                    binding,
                    nonce,
                    reply,
                } => {
                    reply.send(journal.reserve_authenticated(&caller, operation, binding, nonce));
                }
                SqliteJournalCmd::ReservePayment {
                    caller,
                    operation,
                    binding,
                    closed_mandate,
                    nonce,
                    reply,
                } => {
                    reply.send(journal.reserve_payment(
                        &caller,
                        operation,
                        binding,
                        closed_mandate,
                        nonce,
                    ));
                }
                SqliteJournalCmd::ReservePaymentAuthenticated {
                    caller,
                    operation,
                    binding,
                    closed_mandate,
                    nonce,
                    reply,
                } => {
                    reply.send(journal.reserve_payment_authenticated(
                        &caller,
                        operation,
                        binding,
                        closed_mandate,
                        nonce,
                    ));
                }
                SqliteJournalCmd::Reserve {
                    caller,
                    operation,
                    binding,
                    reply,
                } => {
                    reply.send(journal.reserve(&caller, operation, binding));
                }
                SqliteJournalCmd::Complete {
                    caller,
                    operation,
                    binding,
                    receipt,
                    reply,
                } => {
                    reply.send(journal.complete(&caller, operation, binding, &receipt));
                }
                SqliteJournalCmd::CompleteReconciled {
                    caller,
                    operation,
                    binding,
                    expected_fence,
                    receipt,
                    reply,
                } => {
                    reply.send(journal.complete_reconciled(
                        &caller,
                        operation,
                        binding,
                        expected_fence,
                        &receipt,
                    ));
                }
                SqliteJournalCmd::EscalateManualReconciliation {
                    caller,
                    operation,
                    binding,
                    expected_fence,
                    reason,
                    reply,
                } => {
                    reply.send(journal.escalate_manual_reconciliation(
                        &caller,
                        operation,
                        binding,
                        expected_fence,
                        &reason,
                    ));
                }
            },
            |journal| {
                let _ = journal.checkpoint_wal_truncate();
            },
        );
        Self { actor }
    }

    pub async fn global_kill_switch_state(&self) -> Result<GlobalKillSwitchState, String> {
        self.actor
            .call(|tx| SqliteJournalCmd::GlobalKillSwitchState {
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn engage_global_kill_switch_as(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        let operator = operator.clone();
        let reason = reason.to_owned();
        self.actor
            .call(|tx| SqliteJournalCmd::EngageGlobalKillSwitch {
                operator,
                reason,
                now_ns,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn disengage_global_kill_switch_as(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        let operator = operator.clone();
        let reason = reason.to_owned();
        self.actor
            .call(|tx| SqliteJournalCmd::DisengageGlobalKillSwitch {
                operator,
                reason,
                now_ns,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn kill_switch_audit_log(&self) -> Result<Vec<KillSwitchAuditEntry>, String> {
        self.actor
            .call(|tx| SqliteJournalCmd::KillSwitchAuditLog {
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn check_global_kill_switch(&self) -> Result<(), String> {
        self.actor
            .call(|tx| SqliteJournalCmd::CheckGlobalKillSwitch {
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn reserve_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        let caller = caller.to_owned();
        self.actor
            .call(|tx| SqliteJournalCmd::ReserveAuthenticated {
                caller,
                operation,
                binding,
                nonce,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn reserve_payment(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        let caller = caller.to_owned();
        self.actor
            .call(|tx| SqliteJournalCmd::ReservePayment {
                caller,
                operation,
                binding,
                closed_mandate,
                nonce,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn reserve_payment_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        let caller = caller.to_owned();
        self.actor
            .call(|tx| SqliteJournalCmd::ReservePaymentAuthenticated {
                caller,
                operation,
                binding,
                closed_mandate,
                nonce,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let caller = caller.to_owned();
        self.actor
            .call(|tx| SqliteJournalCmd::Reserve {
                caller,
                operation,
                binding,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let caller = caller.to_owned();
        let receipt = receipt.to_vec();
        self.actor
            .call(|tx| SqliteJournalCmd::Complete {
                caller,
                operation,
                binding,
                receipt,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn complete_reconciled(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let caller = caller.to_owned();
        let receipt = receipt.to_vec();
        self.actor
            .call(|tx| SqliteJournalCmd::CompleteReconciled {
                caller,
                operation,
                binding,
                expected_fence,
                receipt,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    pub async fn escalate_manual_reconciliation(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        let caller = caller.to_owned();
        let reason = reason.to_owned();
        self.actor
            .call(|tx| SqliteJournalCmd::EscalateManualReconciliation {
                caller,
                operation,
                binding,
                expected_fence,
                reason,
                reply: JournalReply::Async(tx),
            })
            .await
            .map_err(map_actor_err)
    }

    /// Fecha a fila de comandos, drena escritas pendentes, executa
    /// `PRAGMA wal_checkpoint(TRUNCATE)` e aguarda o encerramento da thread.
    pub async fn shutdown(&self) {
        self.actor.shutdown().await;
    }

    pub fn check_global_kill_switch_blocking(&self) -> Result<(), String> {
        self.actor
            .call_blocking(|tx| SqliteJournalCmd::CheckGlobalKillSwitch {
                reply: JournalReply::Sync(tx),
            })
            .map_err(map_actor_err)
    }

    pub fn reserve_authenticated_blocking(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        let caller = caller.to_owned();
        self.actor
            .call_blocking(|tx| SqliteJournalCmd::ReserveAuthenticated {
                caller,
                operation,
                binding,
                nonce,
                reply: JournalReply::Sync(tx),
            })
            .map_err(map_actor_err)
    }

    pub fn reserve_payment_blocking(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        let caller = caller.to_owned();
        self.actor
            .call_blocking(|tx| SqliteJournalCmd::ReservePayment {
                caller,
                operation,
                binding,
                closed_mandate,
                nonce,
                reply: JournalReply::Sync(tx),
            })
            .map_err(map_actor_err)
    }

    pub fn reserve_payment_authenticated_blocking(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        let caller = caller.to_owned();
        self.actor
            .call_blocking(|tx| SqliteJournalCmd::ReservePaymentAuthenticated {
                caller,
                operation,
                binding,
                closed_mandate,
                nonce,
                reply: JournalReply::Sync(tx),
            })
            .map_err(map_actor_err)
    }

    pub fn reserve_blocking(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        let caller = caller.to_owned();
        self.actor
            .call_blocking(|tx| SqliteJournalCmd::Reserve {
                caller,
                operation,
                binding,
                reply: JournalReply::Sync(tx),
            })
            .map_err(map_actor_err)
    }

    pub fn complete_blocking(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        let caller = caller.to_owned();
        let receipt = receipt.to_vec();
        self.actor
            .call_blocking(|tx| SqliteJournalCmd::Complete {
                caller,
                operation,
                binding,
                receipt,
                reply: JournalReply::Sync(tx),
            })
            .map_err(map_actor_err)
    }

    pub fn complete_reconciled_blocking(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        let caller = caller.to_owned();
        let receipt = receipt.to_vec();
        self.actor
            .call_blocking(|tx| SqliteJournalCmd::CompleteReconciled {
                caller,
                operation,
                binding,
                expected_fence,
                receipt,
                reply: JournalReply::Sync(tx),
            })
            .map_err(map_actor_err)
    }

    pub fn escalate_manual_reconciliation_blocking(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        let caller = caller.to_owned();
        let reason = reason.to_owned();
        self.actor
            .call_blocking(|tx| SqliteJournalCmd::EscalateManualReconciliation {
                caller,
                operation,
                binding,
                expected_fence,
                reason,
                reply: JournalReply::Sync(tx),
            })
            .map_err(map_actor_err)
    }
}

/// Pluggable durable journal backend for `arkhe-capability-broker`, supporting
/// both single-node SQLite WAL (via dedicated actor thread) and multi-node
/// PostgreSQL with FORCE RLS.
pub enum BrokerJournal {
    Sqlite(DispatchJournalHandle),
    Postgres(PgDispatchJournal),
}

impl BrokerJournal {
    pub fn sqlite(journal: SqliteDispatchJournal) -> Self {
        Self::Sqlite(DispatchJournalHandle::spawn(journal))
    }

    /// Encerra de forma ordenada o ator SQLite (quando ativo), drenando escritas
    /// e executando `PRAGMA wal_checkpoint(TRUNCATE)`.
    pub async fn shutdown(&self) {
        if let Self::Sqlite(handle) = self {
            handle.shutdown().await;
        }
    }

    pub async fn global_kill_switch_state(&self) -> Result<GlobalKillSwitchState, String> {
        match self {
            Self::Sqlite(j) => j.global_kill_switch_state().await,
            Self::Postgres(j) => j.global_kill_switch_state().await.map(pg_ks_to_global),
        }
    }

    pub async fn engage_global_kill_switch_as(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        match self {
            Self::Sqlite(j) => {
                j.engage_global_kill_switch_as(operator, reason, now_ns)
                    .await
            }
            Self::Postgres(j) => j
                .engage_global_kill_switch(operator.as_str(), reason, now_ns)
                .await
                .map(pg_ks_to_global),
        }
    }

    pub async fn disengage_global_kill_switch_as(
        &self,
        operator: &AuthenticatedOperator,
        reason: &str,
        now_ns: i64,
    ) -> Result<GlobalKillSwitchState, String> {
        match self {
            Self::Sqlite(j) => {
                j.disengage_global_kill_switch_as(operator, reason, now_ns)
                    .await
            }
            Self::Postgres(j) => j
                .disengage_global_kill_switch(operator.as_str(), reason, now_ns)
                .await
                .map(pg_ks_to_global),
        }
    }

    pub async fn kill_switch_audit_log(&self) -> Result<Vec<KillSwitchAuditEntry>, String> {
        match self {
            Self::Sqlite(j) => j.kill_switch_audit_log().await,
            Self::Postgres(j) => j
                .kill_switch_audit_log()
                .await
                .map(|rows| rows.into_iter().map(pg_audit_to_global).collect()),
        }
    }
}

impl DispatchJournal for BrokerJournal {
    fn check_global_kill_switch(&self) -> Result<(), String> {
        match self {
            Self::Sqlite(j) => j.check_global_kill_switch_blocking(),
            Self::Postgres(j) => DispatchJournal::check_global_kill_switch(j),
        }
    }

    fn reserve_authenticated(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        match self {
            Self::Sqlite(j) => j.reserve_authenticated_blocking(caller, operation, binding, nonce),
            Self::Postgres(j) => j.reserve_authenticated(caller, operation, binding, nonce),
        }
    }

    fn reserve_payment(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        match self {
            Self::Sqlite(j) => {
                j.reserve_payment_blocking(caller, operation, binding, closed_mandate, nonce)
            }
            Self::Postgres(j) => {
                j.reserve_payment(caller, operation, binding, closed_mandate, nonce)
            }
        }
    }

    fn reserve_payment_authenticated(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        match self {
            Self::Sqlite(j) => j.reserve_payment_authenticated_blocking(
                caller,
                operation,
                binding,
                closed_mandate,
                nonce,
            ),
            Self::Postgres(j) => {
                j.reserve_payment_authenticated(caller, operation, binding, closed_mandate, nonce)
            }
        }
    }

    fn reserve(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        match self {
            Self::Sqlite(j) => j.reserve_blocking(caller, operation, binding),
            Self::Postgres(j) => j.reserve(caller, operation, binding),
        }
    }

    fn complete(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        match self {
            Self::Sqlite(j) => j.complete_blocking(caller, operation, binding, receipt),
            Self::Postgres(j) => j.complete(caller, operation, binding, receipt),
        }
    }

    fn complete_reconciled(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        match self {
            Self::Sqlite(j) => {
                j.complete_reconciled_blocking(caller, operation, binding, expected_fence, receipt)
            }
            Self::Postgres(j) => {
                j.complete_reconciled(caller, operation, binding, expected_fence, receipt)
            }
        }
    }

    fn escalate_manual_reconciliation(
        &mut self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        match self {
            Self::Sqlite(j) => j.escalate_manual_reconciliation_blocking(
                caller,
                operation,
                binding,
                expected_fence,
                reason,
            ),
            Self::Postgres(j) => {
                j.escalate_manual_reconciliation(caller, operation, binding, expected_fence, reason)
            }
        }
    }
}

#[async_trait]
impl AsyncDispatchJournal for BrokerJournal {
    async fn check_global_kill_switch(&self) -> Result<(), String> {
        match self {
            Self::Sqlite(j) => j.check_global_kill_switch().await,
            Self::Postgres(j) => AsyncDispatchJournal::check_global_kill_switch(j).await,
        }
    }

    async fn reserve_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        match self {
            Self::Sqlite(j) => {
                j.reserve_authenticated(caller, operation, binding, nonce)
                    .await
            }
            Self::Postgres(j) => {
                AsyncDispatchJournal::reserve_authenticated(j, caller, operation, binding, nonce)
                    .await
            }
        }
    }

    async fn reserve_payment(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Option<Digest32>,
    ) -> Result<Reservation, String> {
        match self {
            Self::Sqlite(j) => {
                j.reserve_payment(caller, operation, binding, closed_mandate, nonce)
                    .await
            }
            Self::Postgres(j) => {
                AsyncDispatchJournal::reserve_payment(
                    j,
                    caller,
                    operation,
                    binding,
                    closed_mandate,
                    nonce,
                )
                .await
            }
        }
    }

    async fn reserve_payment_authenticated(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        closed_mandate: Digest32,
        nonce: Digest32,
    ) -> Result<Reservation, String> {
        match self {
            Self::Sqlite(j) => {
                j.reserve_payment_authenticated(caller, operation, binding, closed_mandate, nonce)
                    .await
            }
            Self::Postgres(j) => {
                AsyncDispatchJournal::reserve_payment_authenticated(
                    j,
                    caller,
                    operation,
                    binding,
                    closed_mandate,
                    nonce,
                )
                .await
            }
        }
    }

    async fn reserve(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
    ) -> Result<Reservation, String> {
        match self {
            Self::Sqlite(j) => j.reserve(caller, operation, binding).await,
            Self::Postgres(j) => AsyncDispatchJournal::reserve(j, caller, operation, binding).await,
        }
    }

    async fn complete(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        receipt: &[u8],
    ) -> Result<(), String> {
        match self {
            Self::Sqlite(j) => j.complete(caller, operation, binding, receipt).await,
            Self::Postgres(j) => {
                AsyncDispatchJournal::complete(j, caller, operation, binding, receipt).await
            }
        }
    }

    async fn complete_reconciled(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        receipt: &[u8],
    ) -> Result<(), String> {
        match self {
            Self::Sqlite(j) => {
                j.complete_reconciled(caller, operation, binding, expected_fence, receipt)
                    .await
            }
            Self::Postgres(j) => {
                AsyncDispatchJournal::complete_reconciled(
                    j,
                    caller,
                    operation,
                    binding,
                    expected_fence,
                    receipt,
                )
                .await
            }
        }
    }

    async fn escalate_manual_reconciliation(
        &self,
        caller: &str,
        operation: Digest32,
        binding: Digest32,
        expected_fence: u64,
        reason: &str,
    ) -> Result<(), String> {
        match self {
            Self::Sqlite(j) => {
                j.escalate_manual_reconciliation(caller, operation, binding, expected_fence, reason)
                    .await
            }
            Self::Postgres(j) => {
                AsyncDispatchJournal::escalate_manual_reconciliation(
                    j,
                    caller,
                    operation,
                    binding,
                    expected_fence,
                    reason,
                )
                .await
            }
        }
    }
}

/// Limites operacionais fail-closed para os listeners UDS do capability broker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrokerUdsLimits {
    /// Número máximo de conexões UDS simultâneas por listener (semáforo pré-spawn).
    pub max_concurrent_connections: usize,
    /// Tempo limite de leitura e escrita por conexão UDS.
    pub io_timeout: Duration,
}

impl Default for BrokerUdsLimits {
    fn default() -> Self {
        Self {
            max_concurrent_connections: arkhe_safety_transport::DEFAULT_UDS_MAX_CONCURRENT_CLIENTS,
            io_timeout: arkhe_safety_transport::DEFAULT_UDS_IDLE_READ_TIMEOUT,
        }
    }
}

impl BrokerUdsLimits {
    /// Valida fail-closed os limites de concorrência e timeout dos listeners UDS.
    pub fn validate(&self) -> Result<(), String> {
        if self.max_concurrent_connections == 0 {
            return Err("FAIL_CLOSED: max_concurrent_connections deve ser maior que zero".into());
        }
        if self.io_timeout.is_zero() {
            return Err("FAIL_CLOSED: io_timeout deve ser maior que zero".into());
        }
        Ok(())
    }
}

/// Shared daemon state holding the fail-closed `AsyncCapabilityBroker` backed by
/// either `SqliteDispatchJournal::open_halted` or `PgDispatchJournal` (halted).
pub struct BrokerDaemonState<R: PolicyResolver, X: AsyncCapabilityExecutor> {
    pub broker: AsyncCapabilityBroker<R, BrokerJournal, X>,
    pub backend_description: String,
    pub allowed_admin_uids: Vec<u32>,
    /// Allowlist explícita de UIDs autorizados via `SO_PEERCRED` no socket `dispatch`
    /// (falha fechado se vazia).
    pub allowed_dispatch_uids: Vec<u32>,
    /// Limites de concorrência e timeout aplicados aos listeners UDS do broker.
    pub uds_limits: BrokerUdsLimits,
}

impl<R: PolicyResolver, X: AsyncCapabilityExecutor> BrokerDaemonState<R, X> {
    /// Open the broker fail-closed on SQLite (`SqliteDispatchJournal::open_halted`)
    /// so all dispatch requests are rejected until an authenticated OS peer
    /// disengages the kill switch.
    pub fn open_halted(
        db_path: &Path,
        resolver: R,
        executor: X,
        allowed_admin_uids: Vec<u32>,
    ) -> Result<Self, String> {
        Self::open_halted_with_gate(
            db_path,
            resolver,
            arkhe_gate::Gate {
                capabilities: Vec::new(),
            },
            executor,
            allowed_admin_uids,
        )
    }

    /// Open the broker fail-closed (`SqliteDispatchJournal::open_halted`) with an
    /// explicit `arkhe-gate` capability set.
    pub fn open_halted_with_gate(
        db_path: &Path,
        resolver: R,
        capability_gate: arkhe_gate::Gate,
        executor: X,
        allowed_admin_uids: Vec<u32>,
    ) -> Result<Self, String> {
        let journal = BrokerJournal::sqlite(SqliteDispatchJournal::open_halted(db_path)?);
        let broker = AsyncCapabilityBroker::new(
            ContainmentGate::with_capability_gate(
                resolver,
                capability_gate,
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            ),
            journal,
            executor,
        );
        Ok(Self {
            broker,
            backend_description: format!("sqlite:{}", db_path.display()),
            allowed_admin_uids,
            allowed_dispatch_uids: Vec::new(),
            uds_limits: BrokerUdsLimits::default(),
        })
    }

    /// Abre o broker em modo fail-closed no SQLite (`SqliteDispatchJournal::open_halted`)
    /// fora das threads worker do Tokio via `tokio::task::spawn_blocking`.
    pub async fn open_halted_async(
        db_path: &Path,
        resolver: R,
        executor: X,
        allowed_admin_uids: Vec<u32>,
    ) -> Result<Self, String> {
        Self::open_halted_with_gate_async(
            db_path,
            resolver,
            arkhe_gate::Gate {
                capabilities: Vec::new(),
            },
            executor,
            allowed_admin_uids,
        )
        .await
    }

    /// Abre o broker em modo fail-closed no SQLite (`SqliteDispatchJournal::open_halted`)
    /// com um conjunto explícito de capacidades `arkhe-gate`, executando a abertura
    /// síncrona em `tokio::task::spawn_blocking`.
    pub async fn open_halted_with_gate_async(
        db_path: &Path,
        resolver: R,
        capability_gate: arkhe_gate::Gate,
        executor: X,
        allowed_admin_uids: Vec<u32>,
    ) -> Result<Self, String> {
        let db_path_owned = db_path.to_path_buf();
        let sqlite_journal =
            tokio::task::spawn_blocking(move || SqliteDispatchJournal::open_halted(&db_path_owned))
                .await
                .map_err(|e| format!("sqlite open_halted blocking task failed: {e}"))??;
        let journal = BrokerJournal::sqlite(sqlite_journal);
        let broker = AsyncCapabilityBroker::new(
            ContainmentGate::with_capability_gate(
                resolver,
                capability_gate,
                arkhe_kernel::kill_switch_model::EStopState::Nominal,
            ),
            journal,
            executor,
        );
        Ok(Self {
            broker,
            backend_description: format!("sqlite:{}", db_path.display()),
            allowed_admin_uids,
            allowed_dispatch_uids: Vec::new(),
            uds_limits: BrokerUdsLimits::default(),
        })
    }

    /// Open the broker fail-closed on PostgreSQL (`PgInitialKillSwitchMode::Halted`)
    /// so all dispatch requests are rejected until an authenticated OS peer
    /// disengages the kill switch.
    pub async fn open_postgres_halted(
        database_url: &str,
        tenant_id: &str,
        resolver: R,
        executor: X,
        allowed_admin_uids: Vec<u32>,
    ) -> Result<Self, String> {
        let pg =
            PgDispatchJournal::connect(database_url, tenant_id, PgInitialKillSwitchMode::Halted)
                .await?;
        let journal = BrokerJournal::Postgres(pg);
        let broker = AsyncCapabilityBroker::new(ContainmentGate::new(resolver), journal, executor);
        Ok(Self {
            broker,
            backend_description: format!("postgres:{tenant_id}"),
            allowed_admin_uids,
            allowed_dispatch_uids: Vec::new(),
            uds_limits: BrokerUdsLimits::default(),
        })
    }

    /// Open the broker fail-closed on an existing PostgreSQL pool
    /// (`PgInitialKillSwitchMode::Halted`).
    pub async fn from_postgres_pool_halted(
        pool: sqlx::PgPool,
        tenant_id: &str,
        resolver: R,
        executor: X,
        allowed_admin_uids: Vec<u32>,
    ) -> Result<Self, String> {
        let pg =
            PgDispatchJournal::from_pool(pool, tenant_id, PgInitialKillSwitchMode::Halted).await?;
        let journal = BrokerJournal::Postgres(pg);
        let broker = AsyncCapabilityBroker::new(ContainmentGate::new(resolver), journal, executor);
        Ok(Self {
            broker,
            backend_description: format!("postgres:{tenant_id}"),
            allowed_admin_uids,
            allowed_dispatch_uids: Vec::new(),
            uds_limits: BrokerUdsLimits::default(),
        })
    }

    /// Configura a allowlist explícita de UIDs autorizados via `SO_PEERCRED` no socket `dispatch`
    /// (falha fechado se vazia).
    pub fn with_allowed_dispatch_uids(
        mut self,
        allowed_dispatch_uids: Vec<u32>,
    ) -> Result<Self, String> {
        if allowed_dispatch_uids.is_empty() {
            return Err("FAIL_CLOSED: allowed_dispatch_uids não pode estar vazio".into());
        }
        self.allowed_dispatch_uids = allowed_dispatch_uids;
        Ok(self)
    }

    /// Configura os limites de concorrência e timeout dos listeners UDS (falha fechado se inválidos).
    pub fn with_uds_limits(mut self, uds_limits: BrokerUdsLimits) -> Result<Self, String> {
        uds_limits.validate()?;
        self.uds_limits = uds_limits;
        Ok(self)
    }

    /// Constrói a configuração endurecida (`0o600`, `SO_PEERCRED`, semáforo e timeout) do socket admin.
    pub fn admin_listener_config(
        &self,
    ) -> Result<arkhe_safety_transport::HardenedUnixListenerConfig, String> {
        self.uds_limits.validate()?;
        if self.allowed_admin_uids.is_empty() {
            return Err("FAIL_CLOSED: allowed_admin_uids não pode estar vazio".into());
        }
        let cfg = arkhe_safety_transport::HardenedUnixListenerConfig {
            socket_mode: arkhe_safety_transport::DEFAULT_HARDENED_SOCKET_MODE,
            allowed_peer_uids: self.allowed_admin_uids.clone(),
            max_concurrent_connections: self.uds_limits.max_concurrent_connections,
            read_timeout: self.uds_limits.io_timeout,
        };
        cfg.validate()
            .map_err(|e| format!("FAIL_CLOSED: configuração inválida do listener admin: {e}"))?;
        Ok(cfg)
    }

    /// Constrói a configuração endurecida (`0o600`, `SO_PEERCRED`, semáforo e timeout) do socket dispatch.
    pub fn dispatch_listener_config(
        &self,
    ) -> Result<arkhe_safety_transport::HardenedUnixListenerConfig, String> {
        self.uds_limits.validate()?;
        if self.allowed_dispatch_uids.is_empty() {
            return Err("FAIL_CLOSED: allowed_dispatch_uids não pode estar vazio".into());
        }
        let cfg = arkhe_safety_transport::HardenedUnixListenerConfig {
            socket_mode: arkhe_safety_transport::DEFAULT_HARDENED_SOCKET_MODE,
            allowed_peer_uids: self.allowed_dispatch_uids.clone(),
            max_concurrent_connections: self.uds_limits.max_concurrent_connections,
            read_timeout: self.uds_limits.io_timeout,
        };
        cfg.validate()
            .map_err(|e| format!("FAIL_CLOSED: configuração inválida do listener dispatch: {e}"))?;
        Ok(cfg)
    }

    /// Encerra de forma cooperativa o backend de journal (ex.: dreno e
    /// `PRAGMA wal_checkpoint(TRUNCATE)` no ator SQLite).
    pub async fn shutdown(&self) {
        self.broker.journal().shutdown().await;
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
        match req {
            BrokerAdminRequest::Status => {
                match self.broker.journal().global_kill_switch_state().await {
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
            BrokerAdminRequest::Engage { reason } => {
                match self
                    .broker
                    .journal()
                    .engage_global_kill_switch_as(&operator, &reason, now_ns)
                    .await
                {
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
                match self
                    .broker
                    .journal()
                    .disengage_global_kill_switch_as(&operator, &reason, now_ns)
                    .await
                {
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
                match self.broker.journal().kill_switch_audit_log().await {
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
        match self
            .broker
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
    use std::sync::Arc;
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
        X: AsyncCapabilityExecutor + Send + Sync + 'static,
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
        X: AsyncCapabilityExecutor + Send + Sync + 'static,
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
