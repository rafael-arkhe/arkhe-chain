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
enum BrokerAdminRequestWire {
    Status {},
    Engage { reason: String },
    Disengage { reason: String },
    Audit {},
}

impl From<BrokerAdminRequestWire> for BrokerAdminRequest {
    fn from(wire: BrokerAdminRequestWire) -> Self {
        match wire {
            BrokerAdminRequestWire::Status {} => Self::Status,
            BrokerAdminRequestWire::Engage { reason } => Self::Engage { reason },
            BrokerAdminRequestWire::Disengage { reason } => Self::Disengage { reason },
            BrokerAdminRequestWire::Audit {} => Self::Audit,
        }
    }
}

impl From<BrokerAdminRequest> for BrokerAdminRequestWire {
    fn from(req: BrokerAdminRequest) -> Self {
        match req {
            BrokerAdminRequest::Status => Self::Status {},
            BrokerAdminRequest::Engage { reason } => Self::Engage { reason },
            BrokerAdminRequest::Disengage { reason } => Self::Disengage { reason },
            BrokerAdminRequest::Audit => Self::Audit {},
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "BrokerAdminRequestWire", into = "BrokerAdminRequestWire")]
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
            write_timeout: self.uds_limits.io_timeout,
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
            write_timeout: self.uds_limits.io_timeout,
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
    use arkhe_safety_transport::{HardenedUnixListener, HardenedUnixListenerConfig};
    use std::sync::Arc;
    use tokio::io::{
        AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
    };
    use tokio::net::UnixStream;

    pub const MAX_LINE_BYTES: usize = 256 * 1024;
    const DEFAULT_CLIENT_IO_TIMEOUT: Duration =
        arkhe_safety_transport::DEFAULT_UDS_IDLE_READ_TIMEOUT;

    async fn read_bounded_line<R>(reader: &mut R, io_timeout: Duration) -> Result<String, String>
    where
        R: AsyncRead + Unpin,
    {
        let mut buf_reader = BufReader::new(reader.take((MAX_LINE_BYTES + 1) as u64));
        let mut buf = Vec::new();
        let n = tokio::time::timeout(io_timeout, buf_reader.read_until(b'\n', &mut buf))
            .await
            .map_err(|_| format!("socket read timeout after {} ms", io_timeout.as_millis()))?
            .map_err(|e| format!("socket read error: {e}"))?;
        if n == 0 {
            return Err("empty request".into());
        }
        if buf.len() > MAX_LINE_BYTES {
            return Err(format!(
                "request exceeds maximum size ({MAX_LINE_BYTES} bytes)"
            ));
        }
        String::from_utf8(buf).map_err(|_| "request is not valid UTF-8".into())
    }

    async fn write_bounded_response<W>(
        writer: &mut W,
        payload: &[u8],
        io_timeout: Duration,
    ) -> Result<(), String>
    where
        W: AsyncWrite + Unpin,
    {
        tokio::time::timeout(io_timeout, async {
            writer.write_all(payload).await?;
            writer.shutdown().await
        })
        .await
        .map_err(|_| format!("socket write timeout after {} ms", io_timeout.as_millis()))?
        .map_err(|e| format!("socket write error: {e}"))
    }

    /// Vincula um socket Unix endurecido (`0o600`, `SO_PEERCRED`, semáforo pré-spawn e timeout).
    pub fn bind_hardened_socket(
        path: &Path,
        config: HardenedUnixListenerConfig,
    ) -> Result<HardenedUnixListener, String> {
        HardenedUnixListener::bind(path, config).map_err(|e| {
            format!(
                "FAIL_CLOSED: falha ao vincular socket Unix endurecido {}: {e}",
                path.display()
            )
        })
    }

    /// Vincula o socket `admin` endurecido (`0o600` + allowlist `allowed_admin_uids`).
    pub fn bind_admin_listener<R, X>(
        path: &Path,
        state: &BrokerDaemonState<R, X>,
    ) -> Result<HardenedUnixListener, String>
    where
        R: PolicyResolver,
        X: AsyncCapabilityExecutor,
    {
        let cfg = state.admin_listener_config()?;
        bind_hardened_socket(path, cfg)
    }

    /// Vincula o socket `dispatch` endurecido (`0o600` + allowlist `allowed_dispatch_uids`).
    pub fn bind_dispatch_listener<R, X>(
        path: &Path,
        state: &BrokerDaemonState<R, X>,
    ) -> Result<HardenedUnixListener, String>
    where
        R: PolicyResolver,
        X: AsyncCapabilityExecutor,
    {
        let cfg = state.dispatch_listener_config()?;
        bind_hardened_socket(path, cfg)
    }

    /// Serve o socket Unix endurecido `admin` utilizando [`HardenedUnixListener`]
    /// (`0o600`, `SO_PEERCRED`, semáforo pré-spawn), leitura em streaming limitada
    /// com timeout e deserialização JSON estrita (`arkhe_verify_core::from_json_str_strict`).
    pub async fn serve_admin_listener<R, X>(
        listener: HardenedUnixListener,
        state: Arc<BrokerDaemonState<R, X>>,
    ) where
        R: PolicyResolver + Send + Sync + 'static,
        X: AsyncCapabilityExecutor + Send + Sync + 'static,
    {
        let io_timeout = state.uds_limits.io_timeout;
        loop {
            let Ok(conn) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let (mut read_half, mut write_half, guard) = conn.into_split();
                let cred = guard.peer_credentials();
                let resp = match read_bounded_line(&mut read_half, io_timeout).await {
                    Ok(line) => {
                        match arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                            line.trim(),
                        ) {
                            Ok(req) => state.handle_admin_request(cred.uid, cred.pid, req).await,
                            Err(e) => BrokerAdminResponse {
                                ok: false,
                                error: Some(format!("invalid admin JSON: {e}")),
                                state: None,
                                audit: None,
                                operator: None,
                            },
                        }
                    }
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
                    let _ = write_bounded_response(&mut write_half, &out, io_timeout).await;
                }
                drop(guard);
            });
        }
    }

    /// Serve o socket Unix endurecido `dispatch` utilizando [`HardenedUnixListener`]
    /// (`0o600`, `SO_PEERCRED` com allowlist explícita, semáforo pré-spawn), leitura em
    /// streaming limitada com timeout e deserialização JSON estrita.
    pub async fn serve_dispatch_listener<R, X>(
        listener: HardenedUnixListener,
        state: Arc<BrokerDaemonState<R, X>>,
    ) where
        R: PolicyResolver + Send + Sync + 'static,
        X: AsyncCapabilityExecutor + Send + Sync + 'static,
    {
        let io_timeout = state.uds_limits.io_timeout;
        loop {
            let Ok(conn) = listener.accept().await else {
                break;
            };
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                let (mut read_half, mut write_half, guard) = conn.into_split();
                let cred = guard.peer_credentials();
                let resp = if !state.allowed_dispatch_uids.contains(&cred.uid) {
                    BrokerDispatchResponse {
                        ok: false,
                        receipt: None,
                        error: Some(format!(
                            "unauthorized dispatch peer UID {} (SO_PEERCRED rejected)",
                            cred.uid
                        )),
                    }
                } else {
                    match read_bounded_line(&mut read_half, io_timeout).await {
                        Ok(line) => {
                            match arkhe_verify_core::from_json_str_strict::<BrokerDispatchRequest>(
                                line.trim(),
                            ) {
                                Ok(req) => state.handle_dispatch_request(req).await,
                                Err(e) => BrokerDispatchResponse {
                                    ok: false,
                                    receipt: None,
                                    error: Some(format!("invalid dispatch JSON: {e}")),
                                },
                            }
                        }
                        Err(e) => BrokerDispatchResponse {
                            ok: false,
                            receipt: None,
                            error: Some(e),
                        },
                    }
                };
                if let Ok(mut out) = serde_json::to_vec(&resp) {
                    out.push(b'\n');
                    let _ = write_bounded_response(&mut write_half, &out, io_timeout).await;
                }
                drop(guard);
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
        write_bounded_response(&mut stream, &payload, DEFAULT_CLIENT_IO_TIMEOUT)
            .await
            .map_err(|e| format!("failed writing admin request: {e}"))?;
        let line = read_bounded_line(&mut stream, DEFAULT_CLIENT_IO_TIMEOUT).await?;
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
        write_bounded_response(&mut stream, &payload, DEFAULT_CLIENT_IO_TIMEOUT)
            .await
            .map_err(|e| format!("failed writing dispatch request: {e}"))?;
        let line = read_bounded_line(&mut stream, DEFAULT_CLIENT_IO_TIMEOUT).await?;
        serde_json::from_str(line.trim())
            .map_err(|e| format!("invalid dispatch response JSON: {e}"))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn broker_admin_request_strict_json_rejects_unknown_and_duplicate_fields() {
            assert!(matches!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"status"}"#
                ),
                Ok(BrokerAdminRequest::Status)
            ));
            assert!(matches!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"engage","reason":"maintenance"}"#
                ),
                Ok(BrokerAdminRequest::Engage { ref reason }) if reason == "maintenance"
            ));
            assert!(matches!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"disengage","reason":"ready"}"#
                ),
                Ok(BrokerAdminRequest::Disengage { ref reason }) if reason == "ready"
            ));
            assert!(matches!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"audit"}"#
                ),
                Ok(BrokerAdminRequest::Audit)
            ));

            assert!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"status","extra":true}"#
                )
                .is_err(),
                "campos desconhecidos em Status devem ser rejeitados"
            );
            assert!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"audit","extra":true}"#
                )
                .is_err(),
                "campos desconhecidos em Audit devem ser rejeitados"
            );
            assert!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"engage","reason":"halt","unexpected":42}"#
                )
                .is_err(),
                "campos desconhecidos em Engage devem ser rejeitados"
            );
            assert!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"disengage","reason":"ready","unexpected":42}"#
                )
                .is_err(),
                "campos desconhecidos em Disengage devem ser rejeitados"
            );
            assert!(
                arkhe_verify_core::from_json_str_strict::<BrokerAdminRequest>(
                    r#"{"command":"engage","reason":"a","reason":"b"}"#
                )
                .is_err(),
                "chaves duplicadas em BrokerAdminRequest devem ser rejeitadas"
            );
        }

        #[tokio::test]
        async fn write_bounded_response_bounds_stalled_peer() {
            let (mut server_side, _stalled_client) =
                UnixStream::pair().expect("UnixStream::pair deve funcionar");
            let large_payload = vec![b'x'; 8 * 1024 * 1024];
            let err =
                write_bounded_response(&mut server_side, &large_payload, Duration::from_millis(50))
                    .await
                    .expect_err("escrita em peer travado deve estourar timeout");
            assert!(
                err.contains("socket write timeout"),
                "erro inesperado para timeout de escrita: {err}"
            );
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::unix_sockets::{
        bind_admin_listener, bind_dispatch_listener, send_admin_command, serve_admin_listener,
        serve_dispatch_listener, MAX_LINE_BYTES,
    };
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    #[derive(Clone)]
    struct DummyPolicyResolver;

    impl PolicyResolver for DummyPolicyResolver {
        fn resolve(&self, _intent: &WorkIntent, _policy: &PolicyBinding) -> PolicyVerdict {
            PolicyVerdict::Allow
        }
    }

    struct DummyAsyncExecutor;

    #[async_trait]
    impl AsyncCapabilityExecutor for DummyAsyncExecutor {
        async fn execute(&self, _intent: &WorkIntent) -> Result<Vec<u8>, String> {
            Err("dummy executor".into())
        }
    }

    fn temp_test_dir(label: &str) -> std::path::PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "arkhe-cap-broker-{label}-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("criar diretório temporário de teste");
        dir
    }

    async fn send_raw_and_read_response(socket_path: &Path, raw: &[u8]) -> String {
        let mut stream = UnixStream::connect(socket_path)
            .await
            .expect("conectar ao socket UDS");
        stream.write_all(raw).await.expect("escrever payload bruto");
        stream.shutdown().await.expect("half-close escrita");
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut out))
            .await
            .expect("resposta do servidor dentro do prazo")
            .expect("ler resposta do servidor");
        String::from_utf8(out).expect("resposta UTF-8 válida")
    }

    #[tokio::test]
    async fn uds_admin_and_dispatch_reject_oversized_slow_and_duplicate_json() {
        let dir = temp_test_dir("hardened-uds");
        let db_path = dir.join("journal.sqlite");
        let admin_sock = dir.join("admin.sock");
        let dispatch_sock = dir.join("dispatch.sock");
        let my_uid = current_effective_uid().expect("ler EUID atual");

        // 1. Fail-closed quando allowed_dispatch_uids está vazio ou limites são zero.
        let unconfigured_state = BrokerDaemonState::open_halted(
            &db_path,
            DummyPolicyResolver,
            DummyAsyncExecutor,
            vec![my_uid],
        )
        .expect("abrir broker fail-closed");
        assert!(
            unconfigured_state.dispatch_listener_config().is_err(),
            "allowed_dispatch_uids vazio deve falhar fechado"
        );
        assert!(BrokerUdsLimits {
            max_concurrent_connections: 0,
            io_timeout: Duration::from_millis(100),
        }
        .validate()
        .is_err());
        assert!(BrokerUdsLimits {
            max_concurrent_connections: 1,
            io_timeout: Duration::ZERO,
        }
        .validate()
        .is_err());

        let state = Arc::new(
            unconfigured_state
                .with_allowed_dispatch_uids(vec![my_uid])
                .expect("configurar allowed_dispatch_uids")
                .with_uds_limits(BrokerUdsLimits {
                    max_concurrent_connections: 4,
                    io_timeout: Duration::from_millis(150),
                })
                .expect("configurar limites UDS"),
        );

        let admin_listener =
            bind_admin_listener(&admin_sock, &state).expect("bind admin listener endurecido");
        let dispatch_listener = bind_dispatch_listener(&dispatch_sock, &state)
            .expect("bind dispatch listener endurecido");

        // Permissões 0o600 obrigatórias em ambos os sockets.
        assert_eq!(
            std::fs::metadata(&admin_sock).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&dispatch_sock)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let admin_task = tokio::spawn(serve_admin_listener(admin_listener, Arc::clone(&state)));
        let dispatch_task = tokio::spawn(serve_dispatch_listener(
            dispatch_listener,
            Arc::clone(&state),
        ));

        // 2. Payload >256 KiB sem '\n' rejeitado em streaming (sem OOM e sem esperar '\n').
        for (label, sock) in [("admin", &admin_sock), ("dispatch", &dispatch_sock)] {
            // 2a. Exatamente MAX_LINE_BYTES + 1 bytes sem '\n' mantendo escrita aberta:
            // o servidor corta imediatamente via take(MAX_LINE_BYTES + 1) e responde erro JSON.
            let mut stream = UnixStream::connect(sock).await.expect("conectar socket");
            let oversized = vec![b'a'; MAX_LINE_BYTES + 1];
            stream
                .write_all(&oversized)
                .await
                .expect("escrever MAX_LINE_BYTES + 1 bytes sem '\\n'");
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut out))
                .await
                .unwrap_or_else(|_| panic!("{label}: oversized sem '\\n' não deve travar"))
                .expect("ler resposta de rejeição oversized");
            let resp_text = String::from_utf8(out).expect("UTF-8");
            assert!(
                resp_text.contains("exceeds maximum size"),
                "{label}: esperado erro de tamanho máximo, obtido: {resp_text}"
            );

            // 2b. Fluxo muito acima do limite (512 KiB sem '\n'): rejeição imediata sem drenar o excesso.
            let mut flood = UnixStream::connect(sock)
                .await
                .expect("conectar socket flood");
            let flood_buf = vec![b'b'; MAX_LINE_BYTES * 2];
            let _ = flood.write_all(&flood_buf).await;
            let mut flood_out = Vec::new();
            let flood_res =
                tokio::time::timeout(Duration::from_secs(2), flood.read_to_end(&mut flood_out))
                    .await
                    .unwrap_or_else(|_| panic!("{label}: flood oversized não deve travar"));
            match flood_res {
                Ok(_) => {
                    let resp_text = String::from_utf8(flood_out).expect("UTF-8");
                    assert!(
                        resp_text.contains("exceeds maximum size") || resp_text.is_empty(),
                        "{label}: resposta inesperada para flood oversized: {resp_text}"
                    );
                }
                Err(e) => {
                    assert_eq!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset,
                        "{label}: erro inesperado ao encerrar flood oversized: {e}"
                    );
                }
            }
        }

        // 3. Peer lento/ocioso (sem '\n') sofre timeout de leitura.
        for (label, sock) in [("admin", &admin_sock), ("dispatch", &dispatch_sock)] {
            let mut slow = UnixStream::connect(sock)
                .await
                .expect("conectar peer lento");
            slow.write_all(b"{\"partial\":")
                .await
                .expect("escrever parcial");
            let mut out = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), slow.read_to_end(&mut out))
                .await
                .unwrap_or_else(|_| panic!("{label}: peer lento deve sofrer timeout"))
                .expect("ler resposta de timeout");
            let resp_text = String::from_utf8(out).expect("UTF-8");
            assert!(
                resp_text.contains("socket read timeout"),
                "{label}: esperado erro de timeout de leitura, obtido: {resp_text}"
            );
        }

        // 4. JSON com chave duplicada e campo extra em BrokerAdminRequest rejeitados.
        let dup_admin_raw = send_raw_and_read_response(
            &admin_sock,
            b"{\"command\":\"status\",\"command\":\"audit\"}\n",
        )
        .await;
        let dup_admin: BrokerAdminResponse =
            serde_json::from_str(dup_admin_raw.trim()).expect("JSON de resposta admin");
        assert!(!dup_admin.ok);
        assert!(
            dup_admin
                .error
                .as_deref()
                .unwrap_or("")
                .contains("invalid admin JSON"),
            "chave duplicada em admin deve ser rejeitada: {dup_admin:?}"
        );

        let extra_field_raw = send_raw_and_read_response(
            &admin_sock,
            b"{\"command\":\"status\",\"unexpected_field\":123}\n",
        )
        .await;
        let extra_field: BrokerAdminResponse =
            serde_json::from_str(extra_field_raw.trim()).expect("JSON de resposta admin");
        assert!(!extra_field.ok);
        assert!(
            extra_field
                .error
                .as_deref()
                .unwrap_or("")
                .contains("invalid admin JSON"),
            "campo extra em BrokerAdminRequest::Status deve ser rejeitado (deny_unknown_fields): {extra_field:?}"
        );

        let extra_engage_raw = send_raw_and_read_response(
            &admin_sock,
            b"{\"command\":\"engage\",\"reason\":\"halt\",\"unexpected_field\":true}\n",
        )
        .await;
        let extra_engage: BrokerAdminResponse =
            serde_json::from_str(extra_engage_raw.trim()).expect("JSON de resposta admin");
        assert!(!extra_engage.ok);
        assert!(
            extra_engage
                .error
                .as_deref()
                .unwrap_or("")
                .contains("invalid admin JSON"),
            "campo extra em BrokerAdminRequest::Engage deve ser rejeitado (deny_unknown_fields): {extra_engage:?}"
        );

        // 5. JSON com chave duplicada em BrokerDispatchRequest rejeitado por from_json_str_strict.
        let dup_dispatch_raw =
            send_raw_and_read_response(&dispatch_sock, b"{\"intent\":1,\"intent\":2}\n").await;
        let dup_dispatch: BrokerDispatchResponse =
            serde_json::from_str(dup_dispatch_raw.trim()).expect("JSON de resposta dispatch");
        assert!(!dup_dispatch.ok);
        assert!(
            dup_dispatch
                .error
                .as_deref()
                .unwrap_or("")
                .contains("invalid dispatch JSON"),
            "chave duplicada em dispatch deve ser rejeitada: {dup_dispatch:?}"
        );

        // 6. Comando admin válido continua funcionando normalmente.
        let ok_status = send_admin_command(&admin_sock, &BrokerAdminRequest::Status)
            .await
            .expect("comando status válido deve responder");
        assert!(ok_status.ok);

        admin_task.abort();
        dispatch_task.abort();
        state.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn uds_dispatch_rejects_unauthorized_uid_and_enforces_semaphore_saturation() {
        let dir = temp_test_dir("uid-and-sem");
        let db_path = dir.join("journal.sqlite");
        let unauth_dispatch_sock = dir.join("dispatch-unauth.sock");
        let sem_admin_sock = dir.join("admin-sem.sock");
        let my_uid = current_effective_uid().expect("ler EUID atual");
        let other_uid = if my_uid == u32::MAX {
            my_uid - 1
        } else {
            my_uid + 1
        };

        // 1. UID não autorizado no socket dispatch é rejeitado pré-spawn via SO_PEERCRED.
        let unauth_state = Arc::new(
            BrokerDaemonState::open_halted(
                &db_path,
                DummyPolicyResolver,
                DummyAsyncExecutor,
                vec![my_uid],
            )
            .expect("abrir broker")
            .with_allowed_dispatch_uids(vec![other_uid])
            .expect("configurar UID distinto")
            .with_uds_limits(BrokerUdsLimits {
                max_concurrent_connections: 2,
                io_timeout: Duration::from_millis(200),
            })
            .expect("configurar limites"),
        );
        let unauth_listener = bind_dispatch_listener(&unauth_dispatch_sock, &unauth_state)
            .expect("bind dispatch com UID distinto");
        let unauth_task = tokio::spawn(serve_dispatch_listener(
            unauth_listener,
            Arc::clone(&unauth_state),
        ));

        let mut client = UnixStream::connect(&unauth_dispatch_sock)
            .await
            .expect("conectar ao socket dispatch não autorizado");
        let mut buf = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(1), client.read_to_end(&mut buf))
            .await
            .expect("peer não autorizado deve ser encerrado imediatamente")
            .expect("ler EOF de rejeição");
        assert_eq!(
            n, 0,
            "UID não autorizado no dispatch não pode receber resposta"
        );
        unauth_task.abort();
        unauth_state.shutdown().await;

        // 2. Saturação do semáforo (max_concurrent_connections = 1) descarta conexão excedente pré-spawn.
        let sem_state = Arc::new(
            BrokerDaemonState::open_halted(
                &db_path,
                DummyPolicyResolver,
                DummyAsyncExecutor,
                vec![my_uid],
            )
            .expect("abrir broker")
            .with_allowed_dispatch_uids(vec![my_uid])
            .expect("configurar dispatch UID")
            .with_uds_limits(BrokerUdsLimits {
                max_concurrent_connections: 1,
                io_timeout: Duration::from_millis(250),
            })
            .expect("configurar semáforo unitário"),
        );
        let sem_listener =
            bind_admin_listener(&sem_admin_sock, &sem_state).expect("bind admin com 1 permit");
        let sem_task = tokio::spawn(serve_admin_listener(sem_listener, Arc::clone(&sem_state)));

        // Peer 1 ocupa o único permit ficando ocioso.
        let mut holder = UnixStream::connect(&sem_admin_sock)
            .await
            .expect("conectar peer 1");
        holder
            .write_all(b"{\"command\":")
            .await
            .expect("escrever início parcial");
        tokio::time::sleep(Duration::from_millis(40)).await;

        // Peer 2 tenta conectar enquanto o semáforo está saturado -> EOF imediato (<120ms).
        let started = std::time::Instant::now();
        let mut rejected = UnixStream::connect(&sem_admin_sock)
            .await
            .expect("conectar peer 2");
        let mut rejected_buf = Vec::new();
        let rejected_n = tokio::time::timeout(
            Duration::from_secs(1),
            rejected.read_to_end(&mut rejected_buf),
        )
        .await
        .expect("peer 2 deve ser rejeitado rapidamente pela saturação do semáforo")
        .expect("ler EOF");
        assert_eq!(rejected_n, 0, "conexão excedente não pode receber dados");
        assert!(
            started.elapsed() < Duration::from_millis(200),
            "rejeição por semáforo deve ser imediata (elapsed={:?})",
            started.elapsed()
        );

        // Após liberar peer 1, novo cliente volta a ser atendido normalmente.
        drop(holder);
        tokio::time::sleep(Duration::from_millis(40)).await;
        let recovered = send_admin_command(&sem_admin_sock, &BrokerAdminRequest::Status)
            .await
            .expect("listener deve voltar a atender após liberação do permit");
        assert!(recovered.ok);

        sem_task.abort();
        sem_state.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
