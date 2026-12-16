//! Fail-closed 5-layer gRPC federation coordinator for `arkhe-runtime`.
//!
//! Orchestrates:
//! 1. `WorkIntent` signature + BLAKE3 canonical digest + protocol version validation
//! 2. mTLS gRPC call to `CognitionService` (`arkhe-agi`)
//! 3. mTLS gRPC call to `FormalVerificationService` (`arkhe-agi-lean-bridge`)
//! 4. `ContainmentGate` authorization (`arkhe-kernel`)
//! 5. Provenance commit to `PgWormGraph` + optional parallel anchoring via `EvidenceAnchorService` (`arkhe-evidence-client`)
//! 6. Execution dispatch (`LiveDispatchPipeline` / `AsyncCapabilityExecutor`)
//! 7. Offline verification of the 5-layer receipt bundle by `arkhe-verify-core::federation`

use crate::control_plane::{BrokerDispatchEnqueue, FencedDispatchJob};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope as CoreEvidenceEnvelope},
    work::{RequestIdentity, WorkIntent as CoreWorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_federation_proto::{
    connect_mtls_channel, ensure_protocol_version, sign_evidence, sign_receipt,
    verify_anchor_response, verify_proposal, verify_verdict, verify_work_intent, AgiVerdictCode,
    AnchorReceiptRequest, CognitionServiceClient, CognitiveProposal, ContractError,
    EvidenceAnchorServiceClient, EvidenceEnvelope as ProtoEvidenceEnvelope, ExecutionReceipt,
    FormalVerdict, FormalVerificationServiceClient, MtlsMaterials, ProposeRequest,
    VerifyProposalRequest, WorkIntent as ProtoWorkIntent, DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::{
    agi_gate::{AgiAuthorizationMetrics, AgiStateMetrics, AgiTransitionMetrics},
    broker::AsyncCapabilityExecutor,
    AuthorizationDecision, ContainmentGate,
};
use arkhe_verify_core::federation::{
    verify_federated_execution_receipt, CognitiveProposalClaim, EvidenceEnvelopeClaim,
    ExecutionReceiptClaim, FederatedIntentClaim, FederatedReceiptBundle, FederatedTrustAnchor,
    FormalVerdictClaim, VerifiedFederatedReceipt,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    env,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use uuid::Uuid;

/// Structured audit event logged for every federation execution or fail-closed block.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationAuditEvent {
    pub event: String,
    pub stage: String,
    pub protocol_version: String,
    pub expected_protocol_version: String,
    pub intent_digest: String,
    pub error_code: Option<String>,
    pub reason: Option<String>,
    pub latency_ms: u64,
}

impl FederationAuditEvent {
    fn emit(&self) {
        if let Ok(line) = serde_json::to_string(self) {
            println!("{line}");
        }
    }
}

/// Optional endpoint configuration for parallel TEE receipt anchoring (`arkhe-evidence-service`).
#[derive(Debug, Clone)]
pub struct EvidenceAnchorEndpoint {
    pub url: String,
    pub server_domain: String,
    pub verifying_key: VerifyingKey,
}

/// Fail-closed configuration for the 5-layer mTLS gRPC federation mesh.
#[derive(Debug, Clone)]
pub struct FederationConfig {
    pub cognition_url: String,
    pub cognition_server_domain: String,
    pub cognition_verifying_key: VerifyingKey,
    pub verifier_url: String,
    pub verifier_server_domain: String,
    pub verifier_verifying_key: VerifyingKey,
    pub evidence_anchor: Option<EvidenceAnchorEndpoint>,
    pub gateway_verifying_key: VerifyingKey,
    pub runtime_signing_key: SigningKey,
    pub mtls: MtlsMaterials,
    pub tenant_id: String,
    pub rpc_timeout: Duration,
}

fn decode_verifying_key_env(var: &str) -> Result<VerifyingKey, String> {
    let raw =
        env::var(var).map_err(|_| format!("FAIL_CLOSED: {var} is required for federation"))?;
    let bytes =
        hex::decode(raw.trim()).map_err(|e| format!("FAIL_CLOSED: invalid hex in {var}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {var} must be 32 bytes (64 hex chars)"))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| format!("FAIL_CLOSED: invalid Ed25519 verifying key in {var}: {e}"))
}

fn decode_signing_key_env(var: &str) -> Result<SigningKey, String> {
    let raw =
        env::var(var).map_err(|_| format!("FAIL_CLOSED: {var} is required for federation"))?;
    let bytes =
        hex::decode(raw.trim()).map_err(|e| format!("FAIL_CLOSED: invalid hex in {var}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {var} must be 32 bytes (64 hex chars)"))?;
    Ok(SigningKey::from_bytes(&arr))
}

impl FederationConfig {
    /// Loads federation configuration from environment variables.
    /// Returns `Ok(None)` when `ARKHE_COGNITION_GRPC_URL` is unset.
    /// Fails closed (`Err`) if federation is enabled but any required mTLS/key variable is missing.
    pub fn from_env(tenant_id: &str) -> Result<Option<Self>, String> {
        let Ok(cognition_url) = env::var("ARKHE_COGNITION_GRPC_URL") else {
            return Ok(None);
        };
        if cognition_url.trim().is_empty() {
            return Ok(None);
        }

        let verifier_url = env::var("ARKHE_VERIFIER_GRPC_URL").map_err(|_| {
            "FAIL_CLOSED: ARKHE_VERIFIER_GRPC_URL is required when federation is enabled"
        })?;
        let cognition_server_domain = env::var("ARKHE_COGNITION_SERVER_DOMAIN")
            .unwrap_or_else(|_| "cognition.arkhe.local".into());
        let verifier_server_domain = env::var("ARKHE_VERIFIER_SERVER_DOMAIN")
            .unwrap_or_else(|_| "verifier.arkhe.local".into());

        let ca_path = env::var("ARKHE_FEDERATION_MTLS_CA_CERT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_CA_CERT is required")?;
        let cert_path = env::var("ARKHE_FEDERATION_MTLS_CERT")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_CERT is required")?;
        let key_path = env::var("ARKHE_FEDERATION_MTLS_KEY")
            .map_err(|_| "FAIL_CLOSED: ARKHE_FEDERATION_MTLS_KEY is required")?;

        let mtls = MtlsMaterials {
            ca_cert_pem: std::fs::read(&ca_path)
                .map_err(|e| format!("FAIL_CLOSED: failed to read {ca_path}: {e}"))?,
            cert_pem: std::fs::read(&cert_path)
                .map_err(|e| format!("FAIL_CLOSED: failed to read {cert_path}: {e}"))?,
            key_pem: std::fs::read(&key_path)
                .map_err(|e| format!("FAIL_CLOSED: failed to read {key_path}: {e}"))?,
        };

        let cognition_verifying_key = decode_verifying_key_env("ARKHE_COGNITION_PUBKEY_HEX")?;
        let verifier_verifying_key = decode_verifying_key_env("ARKHE_VERIFIER_PUBKEY_HEX")?;
        let gateway_verifying_key = decode_verifying_key_env("ARKHE_GATEWAY_PUBKEY_HEX")?;
        let runtime_signing_key = decode_signing_key_env("ARKHE_RUNTIME_SIGNING_KEY_HEX")?;

        let evidence_anchor = match env::var("ARKHE_EVIDENCE_ANCHOR_GRPC_URL") {
            Ok(url) if !url.trim().is_empty() => Some(EvidenceAnchorEndpoint {
                url,
                server_domain: env::var("ARKHE_EVIDENCE_ANCHOR_SERVER_DOMAIN")
                    .unwrap_or_else(|_| "anchor.arkhe.local".into()),
                verifying_key: decode_verifying_key_env("ARKHE_EVIDENCE_ANCHOR_PUBKEY_HEX")?,
            }),
            _ => None,
        };

        let rpc_timeout = env::var("ARKHE_FEDERATION_TIMEOUT_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_RPC_TIMEOUT);

        Ok(Some(Self {
            cognition_url,
            cognition_server_domain,
            cognition_verifying_key,
            verifier_url,
            verifier_server_domain,
            verifier_verifying_key,
            evidence_anchor,
            gateway_verifying_key,
            runtime_signing_key,
            mtls,
            tenant_id: tenant_id.to_string(),
            rpc_timeout,
        }))
    }
}

/// Fail-closed errors returned when any layer of the federated pipeline rejects or fails.
#[derive(Debug, Error)]
pub enum FederationError {
    #[error("FAIL_CLOSED: protocol version mismatch: expected '{expected}', got '{actual}'")]
    ProtocolVersionMismatch { expected: String, actual: String },
    #[error("FAIL_CLOSED: cryptographic contract verification failed at {stage}: {reason}")]
    ContractRejected { stage: &'static str, reason: String },
    #[error("FAIL_CLOSED: upstream service unavailable at {stage}: {reason}")]
    ServiceUnavailable { stage: &'static str, reason: String },
    #[error("FAIL_CLOSED: formal verification rejected proposal (code={code}, reason={reason})")]
    FormalVerdictRejected { code: i32, reason: String },
    #[error("FAIL_CLOSED: containment gate rejected work: {0}")]
    ContainmentRejected(String),
    #[error("FAIL_CLOSED: evidence persistence failed: {0}")]
    EvidenceCommitFailed(String),
    #[error("FAIL_CLOSED: execution dispatch failed: {0}")]
    ExecutionFailed(String),
    #[error("FAIL_CLOSED: offline receipt verification failed: {0}")]
    ReceiptVerificationFailed(String),
}

impl FederationError {
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::ProtocolVersionMismatch { .. } => "PROTOCOL_VERSION_MISMATCH",
            Self::ContractRejected { .. } => "CONTRACT_REJECTED",
            Self::ServiceUnavailable { .. } => "SERVICE_UNAVAILABLE",
            Self::FormalVerdictRejected { .. } => "FORMAL_VERDICT_REJECTED",
            Self::ContainmentRejected(_) => "CONTAINMENT_REJECTED",
            Self::EvidenceCommitFailed(_) => "EVIDENCE_COMMIT_FAILED",
            Self::ExecutionFailed(_) => "EXECUTION_FAILED",
            Self::ReceiptVerificationFailed(_) => "RECEIPT_VERIFICATION_FAILED",
        }
    }
}

/// Complete verified outcome of a 5-layer federated execution.
#[derive(Debug, Clone)]
pub struct FederatedExecutionOutcome {
    pub bundle: FederatedReceiptBundle,
    pub verified: VerifiedFederatedReceipt,
    pub evidence_anchor_digest: Option<[u8; 32]>,
    pub latency_ms: u64,
    pub audit_event: FederationAuditEvent,
}

/// Verified outcome of a 5-layer federated admission enqueued for `AsyncDaemon` execution.
#[derive(Debug, Clone)]
pub struct FederatedEnqueuedOutcome {
    pub operation_id: String,
    pub state: String,
    pub fence: i64,
    pub authorization_ref: String,
    pub admission_digest: String,
    pub intent_digest: [u8; 32],
    pub proposal_digest: [u8; 32],
    pub verdict_digest: [u8; 32],
    pub evidence_digest: [u8; 32],
    pub latency_ms: u64,
    pub audit_event: FederationAuditEvent,
}

struct PreparedFederatedWork {
    started: Instant,
    intent: ProtoWorkIntent,
    core_intent: CoreWorkIntent,
    proposal: CognitiveProposal,
    verdict: FormalVerdict,
    intent_digest: [u8; 32],
    proposal_digest: [u8; 32],
    verdict_digest: [u8; 32],
    committed_record_hash: Digest32,
}

/// Coordinator executing the 5-layer mTLS gRPC pipeline in fail-closed mode.
pub struct FederationCoordinator {
    config: FederationConfig,
}

impl FederationCoordinator {
    #[must_use]
    pub fn new(config: FederationConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &FederationConfig {
        &self.config
    }

    async fn record_block<S: EvidenceCommitter>(
        &self,
        store: &S,
        intent_digest: [u8; 32],
        policy_digest: Digest32,
        stage: &str,
        error_code: &str,
        reason: &str,
        protocol_version: &str,
        started: Instant,
    ) {
        let block_payload = Digest32::blake3(
            b"AKG:FEDERATION:BLOCKED:v1\0",
            format!("{stage}:{error_code}:{reason}").as_bytes(),
        );
        let record_hash = Digest32::blake3(
            b"AKG:FEDERATION:BLOCK-RECORD:v1\0",
            &[intent_digest.as_slice(), block_payload.0.as_slice()].concat(),
        );
        let _ = store
            .append_verified(CoreEvidenceEnvelope {
                record_hash,
                kind: "federation-blocked".into(),
                subject: Digest32(intent_digest),
                payload_digest: block_payload,
                policy_digest: Some(policy_digest),
                causal_parents: vec![],
            })
            .await;

        let audit = FederationAuditEvent {
            event: "federation.blocked".into(),
            stage: stage.into(),
            protocol_version: protocol_version.into(),
            expected_protocol_version: PROTOCOL_VERSION.into(),
            intent_digest: hex::encode(intent_digest),
            error_code: Some(error_code.into()),
            reason: Some(reason.into()),
            latency_ms: started.elapsed().as_millis() as u64,
        };
        audit.emit();
    }

    /// Executes Layers 1–4 (`WorkIntent` -> `CognitionService` -> `FormalVerificationService` ->
    /// `ContainmentGate` -> `PgWormGraph` provenance commit) in fail-closed mode.
    async fn prepare_federated_work<R: PolicyResolver, S: EvidenceCommitter>(
        &self,
        gate: &ContainmentGate<R>,
        store: &S,
        policy: &PolicyBinding,
        intent: ProtoWorkIntent,
    ) -> Result<PreparedFederatedWork, FederationError> {
        let started = Instant::now();
        let claimed_version = intent.protocol_version.clone();

        // Layer 1: Validate protocol version, canonical BLAKE3 digest, and Ed25519 signature.
        let intent_digest =
            match verify_work_intent(&intent, &self.config.gateway_verifying_key) {
                Ok(d) => d,
                Err(ContractError::ProtocolVersionMismatch { expected, actual }) => {
                    let fallback_digest =
                        Digest32::blake3(b"AKG:FEDERATION:FALLBACK:v1\0", intent.prompt.as_bytes())
                            .0;
                    let err = FederationError::ProtocolVersionMismatch { expected, actual };
                    self.record_block(
                        store,
                        fallback_digest,
                        policy.policy_digest,
                        "gateway_intent",
                        err.error_code(),
                        &err.to_string(),
                        &claimed_version,
                        started,
                    )
                    .await;
                    return Err(err);
                }
                Err(e) => {
                    let fallback_digest =
                        Digest32::blake3(b"AKG:FEDERATION:FALLBACK:v1\0", intent.prompt.as_bytes())
                            .0;
                    let err = FederationError::ContractRejected {
                        stage: "gateway_intent",
                        reason: e.to_string(),
                    };
                    self.record_block(
                        store,
                        fallback_digest,
                        policy.policy_digest,
                        "gateway_intent",
                        err.error_code(),
                        &err.to_string(),
                        &claimed_version,
                        started,
                    )
                    .await;
                    return Err(err);
                }
            };

        // Layer 2: Call CognitionService over mTLS with strict timeout.
        let cog_channel = match connect_mtls_channel(
            &self.config.cognition_url,
            &self.config.cognition_server_domain,
            &self.config.mtls,
            self.config.rpc_timeout,
        )
        .await
        {
            Ok(ch) => ch,
            Err(e) => {
                let err = FederationError::ServiceUnavailable {
                    stage: "cognition",
                    reason: e.to_string(),
                };
                self.record_block(
                    store,
                    intent_digest,
                    policy.policy_digest,
                    "cognition",
                    err.error_code(),
                    &err.to_string(),
                    &claimed_version,
                    started,
                )
                .await;
                return Err(err);
            }
        };
        let mut cog_client = CognitionServiceClient::new(cog_channel);
        let mut cog_req = tonic::Request::new(ProposeRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
        });
        cog_req.set_timeout(self.config.rpc_timeout);

        let cog_resp = match cog_client.propose(cog_req).await {
            Ok(resp) => resp.into_inner(),
            Err(status) => {
                let err = FederationError::ServiceUnavailable {
                    stage: "cognition",
                    reason: status.to_string(),
                };
                self.record_block(
                    store,
                    intent_digest,
                    policy.policy_digest,
                    "cognition",
                    err.error_code(),
                    &err.to_string(),
                    &claimed_version,
                    started,
                )
                .await;
                return Err(err);
            }
        };
        if let Err(ContractError::ProtocolVersionMismatch { expected, actual }) =
            ensure_protocol_version(&cog_resp.protocol_version)
        {
            let err = FederationError::ProtocolVersionMismatch { expected, actual };
            self.record_block(
                store,
                intent_digest,
                policy.policy_digest,
                "cognition",
                err.error_code(),
                &err.to_string(),
                &cog_resp.protocol_version,
                started,
            )
            .await;
            return Err(err);
        }
        let proposal = match cog_resp.proposal {
            Some(p) => p,
            None => {
                let err = FederationError::ContractRejected {
                    stage: "cognition",
                    reason: "missing CognitiveProposal in response".into(),
                };
                self.record_block(
                    store,
                    intent_digest,
                    policy.policy_digest,
                    "cognition",
                    err.error_code(),
                    &err.to_string(),
                    &cog_resp.protocol_version,
                    started,
                )
                .await;
                return Err(err);
            }
        };
        let proposal_digest =
            match verify_proposal(&proposal, &self.config.cognition_verifying_key) {
                Ok(d) => d,
                Err(ContractError::ProtocolVersionMismatch { expected, actual }) => {
                    let err = FederationError::ProtocolVersionMismatch { expected, actual };
                    self.record_block(
                        store,
                        intent_digest,
                        policy.policy_digest,
                        "cognition",
                        err.error_code(),
                        &err.to_string(),
                        &proposal.protocol_version,
                        started,
                    )
                    .await;
                    return Err(err);
                }
                Err(e) => {
                    let err = FederationError::ContractRejected {
                        stage: "cognition",
                        reason: e.to_string(),
                    };
                    self.record_block(
                        store,
                        intent_digest,
                        policy.policy_digest,
                        "cognition",
                        err.error_code(),
                        &err.to_string(),
                        &proposal.protocol_version,
                        started,
                    )
                    .await;
                    return Err(err);
                }
            };
        if proposal.intent_digest.as_slice() != intent_digest.as_slice() {
            let err = FederationError::ContractRejected {
                stage: "cognition",
                reason: "proposal.intent_digest mismatch".into(),
            };
            self.record_block(
                store,
                intent_digest,
                policy.policy_digest,
                "cognition",
                err.error_code(),
                &err.to_string(),
                &proposal.protocol_version,
                started,
            )
            .await;
            return Err(err);
        }

        // Layer 3: Call FormalVerificationService (Lean 4 bridge) over mTLS with strict timeout.
        let ver_channel = match connect_mtls_channel(
            &self.config.verifier_url,
            &self.config.verifier_server_domain,
            &self.config.mtls,
            self.config.rpc_timeout,
        )
        .await
        {
            Ok(ch) => ch,
            Err(e) => {
                let err = FederationError::ServiceUnavailable {
                    stage: "formal_verification",
                    reason: e.to_string(),
                };
                self.record_block(
                    store,
                    intent_digest,
                    policy.policy_digest,
                    "formal_verification",
                    err.error_code(),
                    &err.to_string(),
                    PROTOCOL_VERSION,
                    started,
                )
                .await;
                return Err(err);
            }
        };
        let mut ver_client = FormalVerificationServiceClient::new(ver_channel);
        let mut ver_req = tonic::Request::new(VerifyProposalRequest {
            protocol_version: PROTOCOL_VERSION.into(),
            intent: Some(intent.clone()),
            proposal: Some(proposal.clone()),
        });
        ver_req.set_timeout(self.config.rpc_timeout);

        let ver_resp = match ver_client.verify_proposal(ver_req).await {
            Ok(resp) => resp.into_inner(),
            Err(status) => {
                let err = FederationError::ServiceUnavailable {
                    stage: "formal_verification",
                    reason: status.to_string(),
                };
                self.record_block(
                    store,
                    intent_digest,
                    policy.policy_digest,
                    "formal_verification",
                    err.error_code(),
                    &err.to_string(),
                    PROTOCOL_VERSION,
                    started,
                )
                .await;
                return Err(err);
            }
        };
        if let Err(ContractError::ProtocolVersionMismatch { expected, actual }) =
            ensure_protocol_version(&ver_resp.protocol_version)
        {
            let err = FederationError::ProtocolVersionMismatch { expected, actual };
            self.record_block(
                store,
                intent_digest,
                policy.policy_digest,
                "formal_verification",
                err.error_code(),
                &err.to_string(),
                &ver_resp.protocol_version,
                started,
            )
            .await;
            return Err(err);
        }
        let verdict = match ver_resp.verdict {
            Some(v) => v,
            None => {
                let err = FederationError::ContractRejected {
                    stage: "formal_verification",
                    reason: "missing FormalVerdict in response".into(),
                };
                self.record_block(
                    store,
                    intent_digest,
                    policy.policy_digest,
                    "formal_verification",
                    err.error_code(),
                    &err.to_string(),
                    &ver_resp.protocol_version,
                    started,
                )
                .await;
                return Err(err);
            }
        };
        let verdict_digest =
            match verify_verdict(&verdict, &self.config.verifier_verifying_key) {
                Ok(d) => d,
                Err(ContractError::ProtocolVersionMismatch { expected, actual }) => {
                    let err = FederationError::ProtocolVersionMismatch { expected, actual };
                    self.record_block(
                        store,
                        intent_digest,
                        policy.policy_digest,
                        "formal_verification",
                        err.error_code(),
                        &err.to_string(),
                        &verdict.protocol_version,
                        started,
                    )
                    .await;
                    return Err(err);
                }
                Err(e) => {
                    let err = FederationError::ContractRejected {
                        stage: "formal_verification",
                        reason: e.to_string(),
                    };
                    self.record_block(
                        store,
                        intent_digest,
                        policy.policy_digest,
                        "formal_verification",
                        err.error_code(),
                        &err.to_string(),
                        &verdict.protocol_version,
                        started,
                    )
                    .await;
                    return Err(err);
                }
            };
        if verdict.intent_digest.as_slice() != intent_digest.as_slice()
            || verdict.proposal_digest.as_slice() != proposal_digest.as_slice()
        {
            let err = FederationError::ContractRejected {
                stage: "formal_verification",
                reason: "FormalVerdict causal digest binding mismatch".into(),
            };
            self.record_block(
                store,
                intent_digest,
                policy.policy_digest,
                "formal_verification",
                err.error_code(),
                &err.to_string(),
                &verdict.protocol_version,
                started,
            )
            .await;
            return Err(err);
        }
        if !verdict.approved || verdict.verdict_code != AgiVerdictCode::Ok as i32 {
            let err = FederationError::FormalVerdictRejected {
                code: verdict.verdict_code,
                reason: verdict.reason.clone(),
            };
            self.record_block(
                store,
                intent_digest,
                policy.policy_digest,
                "formal_verification",
                err.error_code(),
                &err.to_string(),
                &verdict.protocol_version,
                started,
            )
            .await;
            return Err(err);
        }

        // Layer 4: ContainmentGate + Provenance commit (PgWormGraph / EvidenceCommitter).
        let core_intent =
            proto_to_core_intent(&intent).map_err(|reason| FederationError::ContractRejected {
                stage: "containment",
                reason,
            })?;
        let worker_record = WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: proposal.model_id.clone(),
            module_version: PROTOCOL_VERSION.into(),
            input_digest: core_intent.digest(),
            output_digest: core_intent.parameters_digest,
            evidence_refs: vec![Digest32(proposal_digest), Digest32(verdict_digest)],
            confidence_bps: Some(proposal.confidence_bps.min(10_000) as u16),
            uncertainty_note: Some(format!("formal_verdict={}", verdict.reason)),
            execution_id: proposal.proposal_id.clone(),
        };

        let next_state = AgiStateMetrics {
            safety_e6: proposal.safety_e6,
            utility_e6: proposal.utility_e6,
            capability_e6: proposal.capability_e6,
        };
        let cap_gap = 1_000_000u64.saturating_sub(proposal.capability_e6);
        let min_step = cap_gap.div_ceil(9);
        let prev_state = AgiStateMetrics {
            safety_e6: proposal.safety_e6,
            utility_e6: proposal.utility_e6,
            capability_e6: proposal.capability_e6.saturating_sub(min_step),
        };
        let agi_metrics = AgiAuthorizationMetrics {
            transition: AgiTransitionMetrics {
                prev: prev_state,
                prev_violations: 0,
                next: next_state,
                next_violations: 0,
            },
            perturbed: None,
            rsi_step_delta: None,
        };
        let authorization_ref = match gate.authorize_with_metrics(
            &core_intent,
            Some(&worker_record),
            policy,
            &agi_metrics,
        ) {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                let err = FederationError::ContainmentRejected(reason);
                self.record_block(
                    store,
                    intent_digest,
                    policy.policy_digest,
                    "containment",
                    err.error_code(),
                    &err.to_string(),
                    PROTOCOL_VERSION,
                    started,
                )
                .await;
                return Err(err);
            }
        };

        let committed_record_hash = store
            .append_verified(CoreEvidenceEnvelope {
                record_hash: authorization_ref,
                kind: "work-authorization".into(),
                subject: Digest32(intent_digest),
                payload_digest: Digest32(proposal_digest),
                policy_digest: Some(policy.policy_digest),
                causal_parents: vec![Digest32(verdict_digest)],
            })
            .await
            .map_err(FederationError::EvidenceCommitFailed)?;

        Ok(PreparedFederatedWork {
            started,
            intent,
            core_intent,
            proposal,
            verdict,
            intent_digest,
            proposal_digest,
            verdict_digest,
            committed_record_hash,
        })
    }

    /// Executes Layers 1–4 and enqueues a [`FencedDispatchJob`] onto [`BrokerDispatchEnqueue`]
    /// for isolated `arkhe-broker-daemon` execution (`AsyncDaemon` mode).
    pub async fn enqueue_federated_work<
        R: PolicyResolver,
        S: EvidenceCommitter,
        Q: BrokerDispatchEnqueue + ?Sized,
    >(
        &self,
        gate: &ContainmentGate<R>,
        store: &S,
        queue: &Q,
        tenant_id: &str,
        policy: &PolicyBinding,
        intent: ProtoWorkIntent,
    ) -> Result<FederatedEnqueuedOutcome, FederationError> {
        let prepared = self
            .prepare_federated_work(gate, store, policy, intent)
            .await?;
        let op_id = prepared.core_intent.operation_id();
        let action = format!("{:?}", prepared.core_intent.intent_type);
        let scope = prepared.core_intent.target.to_hex();
        let required_channels = vec!["Network".to_string()];
        let payload = serde_json::json!({
            "intent_digest": hex::encode(prepared.intent_digest),
            "proposal_digest": hex::encode(prepared.proposal_digest),
            "verdict_digest": hex::encode(prepared.verdict_digest),
            "parameters_digest": prepared.core_intent.parameters_digest.to_hex(),
            "target": scope,
            "claimed_created_at": prepared.core_intent.claimed_created_at,
        });
        let effective_tenant = if tenant_id.trim().is_empty() {
            self.config.tenant_id.as_str()
        } else {
            tenant_id
        };
        let admission_digest = FencedDispatchJob::compute_admission_digest(
            effective_tenant,
            &prepared.core_intent.requested_by,
            op_id,
            policy.policy_digest,
            prepared.committed_record_hash,
            &action,
            &scope,
            &required_channels,
            &payload,
        );
        let job = FencedDispatchJob {
            tenant_id: effective_tenant.to_owned(),
            requested_by: prepared.core_intent.requested_by.clone(),
            operation_id: op_id,
            policy_digest: policy.policy_digest,
            authorization_ref: prepared.committed_record_hash,
            action,
            scope,
            required_channels,
            payload,
            admission_digest,
            closed_mandate: None,
            authenticated_nonce: None,
        };
        let enqueued = queue
            .enqueue(&job)
            .await
            .map_err(FederationError::ExecutionFailed)?;

        let latency_ms = prepared.started.elapsed().as_millis() as u64;
        tracing::info!(
            tenant_id = %effective_tenant,
            operation_id = %enqueued.operation_id,
            fence = enqueued.fence,
            state = %enqueued.state,
            intent_digest = %hex::encode(prepared.intent_digest),
            "enfileirado trabalho federado na fila AsyncDaemon"
        );
        let audit_event = FederationAuditEvent {
            event: "federation.enqueued".into(),
            stage: "enqueued".into(),
            protocol_version: PROTOCOL_VERSION.into(),
            expected_protocol_version: PROTOCOL_VERSION.into(),
            intent_digest: hex::encode(prepared.intent_digest),
            error_code: None,
            reason: None,
            latency_ms,
        };
        audit_event.emit();

        Ok(FederatedEnqueuedOutcome {
            operation_id: enqueued.operation_id,
            state: enqueued.state,
            fence: enqueued.fence,
            authorization_ref: enqueued.authorization_ref,
            admission_digest: enqueued.admission_digest,
            intent_digest: prepared.intent_digest,
            proposal_digest: prepared.proposal_digest,
            verdict_digest: prepared.verdict_digest,
            evidence_digest: prepared.committed_record_hash.0,
            latency_ms,
            audit_event,
        })
    }

    /// Executes the full 5-layer pipeline:
    /// `WorkIntent` -> `CognitionService` -> `FormalVerificationService` ->
    /// `ContainmentGate` -> `PgWormGraph` (+ optional `EvidenceAnchorService`) ->
    /// `AsyncCapabilityExecutor` -> `arkhe-verify-core::federation`.
    pub async fn execute_federated_work<
        R: PolicyResolver,
        S: EvidenceCommitter,
        E: AsyncCapabilityExecutor + ?Sized,
    >(
        &self,
        gate: &ContainmentGate<R>,
        store: &S,
        executor: &E,
        policy: &PolicyBinding,
        intent: ProtoWorkIntent,
    ) -> Result<FederatedExecutionOutcome, FederationError> {
        let PreparedFederatedWork {
            started,
            intent,
            core_intent,
            proposal,
            verdict,
            intent_digest,
            proposal_digest,
            verdict_digest,
            committed_record_hash,
        } = self
            .prepare_federated_work(gate, store, policy, intent)
            .await?;

        // Layer 5: Execution dispatch.
        let exec_output = executor
            .execute(&core_intent)
            .await
            .map_err(FederationError::ExecutionFailed)?;
        let exec_output_digest = Digest32::blake3(b"AKG:RUNTIME:RECEIPT:v1\0", &exec_output);
        let executed_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);

        let mut proto_evidence = ProtoEvidenceEnvelope {
            protocol_version: PROTOCOL_VERSION.into(),
            record_hash: committed_record_hash.0.to_vec(),
            kind: "work-authorization".into(),
            subject_digest: intent_digest.to_vec(),
            payload_digest: proposal_digest.to_vec(),
            policy_digest: policy.policy_digest.0.to_vec(),
            causal_parents: vec![verdict_digest.to_vec()],
            tenant_id: self.config.tenant_id.clone(),
            anchored_checkpoint_hash: Vec::new(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_evidence(&mut proto_evidence, &self.config.runtime_signing_key);

        let mut proto_receipt = ExecutionReceipt {
            protocol_version: PROTOCOL_VERSION.into(),
            receipt_id: format!("rcpt-{}", Uuid::new_v4()),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_digest: verdict_digest.to_vec(),
            evidence_record_hash: committed_record_hash.0.to_vec(),
            policy_digest: policy.policy_digest.0.to_vec(),
            operation_id: core_intent.operation_id().0.to_vec(),
            execution_output_digest: exec_output_digest.0.to_vec(),
            evidence_anchor_digest: Vec::new(),
            status: "EXECUTED".into(),
            executed_at_unix,
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        sign_receipt(&mut proto_receipt, &self.config.runtime_signing_key);

        // Optional parallel anchoring in arkhe-evidence-service via arkhe-evidence-client gRPC adapter.
        let mut evidence_anchor_digest = None;
        if let Some(anchor_cfg) = &self.config.evidence_anchor {
            let anchor_ch = connect_mtls_channel(
                &anchor_cfg.url,
                &anchor_cfg.server_domain,
                &self.config.mtls,
                self.config.rpc_timeout,
            )
            .await
            .map_err(|e| FederationError::ServiceUnavailable {
                stage: "evidence_anchor",
                reason: e.to_string(),
            })?;
            let mut anchor_client = EvidenceAnchorServiceClient::new(anchor_ch);
            let mut anchor_req = tonic::Request::new(AnchorReceiptRequest {
                protocol_version: PROTOCOL_VERSION.into(),
                envelope: Some(proto_evidence.clone()),
                receipt: Some(proto_receipt.clone()),
            });
            anchor_req.set_timeout(self.config.rpc_timeout);

            let anchor_resp = anchor_client
                .anchor_receipt(anchor_req)
                .await
                .map_err(|e| FederationError::ServiceUnavailable {
                    stage: "evidence_anchor",
                    reason: e.to_string(),
                })?
                .into_inner();
            verify_anchor_response(&anchor_resp, &anchor_cfg.verifying_key).map_err(|e| {
                FederationError::ContractRejected {
                    stage: "evidence_anchor",
                    reason: e.to_string(),
                }
            })?;
            let anchor_hash: [u8; 32] = anchor_resp
                .anchor_record_hash
                .as_slice()
                .try_into()
                .map_err(|_| FederationError::ContractRejected {
                    stage: "evidence_anchor",
                    reason: "invalid anchor_record_hash length".into(),
                })?;
            evidence_anchor_digest = Some(anchor_hash);
            proto_evidence.anchored_checkpoint_hash = anchor_resp.checkpoint_root;
            sign_evidence(&mut proto_evidence, &self.config.runtime_signing_key);
            proto_receipt.evidence_anchor_digest = anchor_hash.to_vec();
            sign_receipt(&mut proto_receipt, &self.config.runtime_signing_key);
        }

        // Offline verification via arkhe-verify-core::federation.
        let bundle = build_verify_bundle(
            &intent,
            &proposal,
            &verdict,
            &proto_evidence,
            &proto_receipt,
        );
        let trust = FederatedTrustAnchor {
            gateway_key: self.config.gateway_verifying_key,
            cognition_key: self.config.cognition_verifying_key,
            verifier_key: self.config.verifier_verifying_key,
            runtime_key: self.config.runtime_signing_key.verifying_key(),
            expected_policy_digest: policy.policy_digest.0,
        };
        let verified = verify_federated_execution_receipt(&bundle, &trust)
            .map_err(|e| FederationError::ReceiptVerificationFailed(e.to_string()))?;

        let latency_ms = started.elapsed().as_millis() as u64;
        let audit_event = FederationAuditEvent {
            event: "federation.executed".into(),
            stage: "complete".into(),
            protocol_version: PROTOCOL_VERSION.into(),
            expected_protocol_version: PROTOCOL_VERSION.into(),
            intent_digest: hex::encode(intent_digest),
            error_code: None,
            reason: None,
            latency_ms,
        };
        audit_event.emit();

        Ok(FederatedExecutionOutcome {
            bundle,
            verified,
            evidence_anchor_digest,
            latency_ms,
            audit_event,
        })
    }
}

fn parse_intent_type(raw: &str) -> Result<WorkIntentType, String> {
    match raw {
        "Publish" => Ok(WorkIntentType::Publish),
        "ApproveExpense" => Ok(WorkIntentType::ApproveExpense),
        "Hire" => Ok(WorkIntentType::Hire),
        "Fire" => Ok(WorkIntentType::Fire),
        "SignContract" => Ok(WorkIntentType::SignContract),
        "ReleaseSoftware" => Ok(WorkIntentType::ReleaseSoftware),
        "DraftDocument" => Ok(WorkIntentType::DraftDocument),
        "QueryKnowledgeBase" => Ok(WorkIntentType::QueryKnowledgeBase),
        "Simulate" => Ok(WorkIntentType::Simulate),
        "TriageReport" => Ok(WorkIntentType::TriageReport),
        "AgentRegistration" => Ok(WorkIntentType::AgentRegistration),
        "CommunityJoin" => Ok(WorkIntentType::CommunityJoin),
        "CommunityPost" => Ok(WorkIntentType::CommunityPost),
        "Implement" => Ok(WorkIntentType::Implement),
        other => Err(format!("unknown WorkIntentType '{other}'")),
    }
}

fn to_digest32(bytes: &[u8], field: &str) -> Result<Digest32, String> {
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("invalid 32-byte digest for {field}"))?;
    Ok(Digest32(arr))
}

fn proto_to_core_intent(msg: &ProtoWorkIntent) -> Result<CoreWorkIntent, String> {
    let mut context_refs = Vec::with_capacity(msg.context_refs.len());
    for r in &msg.context_refs {
        context_refs.push(to_digest32(r, "context_refs")?);
    }
    Ok(CoreWorkIntent {
        requested_by: msg.requested_by.clone(),
        intent_type: parse_intent_type(&msg.intent_type)?,
        target: to_digest32(&msg.target_digest, "target_digest")?,
        parameters_digest: to_digest32(&msg.parameters_digest, "parameters_digest")?,
        context: vec![],
        context_refs,
        request_identity: RequestIdentity(to_digest32(&msg.request_identity, "request_identity")?),
        claimed_created_at: msg.claimed_created_at,
    })
}

fn build_verify_bundle(
    intent: &ProtoWorkIntent,
    proposal: &CognitiveProposal,
    verdict: &FormalVerdict,
    evidence: &ProtoEvidenceEnvelope,
    receipt: &ExecutionReceipt,
) -> FederatedReceiptBundle {
    FederatedReceiptBundle {
        intent: FederatedIntentClaim {
            protocol_version: intent.protocol_version.clone(),
            requested_by: intent.requested_by.clone(),
            intent_type: intent.intent_type.clone(),
            target_digest: intent.target_digest.clone(),
            parameters_digest: intent.parameters_digest.clone(),
            context_refs: intent.context_refs.clone(),
            request_identity: intent.request_identity.clone(),
            claimed_created_at: intent.claimed_created_at,
            prompt: intent.prompt.clone(),
            canonical_digest: intent.canonical_digest.clone(),
            signer_public_key: intent.signer_public_key.clone(),
            signature: intent.signature.clone(),
        },
        proposal: CognitiveProposalClaim {
            protocol_version: proposal.protocol_version.clone(),
            proposal_id: proposal.proposal_id.clone(),
            intent_digest: proposal.intent_digest.clone(),
            plan_steps: proposal.plan_steps.clone(),
            proposed_output: proposal.proposed_output.clone(),
            output_digest: proposal.output_digest.clone(),
            safety_e6: proposal.safety_e6,
            utility_e6: proposal.utility_e6,
            capability_e6: proposal.capability_e6,
            confidence_bps: proposal.confidence_bps,
            model_id: proposal.model_id.clone(),
            created_at_unix: proposal.created_at_unix,
            canonical_digest: proposal.canonical_digest.clone(),
            signer_public_key: proposal.signer_public_key.clone(),
            signature: proposal.signature.clone(),
        },
        verdict: FormalVerdictClaim {
            protocol_version: verdict.protocol_version.clone(),
            verdict_id: verdict.verdict_id.clone(),
            intent_digest: verdict.intent_digest.clone(),
            proposal_digest: verdict.proposal_digest.clone(),
            verdict_code: verdict.verdict_code,
            approved: verdict.approved,
            kernel_scale: verdict.kernel_scale,
            kernel_mode: verdict.kernel_mode.clone(),
            reason: verdict.reason.clone(),
            evaluated_at_unix: verdict.evaluated_at_unix,
            canonical_digest: verdict.canonical_digest.clone(),
            signer_public_key: verdict.signer_public_key.clone(),
            signature: verdict.signature.clone(),
        },
        evidence: EvidenceEnvelopeClaim {
            protocol_version: evidence.protocol_version.clone(),
            record_hash: evidence.record_hash.clone(),
            kind: evidence.kind.clone(),
            subject_digest: evidence.subject_digest.clone(),
            payload_digest: evidence.payload_digest.clone(),
            policy_digest: evidence.policy_digest.clone(),
            causal_parents: evidence.causal_parents.clone(),
            tenant_id: evidence.tenant_id.clone(),
            anchored_checkpoint_hash: evidence.anchored_checkpoint_hash.clone(),
            canonical_digest: evidence.canonical_digest.clone(),
            signer_public_key: evidence.signer_public_key.clone(),
            signature: evidence.signature.clone(),
        },
        receipt: ExecutionReceiptClaim {
            protocol_version: receipt.protocol_version.clone(),
            receipt_id: receipt.receipt_id.clone(),
            intent_digest: receipt.intent_digest.clone(),
            proposal_digest: receipt.proposal_digest.clone(),
            verdict_digest: receipt.verdict_digest.clone(),
            evidence_record_hash: receipt.evidence_record_hash.clone(),
            policy_digest: receipt.policy_digest.clone(),
            operation_id: receipt.operation_id.clone(),
            execution_output_digest: receipt.execution_output_digest.clone(),
            evidence_anchor_digest: receipt.evidence_anchor_digest.clone(),
            status: receipt.status.clone(),
            executed_at_unix: receipt.executed_at_unix,
            canonical_digest: receipt.canonical_digest.clone(),
            signer_public_key: receipt.signer_public_key.clone(),
            signature: receipt.signature.clone(),
        },
    }
}
