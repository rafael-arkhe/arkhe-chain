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

use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope as CoreEvidenceEnvelope},
    formal_proof::AuthorityToken as CoreAuthorityToken,
    work::{RequestIdentity, WorkIntent as CoreWorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_federation_proto::{
    advance_logical_clock, canonical_commit_certificate_digest, connect_mtls_channel,
    ensure_protocol_version, logical_clock_lt, sign_authority_token, sign_evidence, sign_receipt,
    verify_anchor_response, verify_commit_certificate, verify_prepare_vote, verify_proposal,
    verify_verdict, verify_work_intent, AgiVerdictCode, AnchorReceiptRequest,
    AuthorityToken as ProtoAuthorityToken, CognitionServiceClient, CognitiveProposal,
    CommitCertificate, CommitVerdictRequest, ContractError, EvidenceAnchorServiceClient,
    EvidenceEnvelope as ProtoEvidenceEnvelope, ExecutionReceipt, FormalVerdict,
    FormalVerificationServiceClient, LogicalClock, MtlsMaterials, PrepareVote, ProposeRequest,
    ProposeVerdictRequest, WorkIntent as ProtoWorkIntent, DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
    REQUIRED_LEAN_KERNEL_MODE,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::{broker::AsyncCapabilityExecutor, AuthorizationDecision, ContainmentGate};
use arkhe_verify_core::federation::{
    verify_federated_execution_receipt, AuthorityTokenClaim, CognitiveProposalClaim,
    CommitCertificateClaim, EvidenceEnvelopeClaim, ExecutionReceiptClaim, FederatedIntentClaim,
    FederatedReceiptBundle, FederatedTrustAnchor, FormalVerdictClaim, LogicalClockClaim,
    PrepareVoteClaim, VectorClockEntryClaim, VerifiedFederatedReceipt,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
async fn join_all<F, T>(futs: impl IntoIterator<Item = F>) -> Vec<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let mut set = tokio::task::JoinSet::new();
    for fut in futs {
        set.spawn(fut);
    }
    let mut out = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(v) = res {
            out.push(v);
        }
    }
    out
}
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    env,
    sync::atomic::{AtomicU64, Ordering},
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

/// Endpoint individual de verificador formal integrante do quórum `k`-de-`n`.
#[derive(Debug, Clone)]
pub struct VerifierEndpoint {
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
    pub verifier_quorum: Vec<VerifierEndpoint>,
    pub quorum_threshold: u32,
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

        let cognition_server_domain = env::var("ARKHE_COGNITION_SERVER_DOMAIN")
            .unwrap_or_else(|_| "cognition.arkhe.local".into());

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
        let gateway_verifying_key = decode_verifying_key_env("ARKHE_GATEWAY_PUBKEY_HEX")?;
        let runtime_signing_key = decode_signing_key_env("ARKHE_RUNTIME_SIGNING_KEY_HEX")?;

        let verifier_quorum = if let Ok(raw_quorum) = env::var("ARKHE_VERIFIER_QUORUM") {
            let mut endpoints = Vec::new();
            for entry in raw_quorum
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let parts: Vec<&str> = entry.split('|').collect();
                if parts.len() != 3 {
                    return Err(
                        "FAIL_CLOSED: ARKHE_VERIFIER_QUORUM entries must be url|domain|pubkey_hex"
                            .into(),
                    );
                }
                let key_bytes = hex::decode(parts[2].trim())
                    .map_err(|e| format!("FAIL_CLOSED: invalid quorum pubkey hex: {e}"))?;
                let arr: [u8; 32] = key_bytes
                    .try_into()
                    .map_err(|_| "FAIL_CLOSED: quorum pubkey must be 32 bytes".to_string())?;
                let verifying_key = VerifyingKey::from_bytes(&arr)
                    .map_err(|e| format!("FAIL_CLOSED: invalid quorum Ed25519 key: {e}"))?;
                endpoints.push(VerifierEndpoint {
                    url: parts[0].trim().to_string(),
                    server_domain: parts[1].trim().to_string(),
                    verifying_key,
                });
            }
            if endpoints.is_empty() {
                return Err("FAIL_CLOSED: ARKHE_VERIFIER_QUORUM is empty".into());
            }
            endpoints
        } else {
            return Err(
                "FAIL_CLOSED: ARKHE_VERIFIER_QUORUM is required when federation is enabled".into(),
            );
        };
        let quorum_threshold = env::var("ARKHE_VERIFIER_QUORUM_THRESHOLD")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|&k| k >= 1)
            .unwrap_or_else(|| ((verifier_quorum.len() as u32) / 2) + 1);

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
            verifier_quorum,
            quorum_threshold,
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
    pub authority_token: CoreAuthorityToken,
    pub evidence_anchor_digest: Option<[u8; 32]>,
    pub latency_ms: u64,
    pub audit_event: FederationAuditEvent,
}

/// Coordinator executing the 5-layer mTLS gRPC pipeline in fail-closed mode.
pub struct FederationCoordinator {
    config: FederationConfig,
    round_counter: AtomicU64,
}

impl FederationCoordinator {
    #[must_use]
    pub fn new(config: FederationConfig) -> Self {
        Self {
            config,
            round_counter: AtomicU64::new(1),
        }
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
        let started = Instant::now();
        let claimed_version = intent.protocol_version.clone();

        // Layer 1: Validate protocol version, canonical BLAKE3 digest, and Ed25519 signature.
        let intent_digest = match verify_work_intent(&intent, &self.config.gateway_verifying_key) {
            Ok(d) => d,
            Err(ContractError::ProtocolVersionMismatch { expected, actual }) => {
                let fallback_digest =
                    Digest32::blake3(b"AKG:FEDERATION:FALLBACK:v1\0", intent.prompt.as_bytes()).0;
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
                    Digest32::blake3(b"AKG:FEDERATION:FALLBACK:v1\0", intent.prompt.as_bytes()).0;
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
        let proposal_digest = match verify_proposal(&proposal, &self.config.cognition_verifying_key)
        {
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

        // Layer 3: Distributed ProposeVerdict -> CommitVerdict across verifier_quorum (k-of-n).
        let intent_clock = match intent.logical_clock.as_ref() {
            Some(c) => c,
            None => {
                let err = FederationError::ContractRejected {
                    stage: "formal_verification",
                    reason: "missing WorkIntent.logical_clock".into(),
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
        let proposal_clock = match proposal.logical_clock.as_ref() {
            Some(c) if logical_clock_lt(intent_clock, c) => c,
            _ => {
                let err = FederationError::ContractRejected {
                    stage: "formal_verification",
                    reason: "non-monotonic proposal.logical_clock (must satisfy intent < proposal)"
                        .into(),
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

        let quorum_threshold = self.config.quorum_threshold.max(1);
        if self.config.verifier_quorum.len() < quorum_threshold as usize {
            let err = FederationError::ServiceUnavailable {
                stage: "formal_verification",
                reason: format!(
                    "configured verifier_quorum ({}) is smaller than threshold ({quorum_threshold})",
                    self.config.verifier_quorum.len()
                ),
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

        let round = self.round_counter.fetch_add(1, Ordering::SeqCst);
        let coordinator_clock =
            advance_logical_clock(None, Some(proposal_clock), "runtime-coordinator");

        // Phase 1: Parallel ProposeVerdict broadcast to all n verifiers.
        let propose_futs = self.config.verifier_quorum.iter().map(|ep| {
            let ep = ep.clone();
            let mtls = self.config.mtls.clone();
            let timeout = self.config.rpc_timeout;
            let intent_c = intent.clone();
            let proposal_c = proposal.clone();
            let coord_clock_c = coordinator_clock.clone();
            async move {
                let ch = connect_mtls_channel(&ep.url, &ep.server_domain, &mtls, timeout)
                    .await
                    .map_err(|e| format!("connect {}: {e}", ep.url))?;
                let mut client = FormalVerificationServiceClient::new(ch);
                let mut req = tonic::Request::new(ProposeVerdictRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    round,
                    intent: Some(intent_c),
                    proposal: Some(proposal_c),
                    coordinator_clock: Some(coord_clock_c),
                });
                req.set_timeout(timeout);
                let resp = client
                    .propose_verdict(req)
                    .await
                    .map_err(|s| format!("propose_verdict {}: {s}", ep.url))?
                    .into_inner();
                ensure_protocol_version(&resp.protocol_version)
                    .map_err(|e| format!("version {}: {e}", ep.url))?;
                let vote = resp
                    .vote
                    .ok_or_else(|| format!("missing PrepareVote from {}", ep.url))?;
                verify_prepare_vote(&vote, &ep.verifying_key)
                    .map_err(|e| format!("invalid PrepareVote from {}: {e}", ep.url))?;
                Ok::<(VerifierEndpoint, PrepareVote), String>((ep, vote))
            }
        });

        let propose_results = join_all(propose_futs).await;
        let mut approved_votes: Vec<PrepareVote> = Vec::new();
        let mut seen_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut rejection_verdict: Option<(i32, String)> = None;
        let mut clock_violation: Option<String> = None;
        let mut kernel_mode_violation: Option<String> = None;
        let mut transport_errors: Vec<String> = Vec::new();

        for res in propose_results {
            match res {
                Ok((ep, vote)) => {
                    if vote.round != round
                        || vote.intent_digest.as_slice() != intent_digest.as_slice()
                        || vote.proposal_digest.as_slice() != proposal_digest.as_slice()
                    {
                        continue;
                    }
                    if vote.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
                        kernel_mode_violation = Some(format!(
                            "verifier {} returned non-FFI kernel_mode '{}'",
                            ep.url, vote.kernel_mode
                        ));
                        continue;
                    }
                    let Some(vclock) = vote.logical_clock.as_ref() else {
                        clock_violation =
                            Some(format!("verifier {} omitted logical_clock", ep.url));
                        continue;
                    };
                    if !logical_clock_lt(proposal_clock, vclock) {
                        clock_violation = Some(format!(
                            "verifier {} returned non-monotonic logical_clock (proposal={} >= vote={})",
                            ep.url, proposal_clock.lamport, vclock.lamport
                        ));
                        continue;
                    }
                    if !vote.approved || vote.verdict_code != AgiVerdictCode::Ok as i32 {
                        rejection_verdict.get_or_insert((vote.verdict_code, vote.reason.clone()));
                        continue;
                    }
                    if seen_keys.insert(ep.verifying_key.to_bytes()) {
                        approved_votes.push(vote);
                    }
                }
                Err(e) => transport_errors.push(e),
            }
        }

        if approved_votes.len() < quorum_threshold as usize {
            let err = if let Some((code, reason)) = rejection_verdict {
                FederationError::FormalVerdictRejected { code, reason }
            } else if let Some(reason) = kernel_mode_violation {
                FederationError::ContractRejected {
                    stage: "formal_verification",
                    reason,
                }
            } else if let Some(reason) = clock_violation {
                FederationError::ContractRejected {
                    stage: "formal_verification",
                    reason,
                }
            } else {
                FederationError::ServiceUnavailable {
                    stage: "formal_verification",
                    reason: format!(
                        "quorum not reached: valid={} required={quorum_threshold}; errors={:?}",
                        approved_votes.len(),
                        transport_errors
                    ),
                }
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

        // Compute commit_clock >= max(vote.logical_clock) and > proposal_clock.
        let mut commit_clock = coordinator_clock.clone();
        for vote in &approved_votes {
            if let Some(vc) = vote.logical_clock.as_ref() {
                if vc.lamport > commit_clock.lamport {
                    commit_clock.lamport = vc.lamport;
                }
            }
        }
        commit_clock = advance_logical_clock(Some(&commit_clock), Some(proposal_clock), "commit");

        let mut commit_cert = CommitCertificate {
            protocol_version: PROTOCOL_VERSION.into(),
            round,
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            quorum_threshold,
            total_verifiers: self.config.verifier_quorum.len() as u32,
            commit_clock: Some(commit_clock.clone()),
            votes: approved_votes,
            canonical_digest: Vec::new(),
        };
        let commit_cert_digest = canonical_commit_certificate_digest(&commit_cert);
        commit_cert.canonical_digest = commit_cert_digest.to_vec();

        let quorum_vks: Vec<VerifyingKey> = self
            .config
            .verifier_quorum
            .iter()
            .map(|e| e.verifying_key)
            .collect();
        if let Err(e) = verify_commit_certificate(&commit_cert, &quorum_vks, quorum_threshold) {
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
                PROTOCOL_VERSION,
                started,
            )
            .await;
            return Err(err);
        }

        // Phase 2: Parallel CommitVerdict broadcast; select first valid lean4-ffi FormalVerdict.
        let commit_futs = self.config.verifier_quorum.iter().map(|ep| {
            let ep = ep.clone();
            let mtls = self.config.mtls.clone();
            let timeout = self.config.rpc_timeout;
            let cert_c = commit_cert.clone();
            async move {
                let ch = connect_mtls_channel(&ep.url, &ep.server_domain, &mtls, timeout)
                    .await
                    .map_err(|e| format!("connect {}: {e}", ep.url))?;
                let mut client = FormalVerificationServiceClient::new(ch);
                let mut req = tonic::Request::new(CommitVerdictRequest {
                    protocol_version: PROTOCOL_VERSION.into(),
                    certificate: Some(cert_c),
                });
                req.set_timeout(timeout);
                let resp = client
                    .commit_verdict(req)
                    .await
                    .map_err(|s| format!("commit_verdict {}: {s}", ep.url))?
                    .into_inner();
                ensure_protocol_version(&resp.protocol_version)
                    .map_err(|e| format!("version {}: {e}", ep.url))?;
                let verdict = resp
                    .verdict
                    .ok_or_else(|| format!("missing FormalVerdict from {}", ep.url))?;
                if verdict.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
                    return Err(format!(
                        "non-FFI kernel_mode '{}' from {}",
                        verdict.kernel_mode, ep.url
                    ));
                }
                let vd = verify_verdict(&verdict, &ep.verifying_key)
                    .map_err(|e| format!("invalid FormalVerdict from {}: {e}", ep.url))?;
                Ok::<(FormalVerdict, [u8; 32]), String>((verdict, vd))
            }
        });

        let commit_results = join_all(commit_futs).await;
        let mut committed: Option<(FormalVerdict, [u8; 32])> = None;
        let mut commit_errors = Vec::new();
        for res in commit_results {
            match res {
                Ok(pair) => {
                    if committed.is_none() {
                        committed = Some(pair);
                    }
                }
                Err(e) => commit_errors.push(e),
            }
        }
        let Some((verdict, verdict_digest)) = committed else {
            let err = FederationError::ServiceUnavailable {
                stage: "formal_verification",
                reason: format!("CommitVerdict failed across quorum: {:?}", commit_errors),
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

        // Layer 4: Emit typed AuthorityToken conditioned on approved lean4-ffi FormalVerdict + CommitCertificate,
        // then authorize via ContainmentGate and commit provenance.
        let core_intent =
            proto_to_core_intent(&intent).map_err(|reason| FederationError::ContractRejected {
                stage: "containment",
                reason,
            })?;
        let token_id = format!("auth-{}", Uuid::new_v4());
        let mut proto_authority_token = ProtoAuthorityToken {
            protocol_version: PROTOCOL_VERSION.into(),
            token_id: token_id.clone(),
            intent_digest: intent_digest.to_vec(),
            proposal_digest: proposal_digest.to_vec(),
            verdict_digest: verdict_digest.to_vec(),
            commit_certificate_digest: commit_cert_digest.to_vec(),
            policy_digest: policy.policy_digest.0.to_vec(),
            kernel_mode: verdict.kernel_mode.clone(),
            issued_clock: Some(commit_clock.clone()),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
        };
        let authority_token_digest =
            sign_authority_token(&mut proto_authority_token, &self.config.runtime_signing_key);

        let core_authority_token = CoreAuthorityToken {
            token_id,
            intent_digest: Digest32(intent_digest),
            proposal_digest: Digest32(proposal_digest),
            verdict_digest: Digest32(verdict_digest),
            commit_certificate_digest: Digest32(commit_cert_digest),
            policy_digest: policy.policy_digest,
            kernel_mode: verdict.kernel_mode.clone(),
            issued_lamport: commit_clock.lamport,
            signer_public_key: self.config.runtime_signing_key.verifying_key().to_bytes(),
            signature: proto_authority_token.signature.clone(),
        };

        let worker_record = WorkerExecutionRecord {
            classification: None,
            operation: None,
            module_id: proposal.model_id.clone(),
            module_version: PROTOCOL_VERSION.into(),
            input_digest: core_intent.digest(),
            output_digest: core_intent.parameters_digest,
            evidence_refs: vec![
                Digest32(proposal_digest),
                Digest32(verdict_digest),
                Digest32(commit_cert_digest),
                Digest32(authority_token_digest),
            ],
            confidence_bps: Some(proposal.confidence_bps.min(10_000) as u16),
            uncertainty_note: None,
            execution_id: proposal.proposal_id.clone(),
        };

        let prev_capability_e6 = proposal
            .capability_e6
            .saturating_mul(2)
            .saturating_sub(arkhe_kernel::agi_gate::FIXED_POINT_SCALE);
        let agi_metrics = arkhe_kernel::agi_gate::AgiAuthorizationMetrics {
            transition: arkhe_kernel::agi_gate::AgiTransitionMetrics {
                prev: arkhe_kernel::agi_gate::AgiStateMetrics {
                    safety_e6: proposal.safety_e6,
                    utility_e6: proposal.utility_e6,
                    capability_e6: prev_capability_e6,
                },
                prev_violations: 0,
                next: arkhe_kernel::agi_gate::AgiStateMetrics {
                    safety_e6: proposal.safety_e6,
                    utility_e6: proposal.utility_e6,
                    capability_e6: proposal.capability_e6,
                },
                next_violations: 0,
            },
            perturbed: Some(arkhe_kernel::agi_gate::AgiPerturbedStateMetrics {
                state: arkhe_kernel::agi_gate::AgiStateMetrics {
                    safety_e6: proposal.safety_e6,
                    utility_e6: proposal.utility_e6,
                    capability_e6: proposal.capability_e6,
                },
                radius_e6: 0,
            }),
            rsi_step_delta: Some(arkhe_kernel::agi_gate::AgiRsiStepDeltaMetrics {
                weight_norm_e6: 10_000_000,
                loss_before_e6: 500_000,
                loss_after_e6: 480_000,
                entropy_e6: 1_500_000,
            }),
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

        let receipt_clock = advance_logical_clock(Some(&commit_clock), None, "runtime-receipt");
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
            logical_clock: Some(receipt_clock),
            commit_certificate_digest: commit_cert_digest.to_vec(),
            authority_token_digest: authority_token_digest.to_vec(),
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
            &commit_cert,
            &proto_authority_token,
            &proto_evidence,
            &proto_receipt,
        );
        let trust = FederatedTrustAnchor {
            gateway_key: self.config.gateway_verifying_key,
            cognition_key: self.config.cognition_verifying_key,
            verifier_quorum_keys: quorum_vks,
            quorum_threshold,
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
            authority_token: core_authority_token,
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

fn clock_to_claim(clock: Option<&LogicalClock>) -> Option<LogicalClockClaim> {
    clock.map(|c| LogicalClockClaim {
        lamport: c.lamport,
        vector: c
            .vector
            .iter()
            .map(|e| VectorClockEntryClaim {
                node_id: e.node_id.clone(),
                counter: e.counter,
            })
            .collect(),
    })
}

fn build_verify_bundle(
    intent: &ProtoWorkIntent,
    proposal: &CognitiveProposal,
    verdict: &FormalVerdict,
    commit_certificate: &CommitCertificate,
    authority_token: &ProtoAuthorityToken,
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
            logical_clock: clock_to_claim(intent.logical_clock.as_ref()),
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
            logical_clock: clock_to_claim(proposal.logical_clock.as_ref()),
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
            logical_clock: clock_to_claim(verdict.logical_clock.as_ref()),
        },
        commit_certificate: CommitCertificateClaim {
            protocol_version: commit_certificate.protocol_version.clone(),
            round: commit_certificate.round,
            intent_digest: commit_certificate.intent_digest.clone(),
            proposal_digest: commit_certificate.proposal_digest.clone(),
            quorum_threshold: commit_certificate.quorum_threshold,
            total_verifiers: commit_certificate.total_verifiers,
            commit_clock: clock_to_claim(commit_certificate.commit_clock.as_ref()),
            votes: commit_certificate
                .votes
                .iter()
                .map(|v| PrepareVoteClaim {
                    protocol_version: v.protocol_version.clone(),
                    round: v.round,
                    intent_digest: v.intent_digest.clone(),
                    proposal_digest: v.proposal_digest.clone(),
                    verdict_code: v.verdict_code,
                    approved: v.approved,
                    kernel_scale: v.kernel_scale,
                    kernel_mode: v.kernel_mode.clone(),
                    reason: v.reason.clone(),
                    logical_clock: clock_to_claim(v.logical_clock.as_ref()),
                    canonical_digest: v.canonical_digest.clone(),
                    signer_public_key: v.signer_public_key.clone(),
                    signature: v.signature.clone(),
                })
                .collect(),
            canonical_digest: commit_certificate.canonical_digest.clone(),
        },
        authority_token: AuthorityTokenClaim {
            protocol_version: authority_token.protocol_version.clone(),
            token_id: authority_token.token_id.clone(),
            intent_digest: authority_token.intent_digest.clone(),
            proposal_digest: authority_token.proposal_digest.clone(),
            verdict_digest: authority_token.verdict_digest.clone(),
            commit_certificate_digest: authority_token.commit_certificate_digest.clone(),
            policy_digest: authority_token.policy_digest.clone(),
            kernel_mode: authority_token.kernel_mode.clone(),
            issued_clock: clock_to_claim(authority_token.issued_clock.as_ref()),
            canonical_digest: authority_token.canonical_digest.clone(),
            signer_public_key: authority_token.signer_public_key.clone(),
            signature: authority_token.signature.clone(),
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
            logical_clock: clock_to_claim(receipt.logical_clock.as_ref()),
            commit_certificate_digest: receipt.commit_certificate_digest.clone(),
            authority_token_digest: receipt.authority_token_digest.clone(),
        },
    }
}
