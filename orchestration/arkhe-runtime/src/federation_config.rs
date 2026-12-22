//! Contratos de configuração, erros fail-closed e tipos públicos da federação L10 (`arkhe-runtime`).

use crate::emergent_aggregator::EmergentPolicyBudget;
use arkhe_core::formal_proof::AuthorityToken as CoreAuthorityToken;
use arkhe_federation_proto::{CrossValidationAttestation, MtlsMaterials};
use arkhe_lease_distributor::OnChainOperationalEnvelope;
use arkhe_verify_core::federation::{FederatedReceiptBundle, VerifiedFederatedReceipt};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, time::Duration};
use thiserror::Error;

/// Relatório de pré-aquecimento dos canais mTLS persistentes de todos os hubs regionais.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrewarmReport {
    /// Total de endpoints únicos identificados na configuração.
    pub total_endpoints: usize,
    /// Quantidade de endpoints aquecidos com sucesso.
    pub warmed_endpoints: usize,
    /// Endpoints que falharam durante o pré-aquecimento (`(url, motivo)`).
    pub failed_endpoints: Vec<(String, String)>,
}

/// Structured audit metadata returned with every federated execution outcome.
/// Persistence is performed exclusively via [`crate::emergent_aggregator::CorrelatedAuditSink`] (never `println!`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FederationAuditEvent {
    pub instance_id: String,
    pub region_id: String,
    pub correlation_id: String,
    pub logical_clock: u64,
    pub event: String,
    pub stage: String,
    pub protocol_version: String,
    pub expected_protocol_version: String,
    pub intent_digest: String,
    pub error_code: Option<String>,
    pub reason: Option<String>,
    pub latency_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cognition_hub_id: Option<String>,
    #[serde(default)]
    pub cognition_hedged: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub verification_quorum_hubs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anchor_quorum_hubs: Vec<String>,
}

/// Optional endpoint configuration for parallel TEE receipt anchoring (`arkhe-evidence-service`).
#[derive(Debug, Clone)]
pub struct EvidenceAnchorEndpoint {
    pub url: String,
    pub server_domain: String,
    pub verifying_key: VerifyingKey,
}

/// Typed regional hub endpoint for `k-of-n` multi-hub cross-validation, quorum commit, and collective quarantine.
#[derive(Debug, Clone)]
pub struct RegionalHubEndpoint {
    pub hub_id: String,
    pub region_id: String,
    pub cognition_url: String,
    pub cognition_server_domain: String,
    pub cognition_verifying_key: VerifyingKey,
    pub verifier_url: String,
    pub verifier_server_domain: String,
    pub verifier_verifying_key: VerifyingKey,
    pub evidence_anchor: Option<EvidenceAnchorEndpoint>,
    pub quarantine_url: Option<String>,
    pub quarantine_server_domain: Option<String>,
    pub hub_verifying_key: VerifyingKey,
}

/// Fail-closed multi-hub configuration for the 5-layer mTLS gRPC federation mesh (Layer L10).
#[derive(Debug, Clone)]
pub struct FederationConfig {
    pub instance_id: String,
    pub region_id: String,
    pub regional_hubs: Vec<RegionalHubEndpoint>,
    pub quorum_k: usize,
    pub quorum_n: usize,
    pub trusted_quarantine_signers: Vec<VerifyingKey>,
    pub gateway_verifying_key: VerifyingKey,
    pub runtime_signing_key: SigningKey,
    pub mtls: MtlsMaterials,
    pub tenant_id: String,
    pub rpc_timeout: Duration,
    pub quarantine_listen_addr: Option<SocketAddr>,
    pub quarantine_allowed_peers: Vec<String>,
    pub correlated_audit_path: Option<PathBuf>,
    pub emergent_policy_budget: EmergentPolicyBudget,
    pub seam_s7: Option<SeamS7PublisherConfig>,
}

/// Fail-closed errors returned when any layer of the federated pipeline rejects or fails.
#[derive(Debug, Error)]
pub enum FederationError {
    #[error("FAIL_CLOSED: invalid federation configuration: {0}")]
    InvalidConfig(String),
    #[error("FAIL_CLOSED: network quarantine active (order={order_id}, reason={reason})")]
    NetworkQuarantined { order_id: String, reason: String },
    #[error("FAIL_CLOSED: protocol version mismatch: expected '{expected}', got '{actual}'")]
    ProtocolVersionMismatch { expected: String, actual: String },
    #[error("FAIL_CLOSED: cryptographic contract verification failed at {stage}: {reason}")]
    ContractRejected { stage: &'static str, reason: String },
    #[error("FAIL_CLOSED: upstream service unavailable at {stage}: {reason}")]
    ServiceUnavailable { stage: &'static str, reason: String },
    #[error("FAIL_CLOSED: k-of-n quorum not met at {stage} (required={required}, achieved={achieved}): {reason}")]
    QuorumNotMet {
        stage: &'static str,
        required: usize,
        achieved: usize,
        reason: String,
    },
    #[error("FAIL_CLOSED: formal verification rejected proposal (code={code}, reason={reason})")]
    FormalVerdictRejected { code: i32, reason: String },
    #[error("FAIL_CLOSED: containment gate rejected work: {0}")]
    ContainmentRejected(String),
    #[error("FAIL_CLOSED: ACAL epistemic gate rejected authority issuance: {reason}")]
    AcalEpistemicViolation { reason: String },
    #[error("FAIL_CLOSED: emergent fleet invariant violated: {reason}")]
    EmergentInvariantViolated { reason: String },
    #[error("FAIL_CLOSED: evidence persistence failed: {0}")]
    EvidenceCommitFailed(String),
    #[error("FAIL_CLOSED: correlated audit sink failed: {0}")]
    AuditSinkFailed(String),
    #[error("FAIL_CLOSED: execution dispatch failed: {0}")]
    ExecutionFailed(String),
    #[error("FAIL_CLOSED: offline receipt verification failed: {0}")]
    ReceiptVerificationFailed(String),
    #[error("FAIL_CLOSED: Seam S7 authority publication failed: {reason}")]
    SeamS7PublicationFailed { reason: String },
    #[error("FAIL_CLOSED: Seam S7 cascade revocation failed: {reason}")]
    SeamS7RevocationFailed { reason: String },
    #[error("FAIL_CLOSED: fleet OOD demotion hook report failed: {reason}")]
    FleetOodReportFailed { reason: String },
}

/// Configuração do `OperationalEnvelope` publicado no contrato `SeamS7AuthorityVerifier.sol`
/// após o commit formal L9.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeamS7EnvelopeConfig {
    pub chain_id: u64,
    pub max_latency_ms: u64,
    pub hardware_profile_hash: [u8; 32],
    pub token_ttl_secs: u64,
}

/// Configuração do publicador off-chain L9 -> Seam S7 (`SeamS7AuthorityVerifier.sol`)
/// vinculada ao protocolo de refutação pré-registrado (`prereg_refutation_hash != [0u8; 32]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeamS7PublisherConfig {
    pub rpc_url: String,
    pub contract_address: String,
    pub governance_from: String,
    pub strict: bool,
    pub envelope: SeamS7EnvelopeConfig,
    pub prereg_refutation_hash: [u8; 32],
}

/// Registro em memória de um `AuthorityToken` L8/S7 publicado on-chain e elegível para
/// revogação em cascata sob quarentena L10 ou revogação L9.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedSeamS7Authority {
    pub token_id: String,
    pub proposal_hash: [u8; 32],
    pub model_id: [u8; 32],
    pub message_hash: [u8; 32],
    pub signer_key: [u8; 32],
    pub commit_certificate_digest: [u8; 32],
    pub expires_at: u64,
    pub prereg_refutation_hash: [u8; 32],
    pub envelope: OnChainOperationalEnvelope,
    pub tx_hash: String,
}

/// Complete verified outcome of a 5-layer multi-hub federated execution.
#[derive(Debug, Clone)]
pub struct FederatedExecutionOutcome {
    pub bundle: FederatedReceiptBundle,
    pub verified: VerifiedFederatedReceipt,
    pub authority_token: CoreAuthorityToken,
    pub evidence_anchor_digest: Option<[u8; 32]>,
    pub attestations: Vec<CrossValidationAttestation>,
    pub latency_ms: u64,
    pub audit_event: FederationAuditEvent,
}

/// Per-coordinator default effect profile submitted to [`crate::emergent_aggregator::EmergentEffectAggregator`].
#[derive(Debug, Clone, Copy)]
pub struct EffectProfile {
    pub risk_cost_e6: u64,
    pub resource_delta_e6: u64,
    pub blast_radius_bps: u32,
}

/// Limiar padrão de erro de calibração anti-mimetismo ACAL por instância (`150_000` = 15%).
pub const DEFAULT_MAX_ACAL_CALIBRATION_ERROR_E6: u64 = 150_000;

/// Limiar padrão de divergência de calibração anti-mimetismo entre instâncias da frota (`100_000` = 10%).
pub const DEFAULT_MAX_CROSS_INSTANCE_CALIBRATION_DIVERGENCE_E6: u64 = 100_000;
