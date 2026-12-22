//! Fail-closed 5-layer multi-hub `k-of-n` gRPC federation coordinator for `arkhe-runtime` (Layer L10).
//!
//! Orchestrates:
//! - 0. Collective network quarantine enforcement (`NetworkQuarantineOrder` -> `NETWORK_QUARANTINED`)
//! - 1. `WorkIntent` signature + BLAKE3 canonical digest + protocol version validation
//! - 2. mTLS gRPC call to regional `CognitionService` (`arkhe-agi`)
//! - 3. Parallel `k-of-n` mTLS gRPC cross-validation across independent `FormalVerificationService` regional hubs (`Propose -> Commit` over monotonic `LogicalClock` + fail-closed `lean4-ffi`)
//! - 4. `ContainmentGate` authorization (`arkhe-kernel`) + provenance commit (`PgWormGraph`)
//! - 4.5. Fail-closed `EmergentEffectAggregator` evaluation across fleet instances
//! - 5. Execution dispatch (`AsyncCapabilityExecutor`) + optional multi-hub `EvidenceAnchorService`
//! - 6. Offline verification (`arkhe-verify-core::federation`) + durable append-only `CorrelatedAuditSink`

use crate::acal_monitor::{AcalMonitor, AcalMonitorService};
pub use crate::effect_ledger::{
    quarantine_operation_id_hex, validate_effect_transition, EffectLedgerState,
    EffectLedgerTransitionRecord, QuarantineLedgerEntry, QuarantineLedgerError, QuarantineLedgerOp,
    QuarantineLedgerStore, QuarantineOrderSnapshot,
};
use crate::emergent_aggregator::{
    CorrelatedAuditSink, EmergentEffectAggregator, EmergentPolicyBudget,
    FleetEmergentEffectAggregator, InMemoryCorrelatedAuditSink, NdjsonCorrelatedAuditSink,
};
use crate::evm_governance_hub::FleetOodDemotionReporter;
use crate::federation_pool::{
    spawn_mtls_refresher, EwmaHubHealthTracker, HubHealthConfig, HubHealthSnapshot,
    HubHealthTracker,
};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope as CoreEvidenceEnvelope},
    formal_proof::AuthorityToken as CoreAuthorityToken,
    work::{RequestIdentity, WorkIntent as CoreWorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_federation_proto::{
    advance_logical_clock, canonical_commit_certificate_digest, connect_mtls_channel,
    contains_phenomenal_consciousness_claim, ensure_protocol_version, logical_clock_lt,
    sign_attestation, sign_authority_token, sign_correlated_audit_record, sign_evidence,
    sign_quarantine_ack, sign_quarantine_order, sign_receipt, validate_acal_tau_discipline,
    validate_request_peer_identity, verify_anchor_response, verify_coherence_report,
    verify_commit_certificate, verify_prepare_vote, verify_proposal, verify_quarantine_ack,
    verify_quarantine_order_any_trusted, verify_verdict, verify_work_intent,
    AcalEpistemicAttestation, AgiVerdictCode, AnchorReceiptRequest,
    AuthorityToken as ProtoAuthorityToken, CognitionServiceClient, CognitiveProposal,
    CoherenceReport, CommitCertificate, CommitVerdictRequest, ContractError, CorrelatedAuditRecord,
    CrossValidationAttestation, EffectVector, EvidenceAnchorServiceClient,
    EvidenceEnvelope as ProtoEvidenceEnvelope, ExecutionReceipt, FederationQuarantineService,
    FederationQuarantineServiceClient, FederationQuarantineServiceServer, FormalVerdict,
    FormalVerificationServiceClient, HubChannelConfig, HubClientRegistry, HubEndpointSpec,
    LogicalClock, MtlsMaterials, NetworkQuarantineOrder, OodHoldState, PersistentHubClientRegistry,
    PrepareVote, ProposeRequest, ProposeVerdictRequest, QuarantineAck,
    WorkIntent as ProtoWorkIntent, DEFAULT_RPC_TIMEOUT, PROTOCOL_VERSION,
    REQUIRED_LEAN_KERNEL_MODE,
};
use arkhe_governance::{PolicyBinding, PolicyResolver};
use arkhe_kernel::{
    broker::AsyncCapabilityExecutor, host_telemetry::SignedHostTelemetryBundle,
    AuthorizationDecision, ContainmentGate,
};
use arkhe_lease_distributor::{
    keccak256_bytes, EvmJsonRpcSeamS7AuthorityPublisher, OnChainAuthorityGrant,
    OnChainOperationalEnvelope, SeamS7AuthorityPublisher,
};
use arkhe_verify_core::federation::{
    verify_federated_execution_receipt, AcalEpistemicAttestationClaim, AuthorityTokenClaim,
    CognitiveProposalClaim, CommitCertificateClaim, EvidenceEnvelopeClaim, ExecutionReceiptClaim,
    FederatedIntentClaim, FederatedReceiptBundle, FederatedTrustAnchor, FormalVerdictClaim,
    LogicalClockClaim, PrepareVoteClaim, VectorClockEntryClaim, VerifiedFederatedReceipt,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    env,
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use thiserror::Error;
use tonic::{Request, Response, Status};
use uuid::Uuid;

struct QuorumFanoutOutcome<T, E> {
    /// Successful results sorted in ascending hub-index order.
    successes: Vec<(usize, T)>,
    /// Failed results sorted in ascending hub-index order.
    failures: Vec<(usize, E)>,
}

/// Spawns all hub futures concurrently in a [`tokio::task::JoinSet`], returning
/// as soon as `required` successes arrive or quorum becomes impossible (when
/// `should_abort_on_impossible` permits early exit). Any remaining in-flight
/// tasks are aborted immediately upon exit, and collected results are sorted by
/// original hub index for deterministic selection.
async fn collect_quorum_concurrently<F, T, E, P>(
    futs: impl IntoIterator<Item = F>,
    required: usize,
    mut should_abort_on_impossible: P,
) -> QuorumFanoutOutcome<T, E>
where
    F: std::future::Future<Output = Result<T, E>> + Send + 'static,
    T: Send + 'static,
    E: Send + 'static,
    P: FnMut(&[(usize, T)], &[(usize, E)]) -> bool,
{
    let mut set = tokio::task::JoinSet::new();
    let mut total = 0usize;
    for (idx, fut) in futs.into_iter().enumerate() {
        total += 1;
        set.spawn(async move { (idx, fut.await) });
    }

    let mut successes: Vec<(usize, T)> = Vec::new();
    let mut failures: Vec<(usize, E)> = Vec::new();
    let mut remaining = total;

    if required == 0 {
        set.abort_all();
        return QuorumFanoutOutcome {
            successes,
            failures,
        };
    }

    while let Some(joined) = set.join_next().await {
        remaining = remaining.saturating_sub(1);
        if let Ok((idx, res)) = joined {
            match res {
                Ok(v) => successes.push((idx, v)),
                Err(e) => failures.push((idx, e)),
            }
        }
        if successes.len() >= required {
            set.abort_all();
            break;
        }
        if successes.len() + remaining < required
            && should_abort_on_impossible(&successes, &failures)
        {
            set.abort_all();
            break;
        }
    }

    successes.sort_by_key(|(idx, _)| *idx);
    failures.sort_by_key(|(idx, _)| *idx);
    QuorumFanoutOutcome {
        successes,
        failures,
    }
}
/// Atraso padrão antes de disparar requisição hedged de cognição (Camada 2) para um hub de backup.
pub const DEFAULT_COGNITION_HEDGE_DELAY: Duration = Duration::from_millis(150);

/// Limite padrão de tentativas simultâneas em voo para requisições hedged de cognição (Camada 2).
pub const DEFAULT_MAX_HEDGED_ATTEMPTS: usize = 2;

/// Janela de época (em segundos) utilizada para agrupar reportes OOD da frota L10 no
/// gancho `AegisPolicyRegistry.reportFleetOodShift`.
pub const FLEET_OOD_EPOCH_WINDOW_SECS: u64 = 300;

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
/// Persistence is performed exclusively via [`CorrelatedAuditSink`] (never `println!`).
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
    /// Validates the multi-hub quorum policy and mTLS materials in fail-closed mode.
    ///
    /// Rejects:
    /// - `quorum_k == 0`, `quorum_k > quorum_n`, or `quorum_n != regional_hubs.len()`
    /// - empty `instance_id` or `region_id`
    /// - empty mTLS CA, leaf certificate, or private key
    /// - duplicate `hub_id`, duplicate `hub_verifying_key`, or duplicate `verifier_verifying_key`
    /// - non-`https://` hub endpoints
    pub fn validate(&self) -> Result<(), FederationError> {
        if self.instance_id.trim().is_empty() || self.region_id.trim().is_empty() {
            return Err(FederationError::InvalidConfig(
                "instance_id and region_id must be non-empty".into(),
            ));
        }
        if self.regional_hubs.is_empty() {
            return Err(FederationError::InvalidConfig(
                "regional_hubs must contain at least one hub".into(),
            ));
        }
        if self.quorum_k == 0 || self.quorum_k > self.quorum_n {
            return Err(FederationError::InvalidConfig(format!(
                "invalid quorum policy: k={} must satisfy 1 <= k <= n (n={})",
                self.quorum_k, self.quorum_n
            )));
        }
        if self.quorum_n != self.regional_hubs.len() {
            return Err(FederationError::InvalidConfig(format!(
                "quorum_n ({}) does not match regional_hubs.len() ({})",
                self.quorum_n,
                self.regional_hubs.len()
            )));
        }
        if self.mtls.ca_cert_pem.is_empty()
            || self.mtls.cert_pem.is_empty()
            || self.mtls.key_pem.is_empty()
        {
            return Err(FederationError::InvalidConfig(
                "mTLS materials (ca_cert_pem, cert_pem, key_pem) must be non-empty".into(),
            ));
        }

        let mut hub_ids = HashSet::new();
        let mut hub_keys = HashSet::new();
        let mut verifier_keys = HashSet::new();

        for hub in &self.regional_hubs {
            if hub.hub_id.trim().is_empty() || hub.region_id.trim().is_empty() {
                return Err(FederationError::InvalidConfig(
                    "each regional hub must specify non-empty hub_id and region_id".into(),
                ));
            }
            if !hub_ids.insert(hub.hub_id.clone()) {
                return Err(FederationError::InvalidConfig(format!(
                    "duplicate hub_id '{}' in regional_hubs",
                    hub.hub_id
                )));
            }
            if !hub_keys.insert(hub.hub_verifying_key.to_bytes()) {
                return Err(FederationError::InvalidConfig(format!(
                    "duplicate hub_verifying_key detected for hub '{}'",
                    hub.hub_id
                )));
            }
            if !verifier_keys.insert(hub.verifier_verifying_key.to_bytes()) {
                return Err(FederationError::InvalidConfig(format!(
                    "duplicate verifier_verifying_key detected for hub '{}'",
                    hub.hub_id
                )));
            }
            if !hub.cognition_url.starts_with("https://")
                || !hub.verifier_url.starts_with("https://")
            {
                return Err(FederationError::InvalidConfig(format!(
                    "hub '{}' endpoints must use https:// (mTLS)",
                    hub.hub_id
                )));
            }
            if let Some(ref q_url) = hub.quarantine_url {
                if !q_url.starts_with("https://") {
                    return Err(FederationError::InvalidConfig(format!(
                        "hub '{}' quarantine_url must use https:// (mTLS)",
                        hub.hub_id
                    )));
                }
                if hub
                    .quarantine_server_domain
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                {
                    return Err(FederationError::InvalidConfig(format!(
                        "hub '{}' quarantine_server_domain is required when quarantine_url is set",
                        hub.hub_id
                    )));
                }
            }
        }
        if self.quarantine_listen_addr.is_some() {
            if self.quarantine_allowed_peers.is_empty() {
                return Err(FederationError::InvalidConfig(
                    "quarantine_allowed_peers must be non-empty when quarantine_listen_addr is configured".into(),
                ));
            }
            if self
                .correlated_audit_path
                .as_ref()
                .map(|p| p.as_os_str().is_empty())
                .unwrap_or(true)
            {
                return Err(FederationError::InvalidConfig(
                    "correlated_audit_path is required when quarantine_listen_addr is configured"
                        .into(),
                ));
            }
        }
        if let Some(ref seam_s7) = self.seam_s7 {
            seam_s7.validate()?;
        }
        Ok(())
    }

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

        let instance_id =
            env::var("ARKHE_INSTANCE_ID").unwrap_or_else(|_| "arkhe-runtime-1".into());
        let region_id = env::var("ARKHE_REGION_ID").unwrap_or_else(|_| "region-default".into());
        let hub_id = env::var("ARKHE_HUB_ID").unwrap_or_else(|_| "hub-primary".into());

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

        let quarantine_listen_addr = match env::var("ARKHE_QUARANTINE_LISTEN_ADDR") {
            Ok(raw) if !raw.trim().is_empty() => {
                Some(raw.trim().parse::<SocketAddr>().map_err(|e| {
                    format!("FAIL_CLOSED: invalid ARKHE_QUARANTINE_LISTEN_ADDR: {e}")
                })?)
            }
            _ => None,
        };
        let quarantine_allowed_peers: Vec<String> = env::var("ARKHE_QUARANTINE_ALLOWED_PEERS")
            .ok()
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let correlated_audit_raw = env::var("ARKHE_CORRELATED_AUDIT_PATH").map_err(|_| {
            "FAIL_CLOSED: ARKHE_CORRELATED_AUDIT_PATH is required for durable L10 federation audit"
        })?;
        if correlated_audit_raw.trim().is_empty() {
            return Err("FAIL_CLOSED: ARKHE_CORRELATED_AUDIT_PATH must be non-empty".into());
        }
        let correlated_audit_path = Some(PathBuf::from(correlated_audit_raw.trim()));
        let emergent_policy_budget = EmergentPolicyBudget::from_env()?;

        let (regional_hubs, quorum_k, mut trusted_quarantine_signers) = if let Ok(raw_quorum) =
            env::var("ARKHE_VERIFIER_QUORUM")
        {
            let mut hubs = Vec::new();
            let mut signers = vec![gateway_verifying_key];
            for (idx, entry) in raw_quorum
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .enumerate()
            {
                let parts: Vec<&str> = entry.split('|').collect();
                if parts.len() != 3 && parts.len() != 5 {
                    return Err(
                        "FAIL_CLOSED: ARKHE_VERIFIER_QUORUM entries must be url|domain|pubkey_hex[|quarantine_url|quarantine_domain]"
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
                if !signers.contains(&verifying_key) {
                    signers.push(verifying_key);
                }
                let (q_url, q_domain) = if parts.len() == 5 {
                    let u = parts[3].trim();
                    let d = parts[4].trim();
                    if u.is_empty() || d.is_empty() {
                        return Err(
                            "FAIL_CLOSED: ARKHE_VERIFIER_QUORUM quarantine_url and quarantine_domain must be non-empty when provided".into(),
                        );
                    }
                    (Some(u.to_string()), Some(d.to_string()))
                } else {
                    (
                        env::var(format!("ARKHE_HUB_{idx}_QUARANTINE_URL"))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                        env::var(format!("ARKHE_HUB_{idx}_QUARANTINE_SERVER_DOMAIN"))
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty()),
                    )
                };
                hubs.push(RegionalHubEndpoint {
                    hub_id: format!("{hub_id}-{idx}"),
                    region_id: region_id.clone(),
                    cognition_url: cognition_url.clone(),
                    cognition_server_domain: cognition_server_domain.clone(),
                    cognition_verifying_key,
                    verifier_url: parts[0].trim().to_string(),
                    verifier_server_domain: parts[1].trim().to_string(),
                    verifier_verifying_key: verifying_key,
                    evidence_anchor: if idx == 0 {
                        evidence_anchor.clone()
                    } else {
                        None
                    },
                    quarantine_url: q_url,
                    quarantine_server_domain: q_domain,
                    hub_verifying_key: verifying_key,
                });
            }
            if hubs.is_empty() {
                return Err("FAIL_CLOSED: ARKHE_VERIFIER_QUORUM is empty".into());
            }
            let k = env::var("ARKHE_VERIFIER_QUORUM_THRESHOLD")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
                .filter(|&k| k >= 1)
                .unwrap_or_else(|| (hubs.len() / 2) + 1);
            (hubs, k, signers)
        } else {
            let verifier_url = env::var("ARKHE_VERIFIER_GRPC_URL").map_err(|_| {
                "FAIL_CLOSED: ARKHE_VERIFIER_QUORUM or ARKHE_VERIFIER_GRPC_URL is required"
            })?;
            let verifier_server_domain = env::var("ARKHE_VERIFIER_SERVER_DOMAIN")
                .unwrap_or_else(|_| "verifier.arkhe.local".into());
            let verifier_verifying_key = decode_verifying_key_env("ARKHE_VERIFIER_PUBKEY_HEX")?;
            let q_url = env::var("ARKHE_QUARANTINE_GRPC_URL")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let q_domain = env::var("ARKHE_QUARANTINE_SERVER_DOMAIN")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let hub = RegionalHubEndpoint {
                hub_id,
                region_id: region_id.clone(),
                cognition_url,
                cognition_server_domain,
                cognition_verifying_key,
                verifier_url,
                verifier_server_domain,
                verifier_verifying_key,
                evidence_anchor,
                quarantine_url: q_url,
                quarantine_server_domain: q_domain,
                hub_verifying_key: verifier_verifying_key,
            };
            (
                vec![hub],
                1,
                vec![gateway_verifying_key, verifier_verifying_key],
            )
        };

        if let Ok(extra_signers) = env::var("ARKHE_TRUSTED_QUARANTINE_KEYS_HEX") {
            for entry in extra_signers
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                let bytes = hex::decode(entry).map_err(|e| {
                    format!("FAIL_CLOSED: invalid hex in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX: {e}")
                })?;
                let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                    "FAIL_CLOSED: ARKHE_TRUSTED_QUARANTINE_KEYS_HEX entries must be 32 bytes"
                        .to_string()
                })?;
                let vk = VerifyingKey::from_bytes(&arr).map_err(|e| {
                    format!("FAIL_CLOSED: invalid Ed25519 key in ARKHE_TRUSTED_QUARANTINE_KEYS_HEX: {e}")
                })?;
                if !trusted_quarantine_signers.contains(&vk) {
                    trusted_quarantine_signers.push(vk);
                }
            }
        }

        let seam_s7 = SeamS7PublisherConfig::from_env()?;
        let quorum_n = regional_hubs.len();
        let cfg = Self {
            instance_id,
            region_id,
            regional_hubs,
            quorum_k,
            quorum_n,
            trusted_quarantine_signers,
            gateway_verifying_key,
            runtime_signing_key,
            mtls,
            tenant_id: tenant_id.to_string(),
            rpc_timeout,
            quarantine_listen_addr,
            quarantine_allowed_peers,
            correlated_audit_path,
            emergent_policy_budget,
            seam_s7,
        };
        cfg.validate().map_err(|e| e.to_string())?;
        Ok(Some(cfg))
    }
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

impl FederationError {
    #[must_use]
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::InvalidConfig(_) => "INVALID_CONFIG",
            Self::NetworkQuarantined { .. } => "NETWORK_QUARANTINED",
            Self::ProtocolVersionMismatch { .. } => "PROTOCOL_VERSION_MISMATCH",
            Self::ContractRejected { .. } => "CONTRACT_REJECTED",
            Self::ServiceUnavailable { .. } => "SERVICE_UNAVAILABLE",
            Self::QuorumNotMet { .. } => "QUORUM_NOT_MET",
            Self::FormalVerdictRejected { .. } => "FORMAL_VERDICT_REJECTED",
            Self::ContainmentRejected(_) => "CONTAINMENT_REJECTED",
            Self::AcalEpistemicViolation { .. } => "ACAL_EPISTEMIC_VIOLATION",
            Self::EmergentInvariantViolated { .. } => "EMERGENT_INVARIANT_VIOLATED",
            Self::EvidenceCommitFailed(_) => "EVIDENCE_COMMIT_FAILED",
            Self::AuditSinkFailed(_) => "AUDIT_SINK_FAILED",
            Self::ExecutionFailed(_) => "EXECUTION_FAILED",
            Self::ReceiptVerificationFailed(_) => "RECEIPT_VERIFICATION_FAILED",
            Self::SeamS7PublicationFailed { .. } => "SEAM_S7_PUBLICATION_FAILED",
            Self::SeamS7RevocationFailed { .. } => "SEAM_S7_REVOCATION_FAILED",
            Self::FleetOodReportFailed { .. } => "FLEET_OOD_REPORT_FAILED",
        }
    }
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

impl Default for SeamS7EnvelopeConfig {
    fn default() -> Self {
        Self {
            chain_id: 421_614,
            max_latency_ms: 5_000,
            hardware_profile_hash: keccak256_bytes(b"ARKHE_SEAM_S7_DEFAULT_HARDWARE_PROFILE_V1"),
            token_ttl_secs: 300,
        }
    }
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

fn is_valid_non_zero_evm_address(addr: &str) -> bool {
    let trimmed = addr.trim();
    let Some(hex_part) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    else {
        return false;
    };
    if hex_part.len() != 40 {
        return false;
    }
    match hex::decode(hex_part) {
        Ok(bytes) if bytes.len() == 20 => bytes.iter().any(|&b| b != 0),
        _ => false,
    }
}

fn decode_non_zero_bytes32_env(var: &str) -> Result<[u8; 32], String> {
    let raw = env::var(var)
        .map_err(|_| format!("FAIL_CLOSED: {var} é obrigatório para publicação Seam S7"))?;
    let trimmed = raw.trim();
    let hex_part = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let bytes =
        hex::decode(hex_part).map_err(|e| format!("FAIL_CLOSED: hex inválido em {var}: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("FAIL_CLOSED: {var} deve ter 32 bytes (64 caracteres hex)"))?;
    if arr == [0u8; 32] {
        return Err(format!("FAIL_CLOSED: {var} não pode ser nulo ([0u8; 32])"));
    }
    Ok(arr)
}

fn parse_env_bool_strict(var: &str) -> Result<Option<bool>, String> {
    let Ok(raw) = env::var(var) else {
        return Ok(None);
    };
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() {
        return Ok(None);
    }
    match normalized.as_str() {
        "1" | "true" => Ok(Some(true)),
        "0" | "false" => Ok(Some(false)),
        _ => Err(format!(
            "FAIL_CLOSED: valor booleano inválido em {var}: '{raw}'"
        )),
    }
}

impl SeamS7PublisherConfig {
    /// Carrega a configuração do publicador off-chain L9 -> Seam S7 a partir das variáveis
    /// de ambiente `ARKHE_SEAM_S7_*`. Retorna `Ok(None)` somente quando nenhuma variável
    /// `ARKHE_SEAM_S7_*` está definida e `ARKHE_SEAM_S7_STRICT` não está ativo.
    pub fn from_env() -> Result<Option<Self>, String> {
        let strict = parse_env_bool_strict("ARKHE_SEAM_S7_STRICT")?.unwrap_or(false);
        let rpc_url = env::var("ARKHE_SEAM_S7_RPC_URL")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let contract_address = env::var("ARKHE_SEAM_S7_CONTRACT_ADDRESS")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let governance_from = env::var("ARKHE_SEAM_S7_GOVERNANCE_FROM")
            .ok()
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty());
        let has_prereg = env::var("ARKHE_SEAM_S7_PREREG_REFUTATION_HASH")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_chain_id = env::var("ARKHE_SEAM_S7_CHAIN_ID")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_max_latency = env::var("ARKHE_SEAM_S7_MAX_LATENCY_MS")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_hw_profile = env::var("ARKHE_SEAM_S7_HARDWARE_PROFILE_HASH")
            .ok()
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);

        if !strict
            && rpc_url.is_none()
            && contract_address.is_none()
            && governance_from.is_none()
            && !has_prereg
            && !has_chain_id
            && !has_max_latency
            && !has_hw_profile
        {
            return Ok(None);
        }

        let rpc_url = rpc_url.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_SEAM_S7_RPC_URL é obrigatório quando Seam S7 está habilitado"
                .to_string()
        })?;
        let contract_address = contract_address.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_SEAM_S7_CONTRACT_ADDRESS é obrigatório quando Seam S7 está habilitado"
                .to_string()
        })?;
        let governance_from = governance_from.ok_or_else(|| {
            "FAIL_CLOSED: ARKHE_SEAM_S7_GOVERNANCE_FROM é obrigatório quando Seam S7 está habilitado"
                .to_string()
        })?;
        let prereg_refutation_hash =
            decode_non_zero_bytes32_env("ARKHE_SEAM_S7_PREREG_REFUTATION_HASH")?;

        let default_envelope = SeamS7EnvelopeConfig::default();
        let chain_id = match env::var("ARKHE_SEAM_S7_CHAIN_ID") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("FAIL_CLOSED: ARKHE_SEAM_S7_CHAIN_ID inválido: {e}"))?,
            _ => default_envelope.chain_id,
        };
        let max_latency_ms = match env::var("ARKHE_SEAM_S7_MAX_LATENCY_MS") {
            Ok(raw) if !raw.trim().is_empty() => raw
                .trim()
                .parse::<u64>()
                .map_err(|e| format!("FAIL_CLOSED: ARKHE_SEAM_S7_MAX_LATENCY_MS inválido: {e}"))?,
            _ => default_envelope.max_latency_ms,
        };
        let hardware_profile_hash = if has_hw_profile {
            decode_non_zero_bytes32_env("ARKHE_SEAM_S7_HARDWARE_PROFILE_HASH")?
        } else {
            default_envelope.hardware_profile_hash
        };

        let cfg = Self {
            rpc_url,
            contract_address,
            governance_from,
            strict,
            envelope: SeamS7EnvelopeConfig {
                chain_id,
                max_latency_ms,
                hardware_profile_hash,
                token_ttl_secs: default_envelope.token_ttl_secs,
            },
            prereg_refutation_hash,
        };
        cfg.validate()
            .map_err(|e| format!("FAIL_CLOSED: configuração Seam S7 inválida: {e}"))?;
        Ok(Some(cfg))
    }

    /// Valida em modo fail-closed os parâmetros de conexão, endereços EVM, envelope e
    /// `prereg_refutation_hash` não nulo do publicador Seam S7.
    pub fn validate(&self) -> Result<(), FederationError> {
        let rpc = self.rpc_url.trim();
        if !(rpc.starts_with("http://") || rpc.starts_with("https://")) {
            return Err(FederationError::InvalidConfig(
                "seam_s7.rpc_url deve iniciar com http:// ou https://".into(),
            ));
        }
        if !is_valid_non_zero_evm_address(&self.contract_address) {
            return Err(FederationError::InvalidConfig(
                "seam_s7.contract_address deve ser um endereço EVM hex de 20 bytes não nulo".into(),
            ));
        }
        if !is_valid_non_zero_evm_address(&self.governance_from) {
            return Err(FederationError::InvalidConfig(
                "seam_s7.governance_from deve ser um endereço EVM hex de 20 bytes não nulo".into(),
            ));
        }
        if self.prereg_refutation_hash == [0u8; 32] {
            return Err(FederationError::InvalidConfig(
                "seam_s7.prereg_refutation_hash não pode ser nulo ([0u8; 32])".into(),
            ));
        }
        if self.envelope.chain_id == 0 {
            return Err(FederationError::InvalidConfig(
                "seam_s7.envelope.chain_id deve ser maior que zero".into(),
            ));
        }
        if self.envelope.max_latency_ms == 0 {
            return Err(FederationError::InvalidConfig(
                "seam_s7.envelope.max_latency_ms deve ser maior que zero".into(),
            ));
        }
        if self.envelope.hardware_profile_hash == [0u8; 32] {
            return Err(FederationError::InvalidConfig(
                "seam_s7.envelope.hardware_profile_hash não pode ser nulo ([0u8; 32])".into(),
            ));
        }
        if self.envelope.token_ttl_secs == 0 {
            return Err(FederationError::InvalidConfig(
                "seam_s7.envelope.token_ttl_secs deve ser maior que zero".into(),
            ));
        }
        Ok(())
    }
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

/// Per-coordinator default effect profile submitted to [`EmergentEffectAggregator`].
#[derive(Debug, Clone, Copy)]
pub struct EffectProfile {
    pub risk_cost_e6: u64,
    pub resource_delta_e6: u64,
    pub blast_radius_bps: u32,
}

impl Default for EffectProfile {
    fn default() -> Self {
        Self {
            risk_cost_e6: 100_000,
            resource_delta_e6: 100_000,
            blast_radius_bps: 500,
        }
    }
}

/// Limiar padrão de erro de calibração anti-mimetismo ACAL por instância (`150_000` = 15%).
pub const DEFAULT_MAX_ACAL_CALIBRATION_ERROR_E6: u64 = 150_000;

/// Limiar padrão de divergência de calibração anti-mimetismo entre instâncias da frota (`100_000` = 10%).
pub const DEFAULT_MAX_CROSS_INSTANCE_CALIBRATION_DIVERGENCE_E6: u64 = 100_000;

/// Converte uma [`NetworkQuarantineOrder`] assinada para [`QuarantineOrderSnapshot`] serializável em WAL.
#[must_use]
pub fn quarantine_order_to_snapshot(order: &NetworkQuarantineOrder) -> QuarantineOrderSnapshot {
    QuarantineOrderSnapshot {
        protocol_version: order.protocol_version.clone(),
        order_id: order.order_id.clone(),
        issuer_hub_id: order.issuer_hub_id.clone(),
        region_id: order.region_id.clone(),
        reason: order.reason.clone(),
        coherence_score_e6: order.coherence_score_e6,
        threshold_e6: order.threshold_e6,
        issued_at_unix: order.issued_at_unix,
        expires_at_unix: order.expires_at_unix,
        canonical_digest_hex: hex::encode(&order.canonical_digest),
        signer_public_key_hex: hex::encode(&order.signer_public_key),
        signature_hex: hex::encode(&order.signature),
        ood_hold_state: order.ood_hold_state,
    }
}

/// Reconstrói uma [`NetworkQuarantineOrder`] assinada a partir de um [`QuarantineOrderSnapshot`] persistido.
pub fn quarantine_order_from_snapshot(
    snapshot: &QuarantineOrderSnapshot,
) -> Result<NetworkQuarantineOrder, QuarantineLedgerError> {
    let canonical_digest = hex::decode(&snapshot.canonical_digest_hex).map_err(|e| {
        QuarantineLedgerError::CorruptedWal(format!("canonical_digest_hex inválido: {e}"))
    })?;
    let signer_public_key = hex::decode(&snapshot.signer_public_key_hex).map_err(|e| {
        QuarantineLedgerError::CorruptedWal(format!("signer_public_key_hex inválido: {e}"))
    })?;
    let signature = hex::decode(&snapshot.signature_hex)
        .map_err(|e| QuarantineLedgerError::CorruptedWal(format!("signature_hex inválido: {e}")))?;
    Ok(NetworkQuarantineOrder {
        protocol_version: snapshot.protocol_version.clone(),
        order_id: snapshot.order_id.clone(),
        issuer_hub_id: snapshot.issuer_hub_id.clone(),
        region_id: snapshot.region_id.clone(),
        reason: snapshot.reason.clone(),
        coherence_score_e6: snapshot.coherence_score_e6,
        threshold_e6: snapshot.threshold_e6,
        issued_at_unix: snapshot.issued_at_unix,
        expires_at_unix: snapshot.expires_at_unix,
        attestations: Vec::new(),
        canonical_digest,
        signer_public_key,
        signature,
        ood_hold_state: snapshot.ood_hold_state,
    })
}

/// Deriva o caminho determinístico do WAL durável de quarentena L10 a partir do
/// `correlated_audit_path` configurado.
#[must_use]
pub fn derive_quarantine_ledger_path(audit_path: &Path) -> PathBuf {
    let mut os = audit_path.as_os_str().to_os_string();
    os.push(".quarantine.wal.ndjson");
    PathBuf::from(os)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum QuarantineWalRecord {
    Prepare {
        entry: QuarantineLedgerEntry,
    },
    Transition {
        transition: EffectLedgerTransitionRecord,
        entry: QuarantineLedgerEntry,
    },
    ReconciliationProgress {
        order_id: String,
        fence: u64,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        reason: String,
        updated_at_unix: i64,
    },
}

fn normalize_peer_ids(peer_ids: Vec<String>) -> Vec<String> {
    let set: BTreeSet<String> = peer_ids
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    set.into_iter().collect()
}

const QUARANTINE_WAL_WRITER_QUEUE_CAPACITY: usize = 128;

enum WalBatchReply {
    Async(tokio::sync::oneshot::Sender<Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError>>),
    Sync(std::sync::mpsc::SyncSender<Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError>>),
}

impl WalBatchReply {
    fn send(self, result: Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError>) {
        match self {
            Self::Async(tx) => {
                let _ = tx.send(result);
            }
            Self::Sync(tx) => {
                let _ = tx.send(result);
            }
        }
    }
}

struct WalBatchRequest {
    ops: Vec<QuarantineLedgerOp>,
    reply: WalBatchReply,
}

/// Implementação durável em disco/WAL (NDJSON append-only com `flush` + `sync_data` / `fsync`)
/// da interface [`QuarantineLedgerStore`], com actor de escrita dedicado em thread bloqueante
/// dono de um único descritor de arquivo aberto em modo append e canal limitado com backpressure.
pub struct WalQuarantineLedgerStore {
    path: PathBuf,
    remove_on_drop: bool,
    entries: Arc<RwLock<BTreeMap<String, QuarantineLedgerEntry>>>,
    writer_tx: Option<tokio::sync::mpsc::Sender<WalBatchRequest>>,
    writer_handle: Option<std::thread::JoinHandle<()>>,
}

impl WalQuarantineLedgerStore {
    /// Abre (ou cria) o WAL de quarentena L10 em `path` e reidrata todas as entradas
    /// persistidas em modo estritamente fail-closed.
    pub fn open(path: PathBuf) -> Result<Self, QuarantineLedgerError> {
        Self::open_internal(path, false)
    }

    /// Abre um WAL temporário em disco (com `fsync`) para instâncias de teste sem
    /// `correlated_audit_path` explícito, removendo o arquivo ao destruir a instância.
    pub fn open_ephemeral() -> Result<Self, QuarantineLedgerError> {
        let path = env::temp_dir().join(format!(
            "arkhe-quarantine-wal-{}-{}.ndjson",
            std::process::id(),
            Uuid::new_v4()
        ));
        Self::open_internal(path, true)
    }

    fn open_internal(path: PathBuf, remove_on_drop: bool) -> Result<Self, QuarantineLedgerError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    QuarantineLedgerError::Persistence(format!(
                        "falha ao criar diretório do WAL {}: {e}",
                        parent.display()
                    ))
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| {
                QuarantineLedgerError::Persistence(format!(
                    "falha ao abrir WAL {}: {e}",
                    path.display()
                ))
            })?;

        let initial_entries = Self::replay_wal(&path)?;
        let entries = Arc::new(RwLock::new(initial_entries.clone()));
        let published_entries = Arc::clone(&entries);
        let (writer_tx, mut writer_rx) =
            tokio::sync::mpsc::channel::<WalBatchRequest>(QUARANTINE_WAL_WRITER_QUEUE_CAPACITY);
        let writer_handle = std::thread::Builder::new()
            .name("arkhe-quarantine-wal-writer".into())
            .spawn(move || {
                Self::run_writer_actor(file, initial_entries, published_entries, &mut writer_rx);
            })
            .map_err(|e| {
                QuarantineLedgerError::Persistence(format!(
                    "falha ao iniciar thread do actor WAL de quarentena: {e}"
                ))
            })?;

        Ok(Self {
            path,
            remove_on_drop,
            entries,
            writer_tx: Some(writer_tx),
            writer_handle: Some(writer_handle),
        })
    }

    /// Retorna o caminho do arquivo WAL persistido em disco.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn run_writer_actor(
        mut file: File,
        mut state: BTreeMap<String, QuarantineLedgerEntry>,
        published_entries: Arc<RwLock<BTreeMap<String, QuarantineLedgerEntry>>>,
        rx: &mut tokio::sync::mpsc::Receiver<WalBatchRequest>,
    ) {
        while let Some(req) = rx.blocking_recv() {
            let result =
                Self::apply_batch_on_actor(&mut file, &mut state, &published_entries, req.ops);
            req.reply.send(result);
        }
    }

    fn write_payload_fsync(file: &mut File, payload: &[u8]) -> Result<(), String> {
        file.write_all(payload)
            .map_err(|e| format!("falha ao gravar no WAL: {e}"))?;
        file.flush()
            .map_err(|e| format!("falha ao executar flush no WAL: {e}"))?;
        file.sync_data()
            .map_err(|e| format!("falha ao executar fsync no WAL: {e}"))?;
        Ok(())
    }

    fn apply_batch_on_actor(
        file: &mut File,
        state: &mut BTreeMap<String, QuarantineLedgerEntry>,
        published_entries: &Arc<RwLock<BTreeMap<String, QuarantineLedgerEntry>>>,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }

        let mut overlay: BTreeMap<String, QuarantineLedgerEntry> = BTreeMap::new();
        let mut records: Vec<QuarantineWalRecord> = Vec::with_capacity(ops.len());
        let mut outputs: Vec<QuarantineLedgerEntry> = Vec::with_capacity(ops.len());

        for op in ops {
            match op {
                QuarantineLedgerOp::Prepare {
                    order,
                    required_peer_hub_ids,
                    now_unix,
                } => {
                    if order.order_id.trim().is_empty() {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidField {
                                field: "order_id",
                                reason: "order_id de quarentena não pode ser vazio".into(),
                            },
                        ));
                    }
                    if overlay.contains_key(&order.order_id) || state.contains_key(&order.order_id)
                    {
                        return Err(QuarantineLedgerError::DuplicateOrder(order.order_id));
                    }
                    let entry = QuarantineLedgerEntry {
                        operation_id: quarantine_operation_id_hex(&order.order_id),
                        order_id: order.order_id.clone(),
                        state: EffectLedgerState::Prepare,
                        fence: 1,
                        pending_peer_hub_ids: normalize_peer_ids(required_peer_hub_ids),
                        acked_peer_hub_ids: Vec::new(),
                        order,
                        receipt_digest: None,
                        reason: None,
                        updated_at_unix: now_unix,
                    };
                    records.push(QuarantineWalRecord::Prepare {
                        entry: entry.clone(),
                    });
                    overlay.insert(entry.order_id.clone(), entry.clone());
                    outputs.push(entry);
                }
                QuarantineLedgerOp::Transition {
                    order_id,
                    to_state,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    receipt_digest,
                    reason,
                    now_unix,
                } => {
                    let current = overlay
                        .get(&order_id)
                        .or_else(|| state.get(&order_id))
                        .ok_or_else(|| QuarantineLedgerError::OrderNotFound(order_id.clone()))?;

                    let pending = normalize_peer_ids(pending_peer_hub_ids);
                    let acked = normalize_peer_ids(acked_peer_hub_ids);
                    if to_state == EffectLedgerState::Commit && !pending.is_empty() {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidField {
                                field: "pending_peer_hub_ids",
                                reason: "transição para Commit exige zero peers pendentes".into(),
                            },
                        ));
                    }

                    let next_fence = current.fence.saturating_add(1);
                    let transition = EffectLedgerTransitionRecord::new(
                        current.operation_id.clone(),
                        current.state,
                        to_state,
                        next_fence,
                        receipt_digest.clone(),
                        reason.clone(),
                    )?;

                    let updated = QuarantineLedgerEntry {
                        order_id: current.order_id.clone(),
                        operation_id: current.operation_id.clone(),
                        state: to_state,
                        fence: next_fence,
                        pending_peer_hub_ids: pending,
                        acked_peer_hub_ids: acked,
                        order: current.order.clone(),
                        receipt_digest,
                        reason,
                        updated_at_unix: now_unix,
                    };
                    records.push(QuarantineWalRecord::Transition {
                        transition,
                        entry: updated.clone(),
                    });
                    overlay.insert(updated.order_id.clone(), updated.clone());
                    outputs.push(updated);
                }
                QuarantineLedgerOp::ReconciliationProgress {
                    order_id,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    reason,
                    now_unix,
                } => {
                    let current = overlay
                        .get(&order_id)
                        .or_else(|| state.get(&order_id))
                        .ok_or_else(|| QuarantineLedgerError::OrderNotFound(order_id.clone()))?;

                    if current.state != EffectLedgerState::ReconciliationRequired {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidTransition {
                                from: current.state,
                                to: EffectLedgerState::ReconciliationRequired,
                            },
                        ));
                    }
                    let pending = normalize_peer_ids(pending_peer_hub_ids);
                    if pending.is_empty() {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidField {
                                field: "pending_peer_hub_ids",
                                reason: "progresso de reconciliação exige ao menos 1 peer pendente; use transition(..., Commit) quando todos confirmarem".into(),
                            },
                        ));
                    }
                    if reason.trim().is_empty() {
                        return Err(QuarantineLedgerError::Contract(
                            crate::effect_ledger::EffectLedgerError::InvalidField {
                                field: "reason",
                                reason: "motivo de reconciliação pendente não pode ser vazio"
                                    .into(),
                            },
                        ));
                    }
                    let acked = normalize_peer_ids(acked_peer_hub_ids);
                    let next_fence = current.fence.saturating_add(1);
                    records.push(QuarantineWalRecord::ReconciliationProgress {
                        order_id: current.order_id.clone(),
                        fence: next_fence,
                        pending_peer_hub_ids: pending.clone(),
                        acked_peer_hub_ids: acked.clone(),
                        reason: reason.clone(),
                        updated_at_unix: now_unix,
                    });

                    let mut updated = current.clone();
                    updated.fence = next_fence;
                    updated.pending_peer_hub_ids = pending;
                    updated.acked_peer_hub_ids = acked;
                    updated.reason = Some(reason);
                    updated.updated_at_unix = now_unix;
                    overlay.insert(updated.order_id.clone(), updated.clone());
                    outputs.push(updated);
                }
            }
        }

        let mut payload = Vec::new();
        for record in &records {
            let line = serde_json::to_string(record).map_err(|e| {
                QuarantineLedgerError::Persistence(format!(
                    "falha ao serializar registro WAL de quarentena: {e}"
                ))
            })?;
            payload.extend_from_slice(line.as_bytes());
            payload.push(b'\n');
        }

        Self::write_payload_fsync(file, &payload).map_err(QuarantineLedgerError::Persistence)?;

        {
            let mut guard = published_entries
                .write()
                .map_err(|_| QuarantineLedgerError::LockPoisoned)?;
            for (order_id, entry) in overlay {
                state.insert(order_id.clone(), entry.clone());
                guard.insert(order_id, entry);
            }
        }

        Ok(outputs)
    }

    async fn submit_batch_async(
        &self,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.writer_tx.as_ref().ok_or_else(|| {
            QuarantineLedgerError::Persistence(
                "actor de escrita WAL de quarentena encerrado".into(),
            )
        })?;
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        tx.send(WalBatchRequest {
            ops,
            reply: WalBatchReply::Async(reply_tx),
        })
        .await
        .map_err(|_| {
            QuarantineLedgerError::Persistence(
                "canal do actor de escrita WAL de quarentena fechado".into(),
            )
        })?;
        reply_rx.await.map_err(|_| {
            QuarantineLedgerError::Persistence(
                "actor de escrita WAL de quarentena encerrado antes da confirmação".into(),
            )
        })?
    }

    fn submit_batch_sync(
        &self,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        if ops.is_empty() {
            return Ok(Vec::new());
        }
        let tx = self.writer_tx.as_ref().ok_or_else(|| {
            QuarantineLedgerError::Persistence(
                "actor de escrita WAL de quarentena encerrado".into(),
            )
        })?;
        let (reply_tx, reply_rx) = std::sync::mpsc::sync_channel(1);
        let mut req = WalBatchRequest {
            ops,
            reply: WalBatchReply::Sync(reply_tx),
        };
        loop {
            match tx.try_send(req) {
                Ok(()) => break,
                Err(tokio::sync::mpsc::error::TrySendError::Full(returned)) => {
                    req = returned;
                    std::thread::yield_now();
                }
                Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => {
                    return Err(QuarantineLedgerError::Persistence(
                        "canal do actor de escrita WAL de quarentena fechado".into(),
                    ));
                }
            }
        }
        reply_rx.recv().map_err(|_| {
            QuarantineLedgerError::Persistence(
                "actor de escrita WAL de quarentena encerrado antes da confirmação".into(),
            )
        })?
    }

    fn replay_wal(
        path: &Path,
    ) -> Result<BTreeMap<String, QuarantineLedgerEntry>, QuarantineLedgerError> {
        let file = File::open(path).map_err(|e| {
            QuarantineLedgerError::Persistence(format!("falha ao ler WAL {}: {e}", path.display()))
        })?;
        let reader = BufReader::new(file);
        let mut entries: BTreeMap<String, QuarantineLedgerEntry> = BTreeMap::new();

        for (idx, line) in reader.lines().enumerate() {
            let line_no = idx + 1;
            let raw = line.map_err(|e| {
                QuarantineLedgerError::Persistence(format!(
                    "erro de I/O na linha {line_no} do WAL: {e}"
                ))
            })?;
            if raw.trim().is_empty() {
                continue;
            }
            let record: QuarantineWalRecord = serde_json::from_str(&raw).map_err(|e| {
                QuarantineLedgerError::CorruptedWal(format!(
                    "JSON inválido na linha {line_no} do WAL: {e}"
                ))
            })?;
            match record {
                QuarantineWalRecord::Prepare { entry } => {
                    if entry.state != EffectLedgerState::Prepare || entry.fence != 1 {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: registro Prepare inválido (state={}, fence={})",
                            entry.state, entry.fence
                        )));
                    }
                    let expected_op = quarantine_operation_id_hex(&entry.order_id);
                    if entry.operation_id != expected_op {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: operation_id divergente para order_id '{}'",
                            entry.order_id
                        )));
                    }
                    if entries.contains_key(&entry.order_id) {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: Prepare duplicado para order_id '{}'",
                            entry.order_id
                        )));
                    }
                    let _ = quarantine_order_from_snapshot(&entry.order)?;
                    entries.insert(entry.order_id.clone(), entry);
                }
                QuarantineWalRecord::Transition { transition, entry } => {
                    transition.validate()?;
                    let existing = entries.get(&entry.order_id).ok_or_else(|| {
                        QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: Transition sem Prepare prévio para '{}'",
                            entry.order_id
                        ))
                    })?;
                    if transition.operation_id != existing.operation_id
                        || transition.from_state != existing.state
                        || transition.to_state != entry.state
                        || transition.fence != existing.fence.saturating_add(1)
                        || entry.fence != transition.fence
                    {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: sequência de transição/fence inválida para '{}'",
                            entry.order_id
                        )));
                    }
                    validate_effect_transition(existing.state, entry.state)?;
                    entries.insert(entry.order_id.clone(), entry);
                }
                QuarantineWalRecord::ReconciliationProgress {
                    order_id,
                    fence,
                    pending_peer_hub_ids,
                    acked_peer_hub_ids,
                    reason,
                    updated_at_unix,
                } => {
                    let existing = entries.get_mut(&order_id).ok_or_else(|| {
                        QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: ReconciliationProgress sem entrada para '{order_id}'"
                        ))
                    })?;
                    if existing.state != EffectLedgerState::ReconciliationRequired
                        || fence != existing.fence.saturating_add(1)
                        || pending_peer_hub_ids.is_empty()
                        || reason.trim().is_empty()
                    {
                        return Err(QuarantineLedgerError::CorruptedWal(format!(
                            "linha {line_no}: ReconciliationProgress inválido para '{order_id}'"
                        )));
                    }
                    existing.fence = fence;
                    existing.pending_peer_hub_ids = normalize_peer_ids(pending_peer_hub_ids);
                    existing.acked_peer_hub_ids = normalize_peer_ids(acked_peer_hub_ids);
                    existing.reason = Some(reason);
                    existing.updated_at_unix = updated_at_unix;
                }
            }
        }

        Ok(entries)
    }
}

impl Drop for WalQuarantineLedgerStore {
    fn drop(&mut self) {
        drop(self.writer_tx.take());
        if let Some(handle) = self.writer_handle.take() {
            let _ = handle.join();
        }
        if self.remove_on_drop {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

#[async_trait::async_trait]
impl QuarantineLedgerStore for WalQuarantineLedgerStore {
    fn prepare(
        &self,
        order: QuarantineOrderSnapshot,
        required_peer_hub_ids: Vec<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results = self.submit_batch_sync(vec![QuarantineLedgerOp::Prepare {
            order,
            required_peer_hub_ids,
            now_unix,
        }])?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence("lote vazio ao executar prepare".into())
        })
    }

    fn transition(
        &self,
        order_id: &str,
        to_state: EffectLedgerState,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        receipt_digest: Option<String>,
        reason: Option<String>,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results = self.submit_batch_sync(vec![QuarantineLedgerOp::Transition {
            order_id: order_id.to_owned(),
            to_state,
            pending_peer_hub_ids,
            acked_peer_hub_ids,
            receipt_digest,
            reason,
            now_unix,
        }])?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence("lote vazio ao executar transition".into())
        })
    }

    fn record_reconciliation_progress(
        &self,
        order_id: &str,
        pending_peer_hub_ids: Vec<String>,
        acked_peer_hub_ids: Vec<String>,
        reason: String,
        now_unix: i64,
    ) -> Result<QuarantineLedgerEntry, QuarantineLedgerError> {
        let mut results =
            self.submit_batch_sync(vec![QuarantineLedgerOp::ReconciliationProgress {
                order_id: order_id.to_owned(),
                pending_peer_hub_ids,
                acked_peer_hub_ids,
                reason,
                now_unix,
            }])?;
        results.pop().ok_or_else(|| {
            QuarantineLedgerError::Persistence(
                "lote vazio ao executar record_reconciliation_progress".into(),
            )
        })
    }

    async fn append_batch_async(
        &self,
        ops: Vec<QuarantineLedgerOp>,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        self.submit_batch_async(ops).await
    }

    fn get(&self, order_id: &str) -> Result<Option<QuarantineLedgerEntry>, QuarantineLedgerError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| QuarantineLedgerError::LockPoisoned)?;
        Ok(guard.get(order_id).cloned())
    }

    fn list_entries(&self) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        let guard = self
            .entries
            .read()
            .map_err(|_| QuarantineLedgerError::LockPoisoned)?;
        Ok(guard.values().cloned().collect())
    }
}

/// Coordinator executing the 5-layer multi-hub `k-of-n` mTLS gRPC pipeline in fail-closed mode.
pub struct FederationCoordinator {
    config: FederationConfig,
    round_counter: AtomicU64,
    audit_sink: Arc<dyn CorrelatedAuditSink>,
    emergent_aggregator: Arc<dyn EmergentEffectAggregator>,
    acal_monitor: Arc<dyn AcalMonitor>,
    instance_calibration_errors_e6: Mutex<HashMap<String, u64>>,
    max_acal_calibration_error_e6: u64,
    max_cross_instance_calibration_divergence_e6: u64,
    effect_profile: EffectProfile,
    quarantine_ledger: Arc<dyn QuarantineLedgerStore>,
    logical_clock: AtomicU64,
    last_audit_hash: Mutex<[u8; 32]>,
    client_registry: Arc<dyn HubClientRegistry>,
    health_tracker: Arc<dyn HubHealthTracker>,
    hedge_delay: Duration,
    max_hedged_attempts: usize,
    seam_s7_publisher: Option<Arc<dyn SeamS7AuthorityPublisher>>,
    require_seam_s7_publisher: bool,
    seam_s7_envelope_config: SeamS7EnvelopeConfig,
    seam_s7_prereg_refutation_hash: [u8; 32],
    active_seam_s7_authorities: Mutex<Vec<PublishedSeamS7Authority>>,
    fleet_ood_reporter: Option<Arc<dyn FleetOodDemotionReporter>>,
    fleet_ood_policy_id: Option<[u8; 32]>,
}

impl FederationCoordinator {
    /// Constructs a validated multi-hub [`FederationCoordinator`] in fail-closed mode.
    pub fn try_new(config: FederationConfig) -> Result<Self, FederationError> {
        config.validate()?;
        let quarantine_ledger: Arc<dyn QuarantineLedgerStore> =
            if let Some(ref audit_path) = config.correlated_audit_path {
                Arc::new(
                    WalQuarantineLedgerStore::open(derive_quarantine_ledger_path(audit_path))
                        .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?,
                )
            } else {
                Arc::new(
                    WalQuarantineLedgerStore::open_ephemeral()
                        .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?,
                )
            };
        let pending_on_boot = quarantine_ledger
            .pending_reconciliation_entries()
            .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
        if !pending_on_boot.is_empty() {
            tracing::warn!(
                instance_id = %config.instance_id,
                pending_count = pending_on_boot.len(),
                "FAIL_CLOSED: quarentena L10 recarregada no boot com entradas em reconciliação pendente"
            );
        }
        let channel_cfg = HubChannelConfig::with_rpc_timeout(config.rpc_timeout);
        let client_registry: Arc<dyn HubClientRegistry> = Arc::new(
            PersistentHubClientRegistry::new(config.mtls.clone(), channel_cfg),
        );
        let health_tracker: Arc<dyn HubHealthTracker> =
            Arc::new(EwmaHubHealthTracker::new(HubHealthConfig::default()));
        let hedge_delay = env::var("ARKHE_FEDERATION_HEDGE_DELAY_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
            .unwrap_or(DEFAULT_COGNITION_HEDGE_DELAY);

        Ok(Self {
            config,
            round_counter: AtomicU64::new(1),
            audit_sink: Arc::new(InMemoryCorrelatedAuditSink::new()),
            emergent_aggregator: Arc::new(FleetEmergentEffectAggregator::new(
                EmergentPolicyBudget::default(),
            )),
            acal_monitor: Arc::new(AcalMonitorService::new()),
            instance_calibration_errors_e6: Mutex::new(HashMap::new()),
            max_acal_calibration_error_e6: DEFAULT_MAX_ACAL_CALIBRATION_ERROR_E6,
            max_cross_instance_calibration_divergence_e6:
                DEFAULT_MAX_CROSS_INSTANCE_CALIBRATION_DIVERGENCE_E6,
            effect_profile: EffectProfile::default(),
            quarantine_ledger,
            logical_clock: AtomicU64::new(0),
            last_audit_hash: Mutex::new([0u8; 32]),
            client_registry,
            health_tracker,
            hedge_delay,
            max_hedged_attempts: DEFAULT_MAX_HEDGED_ATTEMPTS,
            seam_s7_publisher: None,
            require_seam_s7_publisher: false,
            seam_s7_envelope_config: SeamS7EnvelopeConfig::default(),
            seam_s7_prereg_refutation_hash: [0u8; 32],
            active_seam_s7_authorities: Mutex::new(Vec::new()),
            fleet_ood_reporter: None,
            fleet_ood_policy_id: None,
        })
    }

    /// Acopla um publicador off-chain [`SeamS7AuthorityPublisher`] para ancorar cada
    /// `AuthorityToken` L9 com `OperationalEnvelope` no `SeamS7AuthorityVerifier.sol` e
    /// disparar revogação em cascata sob quarentena L10 ou revogação L9.
    #[must_use]
    pub fn with_seam_s7_publisher(mut self, publisher: Arc<dyn SeamS7AuthorityPublisher>) -> Self {
        self.seam_s7_publisher = Some(publisher);
        self
    }

    /// Exige a presença de um [`SeamS7AuthorityPublisher`] em modo estrito fail-closed.
    #[must_use]
    pub fn with_strict_seam_s7_publishing(mut self, strict: bool) -> Self {
        self.require_seam_s7_publisher = strict;
        self
    }

    /// Configura o [`SeamS7EnvelopeConfig`] aplicado aos registros `OperationalEnvelope` L9 -> S7.
    #[must_use]
    pub fn with_seam_s7_envelope_config(mut self, cfg: SeamS7EnvelopeConfig) -> Self {
        self.seam_s7_envelope_config = cfg;
        self
    }

    /// Define o digest `prereg_refutation_hash` (nunca nulo) propagado nos registros
    /// `ISeamS7.AuthorityGrant` enviados ao contrato `SeamS7AuthorityVerifier.sol`.
    #[must_use]
    pub fn with_seam_s7_prereg_refutation_hash(mut self, prereg_refutation_hash: [u8; 32]) -> Self {
        self.seam_s7_prereg_refutation_hash = prereg_refutation_hash;
        self
    }

    /// Acopla um [`FleetOodDemotionReporter`] para reportar desvios OOD/quarentena da frota L10
    /// ao gancho `AegisPolicyRegistry.reportFleetOodShift`.
    #[must_use]
    pub fn with_fleet_ood_reporter(mut self, reporter: Arc<dyn FleetOodDemotionReporter>) -> Self {
        self.fleet_ood_reporter = Some(reporter);
        self
    }

    /// Configura o `policy_id` (nunca nulo) monitorado pelo gancho
    /// `AegisPolicyRegistry.reportFleetOodShift`.
    #[must_use]
    pub fn with_fleet_ood_policy_id(mut self, policy_id: [u8; 32]) -> Self {
        self.fleet_ood_policy_id = Some(policy_id);
        self
    }

    /// Submete `report_fleet_ood_shift` ao [`FleetOodDemotionReporter`] configurado quando o
    /// coordenador L10 processa um sinal OOD/quarentena de frota, falhando fechado em erro
    /// ou ausência de `policy_id` válido.
    pub async fn report_fleet_ood_shift_if_configured(
        &self,
        correlation_id: &str,
        ood_evidence_digest: [u8; 32],
        epoch: u64,
    ) -> Result<Option<String>, FederationError> {
        let Some(ref reporter) = self.fleet_ood_reporter else {
            return Ok(None);
        };
        let policy_id = self.fleet_ood_policy_id.unwrap_or([0u8; 32]);
        let instance_id = keccak256_bytes(self.config.instance_id.as_bytes());
        match reporter
            .report_fleet_ood_shift(policy_id, instance_id, ood_evidence_digest, epoch)
            .await
        {
            Ok(tx_hash) => {
                let _ = self
                    .emit_correlated_audit(
                        correlation_id,
                        "fleet_ood_demotion_report",
                        ood_evidence_digest,
                        "",
                        &format!(
                            "policy_id={};epoch={epoch};tx={tx_hash}",
                            hex::encode(policy_id)
                        ),
                    )
                    .await;
                Ok(Some(tx_hash))
            }
            Err(err) => {
                let fed_err = FederationError::FleetOodReportFailed {
                    reason: err.to_string(),
                };
                let _ = self
                    .emit_correlated_audit(
                        correlation_id,
                        "fleet_ood_demotion_report",
                        ood_evidence_digest,
                        fed_err.error_code(),
                        &fed_err.to_string(),
                    )
                    .await;
                Err(fed_err)
            }
        }
    }

    /// Retorna cópia dos tokens `AuthorityToken` ativos atualmente ancorados no Seam S7.
    #[must_use]
    pub fn active_seam_s7_authorities(&self) -> Vec<PublishedSeamS7Authority> {
        self.active_seam_s7_authorities
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Dispara revogação em cascata fail-closed no `SeamS7AuthorityVerifier.sol` para todos os
    /// tokens L8/S7 ativos quando uma ordem de quarentena L10 ou revogação L9 é aplicada.
    pub async fn cascade_revoke_seam_s7_authorities(
        &self,
        correlation_id: &str,
        trigger_digest: [u8; 32],
        trigger_reason: &str,
    ) -> Result<Vec<String>, FederationError> {
        let active_tokens = self.active_seam_s7_authorities();
        if active_tokens.is_empty() {
            return Ok(Vec::new());
        }
        let Some(ref publisher) = self.seam_s7_publisher else {
            if self.require_seam_s7_publisher {
                let err = FederationError::SeamS7RevocationFailed {
                    reason: format!(
                        "strict Seam S7 mode active without publisher during cascade revocation ({trigger_reason})"
                    ),
                };
                let _ = self
                    .emit_correlated_audit(
                        correlation_id,
                        "seam_s7_cascade_revocation",
                        trigger_digest,
                        err.error_code(),
                        &err.to_string(),
                    )
                    .await;
                return Err(err);
            }
            return Ok(Vec::new());
        };

        let mut revoked_ids = Vec::new();
        let mut revoked_txs = Vec::new();
        let mut errors = Vec::new();

        for token in &active_tokens {
            match publisher
                .revoke_authority_token(
                    token.proposal_hash,
                    token.model_id,
                    token.message_hash,
                    token.signer_key,
                )
                .await
            {
                Ok(tx_hash) => {
                    revoked_ids.push(token.token_id.clone());
                    revoked_txs.push(tx_hash);
                }
                Err(pub_err) => {
                    errors.push(format!("token={}: {pub_err}", token.token_id));
                }
            }
        }

        if !revoked_ids.is_empty() {
            if let Ok(mut guard) = self.active_seam_s7_authorities.lock() {
                guard.retain(|t| !revoked_ids.contains(&t.token_id));
            }
        }

        if !errors.is_empty() {
            let err = FederationError::SeamS7RevocationFailed {
                reason: format!(
                    "cascade revocation failed for {}/{} tokens (trigger={trigger_reason}): {}",
                    errors.len(),
                    active_tokens.len(),
                    errors.join("; ")
                ),
            };
            let _ = self
                .emit_correlated_audit(
                    correlation_id,
                    "seam_s7_cascade_revocation",
                    trigger_digest,
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
            return Err(err);
        }

        let detail = format!(
            "revoked_count={};trigger={trigger_reason};txs={}",
            revoked_txs.len(),
            revoked_txs.join(",")
        );
        let _ = self
            .emit_correlated_audit(
                correlation_id,
                "seam_s7_cascade_revocation",
                trigger_digest,
                "",
                &detail,
            )
            .await;
        Ok(revoked_txs)
    }

    /// Revoga em cascata os tokens L8/S7 vinculados a uma proposta L9 (ou todos os tokens ativos
    /// se `proposal_hash == [0u8; 32]`), falhando fechado e registrando auditoria em erro.
    pub async fn revoke_l9_authority(
        &self,
        proposal_hash: [u8; 32],
        reason: &str,
    ) -> Result<Vec<String>, FederationError> {
        let correlation_id = format!("l9-revoke-{}", hex::encode(&proposal_hash[..8]));
        if proposal_hash == [0u8; 32] {
            return self
                .cascade_revoke_seam_s7_authorities(&correlation_id, proposal_hash, reason)
                .await;
        }
        let matching: Vec<PublishedSeamS7Authority> = self
            .active_seam_s7_authorities()
            .into_iter()
            .filter(|t| t.proposal_hash == proposal_hash)
            .collect();
        if matching.is_empty() {
            return Ok(Vec::new());
        }
        let Some(ref publisher) = self.seam_s7_publisher else {
            if self.require_seam_s7_publisher {
                let err = FederationError::SeamS7RevocationFailed {
                    reason: format!(
                        "strict Seam S7 mode active without publisher for L9 revocation ({reason})"
                    ),
                };
                let _ = self
                    .emit_correlated_audit(
                        &correlation_id,
                        "seam_s7_l9_revocation",
                        proposal_hash,
                        err.error_code(),
                        &err.to_string(),
                    )
                    .await;
                return Err(err);
            }
            return Ok(Vec::new());
        };

        let mut revoked_ids = Vec::new();
        let mut revoked_txs = Vec::new();
        let mut errors = Vec::new();
        for token in &matching {
            match publisher
                .revoke_authority_token(
                    token.proposal_hash,
                    token.model_id,
                    token.message_hash,
                    token.signer_key,
                )
                .await
            {
                Ok(tx_hash) => {
                    revoked_ids.push(token.token_id.clone());
                    revoked_txs.push(tx_hash);
                }
                Err(pub_err) => errors.push(format!("token={}: {pub_err}", token.token_id)),
            }
        }
        if !revoked_ids.is_empty() {
            if let Ok(mut guard) = self.active_seam_s7_authorities.lock() {
                guard.retain(|t| !revoked_ids.contains(&t.token_id));
            }
        }
        if !errors.is_empty() {
            let err = FederationError::SeamS7RevocationFailed {
                reason: format!(
                    "L9 revocation failed for proposal={} ({reason}): {}",
                    hex::encode(proposal_hash),
                    errors.join("; ")
                ),
            };
            let _ = self
                .emit_correlated_audit(
                    &correlation_id,
                    "seam_s7_l9_revocation",
                    proposal_hash,
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
            return Err(err);
        }
        let _ = self
            .emit_correlated_audit(
                &correlation_id,
                "seam_s7_l9_revocation",
                proposal_hash,
                "",
                &format!(
                    "revoked_count={};reason={reason};txs={}",
                    revoked_txs.len(),
                    revoked_txs.join(",")
                ),
            )
            .await;
        Ok(revoked_txs)
    }

    /// Injeta um [`QuarantineLedgerStore`] durável explícito para o ciclo de vida da quarentena L10.
    #[must_use]
    pub fn with_quarantine_ledger(mut self, ledger: Arc<dyn QuarantineLedgerStore>) -> Self {
        self.quarantine_ledger = ledger;
        self
    }

    /// Retorna referência ao [`QuarantineLedgerStore`] acoplado ao coordenador.
    #[must_use]
    pub fn quarantine_ledger(&self) -> &Arc<dyn QuarantineLedgerStore> {
        &self.quarantine_ledger
    }

    /// Lista todas as entradas transacionais de quarentena L10 persistidas no ledger.
    pub fn quarantine_ledger_entries(
        &self,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        self.quarantine_ledger.list_entries()
    }

    /// Lista todas as entradas de quarentena L10 em reconciliação pendente (fail-closed).
    pub fn pending_quarantine_reconciliations(
        &self,
    ) -> Result<Vec<QuarantineLedgerEntry>, QuarantineLedgerError> {
        self.quarantine_ledger.pending_reconciliation_entries()
    }

    /// Attaches a custom [`HubClientRegistry`] for persistent mTLS channel management.
    #[must_use]
    pub fn with_client_registry(mut self, registry: Arc<dyn HubClientRegistry>) -> Self {
        self.client_registry = registry;
        self
    }

    /// Attaches a custom [`HubHealthTracker`] for EWMA latency and circuit-breaker routing.
    #[must_use]
    pub fn with_health_tracker(mut self, tracker: Arc<dyn HubHealthTracker>) -> Self {
        self.health_tracker = tracker;
        self
    }

    /// Configures the delay before dispatching a hedged Layer 2 cognition retry to a backup hub.
    #[must_use]
    pub fn with_hedge_delay(mut self, delay: Duration) -> Self {
        self.hedge_delay = delay;
        self
    }

    /// Configures the maximum concurrent in-flight Layer 2 hedged cognition attempts.
    #[must_use]
    pub fn with_max_hedged_attempts(mut self, max_attempts: usize) -> Self {
        self.max_hedged_attempts = max_attempts.max(1);
        self
    }

    /// Retorna referência ao [`HubClientRegistry`] persistente utilizado pelo coordenador.
    #[must_use]
    pub fn client_registry(&self) -> &Arc<dyn HubClientRegistry> {
        &self.client_registry
    }

    /// Retorna referência ao [`HubHealthTracker`] EWMA utilizado pelo coordenador.
    #[must_use]
    pub fn health_tracker(&self) -> &Arc<dyn HubHealthTracker> {
        &self.health_tracker
    }

    /// Retorna os snapshots atuais de latência EWMA e circuit-breaker dos hubs rastreados.
    #[must_use]
    pub fn hub_health_snapshots(&self) -> Vec<HubHealthSnapshot> {
        self.health_tracker.all_snapshots()
    }

    /// Pré-aquece todos os canais mTLS persistentes (cognição, verificação formal e ancoragem)
    /// para os hubs regionais configurados, eliminando atraso de handshake frio na primeira requisição.
    pub async fn prewarm_hub_clients(&self) -> PrewarmReport {
        let mut endpoints = Vec::new();
        for hub in &self.config.regional_hubs {
            endpoints.push(HubEndpointSpec::new(
                &hub.cognition_url,
                &hub.cognition_server_domain,
            ));
            endpoints.push(HubEndpointSpec::new(
                &hub.verifier_url,
                &hub.verifier_server_domain,
            ));
            if let Some(anchor) = &hub.evidence_anchor {
                endpoints.push(HubEndpointSpec::new(&anchor.url, &anchor.server_domain));
            }
        }

        let results = self.client_registry.prewarm(&endpoints).await;
        let total_endpoints = results.len();
        let mut warmed_endpoints = 0usize;
        let mut failed_endpoints = Vec::new();
        for (ep, res) in results {
            match res {
                Ok(()) => warmed_endpoints += 1,
                Err(err) => failed_endpoints.push((ep.url, err.to_string())),
            }
        }

        metrics::gauge!("arkhe_federation_warm_channels")
            .set(self.client_registry.cached_channel_count() as f64);
        tracing::info!(
            total_endpoints,
            warmed_endpoints,
            failed_count = failed_endpoints.len(),
            handshakes = self.client_registry.handshake_count(),
            "federation hub mTLS channels prewarmed"
        );

        PrewarmReport {
            total_endpoints,
            warmed_endpoints,
            failed_endpoints,
        }
    }

    /// Rotaciona atomicamente os [`MtlsMaterials`] nos canais persistentes de todos os hubs.
    pub async fn refresh_mtls_materials(
        &self,
        new_materials: MtlsMaterials,
    ) -> Result<usize, FederationError> {
        self.client_registry
            .refresh_materials(new_materials)
            .await
            .map_err(|e| FederationError::InvalidConfig(e.to_string()))
    }

    /// Inicia tarefa em segundo plano que reconstrói canais persistentes quando `MtlsMaterials` rotacionam.
    #[must_use]
    pub fn spawn_mtls_refresher(
        &self,
        rx: tokio::sync::watch::Receiver<MtlsMaterials>,
    ) -> tokio::task::JoinHandle<()> {
        spawn_mtls_refresher(Arc::clone(&self.client_registry), rx)
    }

    /// Attaches a durable append-only [`CorrelatedAuditSink`].
    #[must_use]
    pub fn with_audit_sink(mut self, sink: Arc<dyn CorrelatedAuditSink>) -> Self {
        self.audit_sink = sink;
        self
    }

    /// Attaches a shared fail-closed [`EmergentEffectAggregator`].
    #[must_use]
    pub fn with_emergent_aggregator(
        mut self,
        aggregator: Arc<dyn EmergentEffectAggregator>,
    ) -> Self {
        self.emergent_aggregator = aggregator;
        self
    }

    /// Injeta um [`AcalMonitor`] avaliado em modo fail-closed antes de assinar `AuthorityToken`.
    #[must_use]
    pub fn with_acal_monitor(mut self, monitor: Arc<dyn AcalMonitor>) -> Self {
        self.acal_monitor = monitor;
        self
    }

    /// Retorna referência ao [`AcalMonitor`] conectado ao coordenador.
    #[must_use]
    pub fn acal_monitor(&self) -> &Arc<dyn AcalMonitor> {
        &self.acal_monitor
    }

    /// Limpa a quarentena local disparada por falha ACAL somente após verificação
    /// fail-closed de que `acal_monitor.is_epistemically_healthy()` voltou a ser `Ok(())`,
    /// transicionando as entradas `acal-q-*` pendentes para `EffectLedgerState::Compensate`.
    pub fn clear_acal_quarantine_if_recovered(&self) -> Result<bool, FederationError> {
        self.acal_monitor
            .is_epistemically_healthy()
            .map_err(|reason| FederationError::ContractRejected {
                stage: "acal_monitor",
                reason,
            })?;
        let pending = self
            .quarantine_ledger
            .pending_reconciliation_entries()
            .map_err(|e| FederationError::ContractRejected {
                stage: "acal_monitor",
                reason: e.to_string(),
            })?;
        let now_unix = current_unix_secs();
        let mut cleared = false;
        for entry in pending {
            if entry.order_id.starts_with("acal-q-") {
                self.quarantine_ledger
                    .transition(
                        &entry.order_id,
                        EffectLedgerState::Compensate,
                        Vec::new(),
                        entry.acked_peer_hub_ids,
                        None,
                        Some("acal_monitor_recovered".into()),
                        now_unix,
                    )
                    .map_err(|e| FederationError::ContractRejected {
                        stage: "acal_monitor",
                        reason: e.to_string(),
                    })?;
                cleared = true;
            }
        }
        Ok(cleared)
    }

    /// Configures the effect profile submitted to [`EmergentEffectAggregator`] for each intent.
    #[must_use]
    pub fn with_effect_profile(mut self, profile: EffectProfile) -> Self {
        self.effect_profile = profile;
        self
    }

    #[must_use]
    pub fn config(&self) -> &FederationConfig {
        &self.config
    }

    /// Returns the currently active [`NetworkQuarantineOrder`] from the durable
    /// [`QuarantineLedgerStore`] (including any fail-closed `ReconciliationRequired` entry).
    #[must_use]
    pub fn active_quarantine(&self, now_unix: i64) -> Option<NetworkQuarantineOrder> {
        let entry = self
            .quarantine_ledger
            .latest_active_entry(now_unix)
            .ok()??;
        quarantine_order_from_snapshot(&entry.order).ok()
    }

    /// Constrói um [`crate::fleet_quarantine::QuarantineController`] acoplado ao
    /// [`QuarantineLedgerStore`] durável (`EffectLedgerState`) deste coordenador L10.
    #[must_use]
    pub fn quarantine_controller(&self) -> crate::fleet_quarantine::QuarantineController {
        crate::fleet_quarantine::QuarantineController::new(
            Arc::clone(&self.quarantine_ledger),
            self.config.runtime_signing_key.clone(),
            self.config.instance_id.clone(),
            self.config.region_id.clone(),
        )
    }

    /// Gancho consumidor de revogação proveniente do Seam S7 (`authorityRevoked` /
    /// `OodHoldState` / `EMERGENCY_HALT`) acoplado ao ledger durável L10 sem duplicar
    /// o publicador off-chain L9 → Seam S7.
    pub fn apply_seam_s7_revocation(
        &self,
        signal: crate::fleet_quarantine::SeamS7RevocationSignal,
        credentials: crate::fleet_quarantine::CredentialIsolationManifest,
        forensic_state_digest_hex: String,
    ) -> Result<
        crate::fleet_quarantine::FleetQuarantineReceipt,
        crate::fleet_quarantine::FleetQuarantineError,
    > {
        use crate::fleet_quarantine::IFleetQuarantine;
        let controller = self.quarantine_controller();
        controller.consume_seam_s7_revocation(signal, credentials, forensic_state_digest_hex)
    }

    /// Reconcilia uma entrada de quarentena L10 pendente (`Prepare`, `Execute` ou
    /// `ReconciliationRequired`) reenviando a ordem assinada aos `pending_peer_hub_ids`
    /// e avançando para `EffectLedgerState::Commit` somente quando todos confirmarem.
    pub async fn reconcile_quarantine_order(
        &self,
        order_id: &str,
    ) -> Result<QuarantineLedgerEntry, FederationError> {
        let mut entry = self
            .quarantine_ledger
            .get(order_id)
            .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?
            .ok_or_else(|| FederationError::ContractRejected {
                stage: "network_quarantine_reconciliation",
                reason: format!("ordem de quarentena '{order_id}' não encontrada no ledger"),
            })?;

        if !entry.requires_reconciliation() {
            return Ok(entry);
        }

        let now = current_unix_secs();
        if entry.state == EffectLedgerState::Prepare {
            entry = self
                .quarantine_ledger
                .transition_async(
                    &entry.order_id,
                    EffectLedgerState::Execute,
                    entry.pending_peer_hub_ids.clone(),
                    entry.acked_peer_hub_ids.clone(),
                    None,
                    None,
                    now,
                )
                .await
                .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
        }

        let order = quarantine_order_from_snapshot(&entry.order).map_err(|e| {
            FederationError::ContractRejected {
                stage: "network_quarantine_reconciliation",
                reason: e.to_string(),
            }
        })?;
        let receipt_digest = entry.order.canonical_digest_hex.clone();

        if entry.pending_peer_hub_ids.is_empty() {
            return self
                .quarantine_ledger
                .transition_async(
                    &entry.order_id,
                    EffectLedgerState::Commit,
                    Vec::new(),
                    entry.acked_peer_hub_ids,
                    Some(receipt_digest),
                    None,
                    now,
                )
                .await
                .map_err(|e| FederationError::AuditSinkFailed(e.to_string()));
        }

        let mut target_peers: Vec<RegionalHubEndpoint> = Vec::new();
        let mut missing_config_peers: Vec<String> = Vec::new();
        for peer_id in &entry.pending_peer_hub_ids {
            if let Some(peer) = self
                .config
                .regional_hubs
                .iter()
                .find(|h| &h.hub_id == peer_id && h.quarantine_url.is_some())
            {
                target_peers.push(peer.clone());
            } else {
                missing_config_peers.push(peer_id.clone());
            }
        }

        let mtls = self.config.mtls.clone();
        let rpc_timeout = self.config.rpc_timeout;
        let expected_order_id = order.order_id.clone();
        let fanout_futs = target_peers.iter().map(|peer| {
            let peer = peer.clone();
            let order_c = order.clone();
            let mtls_c = mtls.clone();
            let expected_id = expected_order_id.clone();
            async move {
                let url = peer
                    .quarantine_url
                    .as_deref()
                    .ok_or_else(|| format!("peer {} missing quarantine_url", peer.hub_id))?;
                let domain = peer.quarantine_server_domain.as_deref().ok_or_else(|| {
                    format!("peer {} missing quarantine_server_domain", peer.hub_id)
                })?;
                let ch = connect_mtls_channel(url, domain, &mtls_c, rpc_timeout)
                    .await
                    .map_err(|e| format!("peer {} mTLS connect failed: {e}", peer.hub_id))?;
                let mut client = FederationQuarantineServiceClient::new(ch);
                let mut req = tonic::Request::new(order_c);
                req.set_timeout(rpc_timeout);
                let ack = client
                    .propagate_quarantine(req)
                    .await
                    .map_err(|s| format!("peer {} propagate_quarantine failed: {s}", peer.hub_id))?
                    .into_inner();
                verify_quarantine_ack(&ack, &peer.hub_verifying_key)
                    .map_err(|e| format!("peer {} invalid QuarantineAck: {e}", peer.hub_id))?;
                if !ack.quarantine_active {
                    return Err(format!(
                        "peer {} returned quarantine_active=false",
                        peer.hub_id
                    ));
                }
                if ack.order_id != expected_id {
                    return Err(format!(
                        "peer {} returned mismatched order_id '{}' (expected '{}')",
                        peer.hub_id, ack.order_id, expected_id
                    ));
                }
                Ok::<String, String>(peer.hub_id)
            }
        });

        let outcome =
            collect_quorum_concurrently(fanout_futs, target_peers.len(), |_, _| false).await;

        let mut acked_set: BTreeSet<String> = entry.acked_peer_hub_ids.into_iter().collect();
        for (_, hub_id) in &outcome.successes {
            acked_set.insert(hub_id.clone());
        }

        let mut remaining_pending: Vec<String> = missing_config_peers.clone();
        let mut errors: Vec<String> = missing_config_peers
            .iter()
            .map(|id| format!("peer {id} ausente na configuração regional_hubs"))
            .collect();
        for (idx, err) in outcome.failures {
            remaining_pending.push(target_peers[idx].hub_id.clone());
            errors.push(err);
        }
        remaining_pending = normalize_peer_ids(remaining_pending);
        let acked_list: Vec<String> = acked_set.into_iter().collect();

        if remaining_pending.is_empty() {
            return self
                .quarantine_ledger
                .transition_async(
                    &entry.order_id,
                    EffectLedgerState::Commit,
                    Vec::new(),
                    acked_list,
                    Some(receipt_digest),
                    None,
                    now,
                )
                .await
                .map_err(|e| FederationError::AuditSinkFailed(e.to_string()));
        }

        let reason = format!(
            "reconciliação incompleta para ordem={} (peers_pendentes=[{}]): {}",
            entry.order_id,
            remaining_pending.join(","),
            errors.join("; ")
        );
        if entry.state == EffectLedgerState::ReconciliationRequired {
            self.quarantine_ledger
                .record_reconciliation_progress_async(
                    &entry.order_id,
                    remaining_pending,
                    acked_list,
                    reason.clone(),
                    now,
                )
                .await
                .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
        } else {
            self.quarantine_ledger
                .transition_async(
                    &entry.order_id,
                    EffectLedgerState::ReconciliationRequired,
                    remaining_pending,
                    acked_list,
                    None,
                    Some(reason.clone()),
                    now,
                )
                .await
                .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
        }

        Err(FederationError::ServiceUnavailable {
            stage: "network_quarantine_reconciliation",
            reason,
        })
    }

    /// Reconcilia todas as entradas pendentes de quarentena L10 (exceto quarentenas ACAL
    /// locais que exigem recuperação via [`Self::clear_acal_quarantine_if_recovered`]).
    pub async fn reconcile_pending_quarantines(
        &self,
    ) -> Result<Vec<QuarantineLedgerEntry>, FederationError> {
        let pending = self
            .quarantine_ledger
            .pending_reconciliation_entries()
            .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
        let mut reconciled = Vec::new();
        for entry in pending {
            if entry.order_id.starts_with("acal-q-") {
                continue;
            }
            reconciled.push(self.reconcile_quarantine_order(&entry.order_id).await?);
        }
        Ok(reconciled)
    }

    /// Verifies and applies a signed [`NetworkQuarantineOrder`] in fail-closed mode.
    ///
    /// Invalid signatures, untrusted signers, or incompatible protocol versions are rejected
    /// without mutating local quarantine state.
    pub async fn apply_network_quarantine_order(
        &self,
        order: NetworkQuarantineOrder,
        now_unix: i64,
    ) -> Result<QuarantineAck, FederationError> {
        let mut trusted = self.config.trusted_quarantine_signers.clone();
        for hub in &self.config.regional_hubs {
            if !trusted.contains(&hub.hub_verifying_key) {
                trusted.push(hub.hub_verifying_key);
            }
        }
        let (order_digest, _) =
            verify_quarantine_order_any_trusted(&order, &trusted).map_err(|err| match err {
                ContractError::ProtocolVersionMismatch { expected, actual } => {
                    FederationError::ProtocolVersionMismatch { expected, actual }
                }
                other => FederationError::ContractRejected {
                    stage: "network_quarantine",
                    reason: other.to_string(),
                },
            })?;

        let active = order.expires_at_unix > now_unix;
        if active {
            let existing = self
                .quarantine_ledger
                .get(&order.order_id)
                .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
            if existing.is_none() {
                let snapshot = quarantine_order_to_snapshot(&order);
                let digest_hex = hex::encode(order_digest);
                self.quarantine_ledger
                    .append_batch_async(vec![
                        QuarantineLedgerOp::Prepare {
                            order: snapshot,
                            required_peer_hub_ids: Vec::new(),
                            now_unix,
                        },
                        QuarantineLedgerOp::Transition {
                            order_id: order.order_id.clone(),
                            to_state: EffectLedgerState::Execute,
                            pending_peer_hub_ids: Vec::new(),
                            acked_peer_hub_ids: Vec::new(),
                            receipt_digest: None,
                            reason: None,
                            now_unix,
                        },
                        QuarantineLedgerOp::Transition {
                            order_id: order.order_id.clone(),
                            to_state: EffectLedgerState::Commit,
                            pending_peer_hub_ids: Vec::new(),
                            acked_peer_hub_ids: Vec::new(),
                            receipt_digest: Some(digest_hex),
                            reason: None,
                            now_unix,
                        },
                    ])
                    .await
                    .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
            }
        }

        let _ = self
            .emit_correlated_audit(
                &order.order_id,
                "network_quarantine",
                order_digest,
                if active { "NETWORK_QUARANTINED" } else { "" },
                &order.reason,
            )
            .await;

        if active {
            self.cascade_revoke_seam_s7_authorities(&order.order_id, order_digest, &order.reason)
                .await?;
            if order.ood_hold_state != OodHoldState::Nominal as i32 {
                let ood_epoch = u64::try_from(order.issued_at_unix.max(0)).unwrap_or(0)
                    / FLEET_OOD_EPOCH_WINDOW_SECS;
                self.report_fleet_ood_shift_if_configured(&order.order_id, order_digest, ood_epoch)
                    .await?;
            }
        }

        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: self.config.instance_id.clone(),
            region_id: self.config.region_id.clone(),
            order_id: order.order_id,
            quarantine_active: active,
            acked_at_unix: now_unix,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: if active {
                OodHoldState::Quarantined as i32
            } else {
                OodHoldState::Nominal as i32
            },
        };
        sign_quarantine_ack(&mut ack, &self.config.runtime_signing_key);
        Ok(ack)
    }

    /// Builds a gRPC [`FederationQuarantineService`] server backed by this coordinator.
    #[must_use]
    pub fn quarantine_service(
        self: &Arc<Self>,
        allowed_peers: Vec<String>,
    ) -> CoordinatorQuarantineService {
        CoordinatorQuarantineService {
            coordinator: Arc::clone(self),
            allowed_peers,
        }
    }

    /// Instancia um [`FederationCoordinator`] de produção conectado ao sink durável NDJSON
    /// e ao [`FleetEmergentEffectAggregator`] configurado no [`FederationConfig`], falhando
    /// fechado caso o caminho durável de auditoria esteja ausente.
    pub fn try_new_production(
        config: FederationConfig,
        shared_aggregator: Option<Arc<dyn EmergentEffectAggregator>>,
    ) -> Result<Arc<Self>, FederationError> {
        let audit_path = config.correlated_audit_path.clone().ok_or_else(|| {
            FederationError::InvalidConfig(
                "correlated_audit_path is required for production federation (fail-closed; no InMemory fallback)".into(),
            )
        })?;
        let sink = NdjsonCorrelatedAuditSink::open(audit_path)
            .map_err(FederationError::AuditSinkFailed)?;
        let (last_clock, last_hash) = sink
            .resume_chain_state(&config.instance_id)
            .map_err(FederationError::AuditSinkFailed)?;
        let aggregator: Arc<dyn EmergentEffectAggregator> =
            shared_aggregator.unwrap_or_else(|| {
                Arc::new(FleetEmergentEffectAggregator::new(
                    config.emergent_policy_budget.clone(),
                ))
            });
        let seam_s7_cfg = config.seam_s7.clone();
        if let Some(ref seam_s7) = seam_s7_cfg {
            seam_s7.validate()?;
        } else if parse_env_bool_strict("ARKHE_SEAM_S7_STRICT")
            .map_err(FederationError::InvalidConfig)?
            .unwrap_or(false)
        {
            return Err(FederationError::InvalidConfig(
                "ARKHE_SEAM_S7_STRICT=true exige SeamS7PublisherConfig válido (RPC, contrato, governança e prereg_refutation_hash)".into(),
            ));
        }

        let mut coordinator = Self::try_new(config)?
            .with_audit_sink(Arc::new(sink))
            .with_emergent_aggregator(aggregator);
        if let Some(seam_s7) = seam_s7_cfg {
            let publisher = Arc::new(
                EvmJsonRpcSeamS7AuthorityPublisher::new(
                    seam_s7.rpc_url,
                    seam_s7.contract_address,
                    seam_s7.governance_from,
                )
                .map_err(|e| FederationError::InvalidConfig(e.to_string()))?,
            );
            coordinator = coordinator
                .with_seam_s7_publisher(publisher)
                .with_strict_seam_s7_publishing(seam_s7.strict)
                .with_seam_s7_envelope_config(seam_s7.envelope)
                .with_seam_s7_prereg_refutation_hash(seam_s7.prereg_refutation_hash);
        }
        coordinator
            .logical_clock
            .store(last_clock, Ordering::Release);
        if let Ok(mut guard) = coordinator.last_audit_hash.lock() {
            *guard = last_hash;
        }
        Ok(Arc::new(coordinator))
    }

    /// Sobe o servidor gRPC mTLS `FederationQuarantineServiceServer` caso
    /// `quarantine_listen_addr` esteja configurado no [`FederationConfig`].
    pub async fn spawn_quarantine_grpc_server(
        self: &Arc<Self>,
        mut shutdown_rx: tokio::sync::watch::Receiver<bool>,
    ) -> Result<Option<(SocketAddr, tokio::task::JoinHandle<()>)>, FederationError> {
        let Some(listen_addr) = self.config.quarantine_listen_addr else {
            return Ok(None);
        };
        let tls = self.config.mtls.server_tls_config();
        let builder = tonic::transport::Server::builder()
            .tls_config(tls)
            .map_err(|e| {
                FederationError::InvalidConfig(format!("invalid quarantine mTLS config: {e}"))
            })?;
        let listener = tokio::net::TcpListener::bind(listen_addr)
            .await
            .map_err(|e| FederationError::ServiceUnavailable {
                stage: "network_quarantine_server",
                reason: format!("failed to bind {listen_addr}: {e}"),
            })?;
        let local_addr =
            listener
                .local_addr()
                .map_err(|e| FederationError::ServiceUnavailable {
                    stage: "network_quarantine_server",
                    reason: format!("failed to inspect local_addr: {e}"),
                })?;
        let svc = self.quarantine_service(self.config.quarantine_allowed_peers.clone());
        let timeout = self.config.rpc_timeout;
        let incoming = tokio_stream::wrappers::TcpListenerStream::new(listener);
        let handle = tokio::spawn(async move {
            let shutdown_fut = async move {
                while !*shutdown_rx.borrow() {
                    if shutdown_rx.changed().await.is_err() {
                        break;
                    }
                }
            };
            if let Err(err) = builder
                .timeout(timeout)
                .add_service(FederationQuarantineServiceServer::new(svc))
                .serve_with_incoming_shutdown(incoming, shutdown_fut)
                .await
            {
                tracing::error!(
                    error = %err,
                    "FederationQuarantineServiceServer terminated with error"
                );
            }
        });
        Ok(Some((local_addr, handle)))
    }

    fn next_logical_clock(&self) -> u64 {
        self.logical_clock.fetch_add(1, Ordering::AcqRel) + 1
    }

    async fn emit_correlated_audit(
        &self,
        correlation_id: &str,
        stage: &str,
        intent_digest: [u8; 32],
        error_code: &str,
        detail: &str,
    ) -> Result<(u64, CorrelatedAuditRecord), FederationError> {
        let clock = self.next_logical_clock();
        let payload_digest = Digest32::blake3(
            b"AKG:FEDERATION:AUDIT-PAYLOAD:v1\0",
            format!("{stage}:{error_code}:{detail}").as_bytes(),
        )
        .0;
        let prev_hash = *self
            .last_audit_hash
            .lock()
            .map_err(|_| FederationError::AuditSinkFailed("audit hash lock poisoned".into()))?;

        let mut record = CorrelatedAuditRecord {
            protocol_version: PROTOCOL_VERSION.into(),
            instance_id: self.config.instance_id.clone(),
            region_id: self.config.region_id.clone(),
            correlation_id: correlation_id.to_string(),
            logical_clock: clock,
            source_component: "arkhe-runtime".into(),
            stage: stage.to_string(),
            intent_digest: intent_digest.to_vec(),
            error_code: error_code.to_string(),
            payload_digest: payload_digest.to_vec(),
            prev_hash: prev_hash.to_vec(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            acal_attestation: Some(self.acal_monitor.epistemic_attestation()),
        };
        let digest = sign_correlated_audit_record(&mut record, &self.config.runtime_signing_key);
        self.audit_sink
            .append_record(record.clone())
            .await
            .map_err(FederationError::AuditSinkFailed)?;
        if let Ok(mut guard) = self.last_audit_hash.lock() {
            *guard = digest;
        }
        Ok((clock, record))
    }

    #[allow(clippy::too_many_arguments)]
    async fn record_block<S: EvidenceCommitter>(
        &self,
        store: &S,
        correlation_id: &str,
        intent_digest: [u8; 32],
        policy_digest: Digest32,
        stage: &str,
        error_code: &str,
        reason: &str,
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

        let _ = self
            .emit_correlated_audit(correlation_id, stage, intent_digest, error_code, reason)
            .await;
    }

    /// Executes the full 5-layer multi-hub `k-of-n` pipeline with collective quarantine,
    /// fail-closed emergent effect aggregation, and durable correlated auditing.
    #[allow(clippy::too_many_arguments)]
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
        telemetry_attestation: &SignedHostTelemetryBundle,
        telemetry_verifying_key: &VerifyingKey,
    ) -> Result<FederatedExecutionOutcome, FederationError> {
        let started = Instant::now();
        let now_unix = current_unix_secs();
        let correlation_id = if !intent.request_identity.is_empty() {
            hex::encode(&intent.request_identity)
        } else {
            format!("corr-{}", Uuid::new_v4())
        };

        // Layer 0: Fail-closed collective network quarantine & reconciliation check.
        match self.quarantine_ledger.latest_active_entry(now_unix) {
            Ok(Some(entry)) => {
                let fallback_digest =
                    Digest32::blake3(b"AKG:FEDERATION:FALLBACK:v1\0", intent.prompt.as_bytes()).0;
                let reason = if entry.requires_reconciliation() {
                    format!(
                        "{} [state={}, pending_peers={}]",
                        entry.order.reason,
                        entry.state,
                        entry.pending_peer_hub_ids.join(",")
                    )
                } else {
                    entry.order.reason.clone()
                };
                let err = FederationError::NetworkQuarantined {
                    order_id: entry.order_id.clone(),
                    reason,
                };
                self.record_block(
                    store,
                    &correlation_id,
                    fallback_digest,
                    policy.policy_digest,
                    "network_quarantine",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
            Ok(None) => {}
            Err(ledger_err) => {
                let fallback_digest =
                    Digest32::blake3(b"AKG:FEDERATION:FALLBACK:v1\0", intent.prompt.as_bytes()).0;
                let err = FederationError::NetworkQuarantined {
                    order_id: "QUARANTINE_LEDGER_UNAVAILABLE".into(),
                    reason: ledger_err.to_string(),
                };
                self.record_block(
                    store,
                    &correlation_id,
                    fallback_digest,
                    policy.policy_digest,
                    "network_quarantine",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
        }

        // Layer 1: Validate protocol version, canonical BLAKE3 digest, and Ed25519 signature.
        let intent_digest = match verify_work_intent(&intent, &self.config.gateway_verifying_key) {
            Ok(d) => d,
            Err(ContractError::ProtocolVersionMismatch { expected, actual }) => {
                let fallback_digest =
                    Digest32::blake3(b"AKG:FEDERATION:FALLBACK:v1\0", intent.prompt.as_bytes()).0;
                let err = FederationError::ProtocolVersionMismatch { expected, actual };
                self.record_block(
                    store,
                    &correlation_id,
                    fallback_digest,
                    policy.policy_digest,
                    "gateway_intent",
                    err.error_code(),
                    &err.to_string(),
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
                    &correlation_id,
                    fallback_digest,
                    policy.policy_digest,
                    "gateway_intent",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
        };

        // Layer 2: Health-aware hedged CognitionService dispatch over pre-warmed mTLS channels.
        let (cognition_hub_id, cognition_hedged, proposal, proposal_digest, cognition_vk) =
            match self.execute_hedged_cognition(&intent, intent_digest).await {
                Ok(res) => res,
                Err(err) => {
                    self.record_block(
                        store,
                        &correlation_id,
                        intent_digest,
                        policy.policy_digest,
                        "cognition",
                        err.error_code(),
                        &err.to_string(),
                    )
                    .await;
                    return Err(err);
                }
            };

        // Layer 3: Distributed k-of-n ProposeVerdict -> CommitVerdict across regional FormalVerificationService hubs.
        let intent_clock = match intent.logical_clock.as_ref() {
            Some(c) => c,
            None => {
                let err = FederationError::ContractRejected {
                    stage: "formal_verification",
                    reason: "missing WorkIntent.logical_clock".into(),
                };
                self.record_block(
                    store,
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "formal_verification",
                    err.error_code(),
                    &err.to_string(),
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
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "formal_verification",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
        };

        let quorum_threshold = (self.config.quorum_k as u32).max(1);
        let round = self.round_counter.fetch_add(1, Ordering::SeqCst);
        let coordinator_clock =
            advance_logical_clock(None, Some(proposal_clock), &self.config.instance_id);

        enum ProposeHubFailure {
            ProtocolVersionMismatch {
                expected: String,
                actual: String,
            },
            RpcOrDigest(String),
            ClockViolation(String),
            KernelModeViolation(String),
            VerdictRejected {
                code: i32,
                reason: String,
                detail: String,
            },
        }

        // Phase 1: Concurrent ProposeVerdict fan-out over pre-warmed channels with early quorum exit.
        let propose_futs = self.config.regional_hubs.iter().map(|hub| {
            let hub = hub.clone();
            let registry = Arc::clone(&self.client_registry);
            let health_tracker = Arc::clone(&self.health_tracker);
            let timeout = self.config.rpc_timeout;
            let intent_c = intent.clone();
            let proposal_c = proposal.clone();
            let coord_clock_c = coordinator_clock.clone();
            let proposal_clock_c = proposal_clock.clone();
            async move {
                let rpc_started = Instant::now();
                let spec = HubEndpointSpec::new(&hub.verifier_url, &hub.verifier_server_domain);
                let result: Result<(RegionalHubEndpoint, PrepareVote), ProposeHubFailure> = async {
                    let ch = registry.get_channel(&spec).await.map_err(|e| {
                        ProposeHubFailure::RpcOrDigest(format!(
                            "connect hub={} ({}): {e}",
                            hub.hub_id, hub.verifier_url
                        ))
                    })?;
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
                        .map_err(|s| {
                            ProposeHubFailure::RpcOrDigest(format!(
                                "propose_verdict hub={}: {s}",
                                hub.hub_id
                            ))
                        })?
                        .into_inner();
                    ensure_protocol_version(&resp.protocol_version).map_err(|e| match e {
                        ContractError::ProtocolVersionMismatch { expected, actual } => {
                            ProposeHubFailure::ProtocolVersionMismatch { expected, actual }
                        }
                        other => ProposeHubFailure::RpcOrDigest(format!(
                            "version hub={}: {other}",
                            hub.hub_id
                        )),
                    })?;
                    let vote = resp.vote.ok_or_else(|| {
                        ProposeHubFailure::RpcOrDigest(format!(
                            "missing PrepareVote from hub={}",
                            hub.hub_id
                        ))
                    })?;
                    verify_prepare_vote(&vote, &hub.verifier_verifying_key).map_err(
                        |e| match e {
                            ContractError::ProtocolVersionMismatch { expected, actual } => {
                                ProposeHubFailure::ProtocolVersionMismatch { expected, actual }
                            }
                            other => ProposeHubFailure::RpcOrDigest(format!(
                                "invalid PrepareVote from hub={}: {other}",
                                hub.hub_id
                            )),
                        },
                    )?;
                    if vote.round != round
                        || vote.intent_digest.as_slice() != intent_digest.as_slice()
                        || vote.proposal_digest.as_slice() != proposal_digest.as_slice()
                    {
                        return Err(ProposeHubFailure::RpcOrDigest(format!(
                            "hub={}: vote digest mismatch",
                            hub.hub_id
                        )));
                    }
                    if vote.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
                        return Err(ProposeHubFailure::KernelModeViolation(format!(
                            "hub={} returned non-FFI kernel_mode '{}'",
                            hub.hub_id, vote.kernel_mode
                        )));
                    }
                    let Some(vclock) = vote.logical_clock.as_ref() else {
                        return Err(ProposeHubFailure::ClockViolation(format!(
                            "hub={} omitted logical_clock",
                            hub.hub_id
                        )));
                    };
                    if !logical_clock_lt(&proposal_clock_c, vclock) {
                        return Err(ProposeHubFailure::ClockViolation(format!(
                            "hub={} returned non-monotonic logical_clock (proposal={} >= vote={})",
                            hub.hub_id, proposal_clock_c.lamport, vclock.lamport
                        )));
                    }
                    if !vote.approved || vote.verdict_code != AgiVerdictCode::Ok as i32 {
                        return Err(ProposeHubFailure::VerdictRejected {
                            code: vote.verdict_code,
                            reason: vote.reason.clone(),
                            detail: format!(
                                "hub={} rejected (code={}, reason={})",
                                hub.hub_id, vote.verdict_code, vote.reason
                            ),
                        });
                    }
                    Ok((hub.clone(), vote))
                }
                .await;
                let elapsed = rpc_started.elapsed();
                match &result {
                    Ok(_) => health_tracker.record_success(&hub.hub_id, elapsed),
                    Err(ProposeHubFailure::VerdictRejected { .. }) => {}
                    Err(_) => health_tracker.record_failure(&hub.hub_id, elapsed),
                }
                result
            }
        });

        let propose_outcome = collect_quorum_concurrently(
            propose_futs,
            self.config.quorum_k,
            |successes, failures| {
                !successes.is_empty()
                    || !failures
                        .iter()
                        .any(|(_, f)| matches!(f, ProposeHubFailure::VerdictRejected { .. }))
            },
        )
        .await;

        let mut approved_votes: Vec<PrepareVote> = Vec::new();
        let mut seen_keys: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut rejection_verdict: Option<(i32, String)> = None;
        let mut protocol_version_mismatch: Option<(String, String)> = None;
        let mut clock_violation: Option<String> = None;
        let mut kernel_mode_violation: Option<String> = None;
        let mut failure_reasons: Vec<String> = Vec::new();

        for (_, (hub, vote)) in propose_outcome.successes {
            if seen_keys.insert(hub.verifier_verifying_key.to_bytes()) {
                approved_votes.push(vote);
            }
        }
        for (_, failure) in propose_outcome.failures {
            match failure {
                ProposeHubFailure::ProtocolVersionMismatch { expected, actual } => {
                    failure_reasons.push(format!(
                        "protocol version mismatch: expected '{expected}', got '{actual}'"
                    ));
                    protocol_version_mismatch.get_or_insert((expected, actual));
                }
                ProposeHubFailure::RpcOrDigest(msg) => failure_reasons.push(msg),
                ProposeHubFailure::ClockViolation(msg) => {
                    failure_reasons.push(msg.clone());
                    clock_violation.get_or_insert(msg);
                }
                ProposeHubFailure::KernelModeViolation(msg) => {
                    failure_reasons.push(msg.clone());
                    kernel_mode_violation.get_or_insert(msg);
                }
                ProposeHubFailure::VerdictRejected {
                    code,
                    reason,
                    detail,
                } => {
                    failure_reasons.push(detail);
                    rejection_verdict.get_or_insert((code, reason));
                }
            }
        }

        if approved_votes.len() < self.config.quorum_k {
            let err = if let Some((expected, actual)) = protocol_version_mismatch {
                FederationError::ProtocolVersionMismatch { expected, actual }
            } else if let Some(reason) = clock_violation {
                FederationError::ContractRejected {
                    stage: "formal_verification",
                    reason,
                }
            } else if let Some(reason) = kernel_mode_violation {
                FederationError::ContractRejected {
                    stage: "formal_verification",
                    reason,
                }
            } else if approved_votes.is_empty() {
                if let Some((code, reason)) = rejection_verdict {
                    FederationError::FormalVerdictRejected { code, reason }
                } else {
                    FederationError::ServiceUnavailable {
                        stage: "formal_verification",
                        reason: format!(
                            "quorum not reached: valid=0 required={}; errors={}",
                            self.config.quorum_k,
                            failure_reasons.join("; ")
                        ),
                    }
                }
            } else {
                FederationError::QuorumNotMet {
                    stage: "formal_verification",
                    required: self.config.quorum_k,
                    achieved: approved_votes.len(),
                    reason: failure_reasons.join("; "),
                }
            };
            self.record_block(
                store,
                &correlation_id,
                intent_digest,
                policy.policy_digest,
                "formal_verification",
                err.error_code(),
                &err.to_string(),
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
            total_verifiers: self.config.regional_hubs.len() as u32,
            commit_clock: Some(commit_clock.clone()),
            votes: approved_votes,
            canonical_digest: Vec::new(),
        };
        let commit_cert_digest = canonical_commit_certificate_digest(&commit_cert);
        commit_cert.canonical_digest = commit_cert_digest.to_vec();

        let quorum_vks: Vec<VerifyingKey> = self
            .config
            .regional_hubs
            .iter()
            .map(|h| h.verifier_verifying_key)
            .collect();
        if let Err(e) = verify_commit_certificate(&commit_cert, &quorum_vks, quorum_threshold) {
            let err = FederationError::ContractRejected {
                stage: "formal_verification",
                reason: e.to_string(),
            };
            self.record_block(
                store,
                &correlation_id,
                intent_digest,
                policy.policy_digest,
                "formal_verification",
                err.error_code(),
                &err.to_string(),
            )
            .await;
            return Err(err);
        }

        // Phase 2: Concurrent CommitVerdict fan-out over pre-warmed channels with early quorum exit.
        enum CommitHubFailure {
            ProtocolVersionMismatch { expected: String, actual: String },
            Message(String),
        }

        let commit_futs = self.config.regional_hubs.iter().map(|hub| {
            let hub = hub.clone();
            let registry = Arc::clone(&self.client_registry);
            let health_tracker = Arc::clone(&self.health_tracker);
            let timeout = self.config.rpc_timeout;
            let cert_c = commit_cert.clone();
            let rt_key = self.config.runtime_signing_key.clone();
            async move {
                let rpc_started = Instant::now();
                let spec = HubEndpointSpec::new(&hub.verifier_url, &hub.verifier_server_domain);
                let result: Result<
                    (String, FormalVerdict, [u8; 32], CrossValidationAttestation),
                    CommitHubFailure,
                > = async {
                    let ch = registry.get_channel(&spec).await.map_err(|e| {
                        CommitHubFailure::Message(format!("connect hub={}: {e}", hub.hub_id))
                    })?;
                    let mut client = FormalVerificationServiceClient::new(ch);
                    let mut req = tonic::Request::new(CommitVerdictRequest {
                        protocol_version: PROTOCOL_VERSION.into(),
                        certificate: Some(cert_c),
                    });
                    req.set_timeout(timeout);
                    let resp = client
                        .commit_verdict(req)
                        .await
                        .map_err(|s| {
                            CommitHubFailure::Message(format!(
                                "commit_verdict hub={}: {s}",
                                hub.hub_id
                            ))
                        })?
                        .into_inner();
                    ensure_protocol_version(&resp.protocol_version).map_err(|e| match e {
                        ContractError::ProtocolVersionMismatch { expected, actual } => {
                            CommitHubFailure::ProtocolVersionMismatch { expected, actual }
                        }
                        other => CommitHubFailure::Message(format!(
                            "version hub={}: {other}",
                            hub.hub_id
                        )),
                    })?;
                    let verdict = resp.verdict.ok_or_else(|| {
                        CommitHubFailure::Message(format!(
                            "missing FormalVerdict from hub={}",
                            hub.hub_id
                        ))
                    })?;
                    if verdict.kernel_mode != REQUIRED_LEAN_KERNEL_MODE {
                        return Err(CommitHubFailure::Message(format!(
                            "non-FFI kernel_mode '{}' from hub={}",
                            verdict.kernel_mode, hub.hub_id
                        )));
                    }
                    let vd = verify_verdict(&verdict, &hub.verifier_verifying_key).map_err(
                        |e| match e {
                            ContractError::ProtocolVersionMismatch { expected, actual } => {
                                CommitHubFailure::ProtocolVersionMismatch { expected, actual }
                            }
                            other => CommitHubFailure::Message(format!(
                                "invalid FormalVerdict from hub={}: {other}",
                                hub.hub_id
                            )),
                        },
                    )?;
                    if verdict.intent_digest.as_slice() != intent_digest.as_slice()
                        || verdict.proposal_digest.as_slice() != proposal_digest.as_slice()
                    {
                        return Err(CommitHubFailure::Message(format!(
                            "hub={}: FormalVerdict causal digest binding mismatch",
                            hub.hub_id
                        )));
                    }
                    if !verdict.approved || verdict.verdict_code != AgiVerdictCode::Ok as i32 {
                        return Err(CommitHubFailure::Message(format!(
                            "hub={}: CommitVerdict returned rejected verdict ({})",
                            hub.hub_id, verdict.reason
                        )));
                    }
                    let mut attestation = CrossValidationAttestation {
                        protocol_version: PROTOCOL_VERSION.into(),
                        hub_id: hub.hub_id.clone(),
                        region_id: hub.region_id.clone(),
                        subject_digest: vd.to_vec(),
                        approved: verdict.approved,
                        verdict_code: verdict.verdict_code,
                        attested_at_unix: now_unix,
                        canonical_digest: Vec::new(),
                        signer_public_key: Vec::new(),
                        signature: Vec::new(),
                    };
                    sign_attestation(&mut attestation, &rt_key);
                    Ok((hub.hub_id.clone(), verdict, vd, attestation))
                }
                .await;
                let elapsed = rpc_started.elapsed();
                match &result {
                    Ok(_) => health_tracker.record_success(&hub.hub_id, elapsed),
                    Err(_) => health_tracker.record_failure(&hub.hub_id, elapsed),
                }
                result
            }
        });

        let commit_outcome =
            collect_quorum_concurrently(commit_futs, self.config.quorum_k, |_, _| true).await;
        let mut committed_list: Vec<(String, FormalVerdict, [u8; 32], CrossValidationAttestation)> =
            commit_outcome
                .successes
                .into_iter()
                .map(|(_, item)| item)
                .collect();
        let mut commit_errors: Vec<String> = Vec::new();
        let mut commit_version_mismatch: Option<(String, String)> = None;
        for (_, err) in commit_outcome.failures {
            match err {
                CommitHubFailure::ProtocolVersionMismatch { expected, actual } => {
                    commit_errors.push(format!(
                        "protocol version mismatch: expected '{expected}', got '{actual}'"
                    ));
                    commit_version_mismatch.get_or_insert((expected, actual));
                }
                CommitHubFailure::Message(msg) => commit_errors.push(msg),
            }
        }
        if committed_list.len() < self.config.quorum_k {
            let err = if let Some((expected, actual)) = commit_version_mismatch {
                FederationError::ProtocolVersionMismatch { expected, actual }
            } else if committed_list.is_empty() {
                FederationError::ServiceUnavailable {
                    stage: "formal_verification",
                    reason: format!("CommitVerdict failed across quorum: {:?}", commit_errors),
                }
            } else {
                FederationError::QuorumNotMet {
                    stage: "formal_verification",
                    required: self.config.quorum_k,
                    achieved: committed_list.len(),
                    reason: commit_errors.join("; "),
                }
            };
            self.record_block(
                store,
                &correlation_id,
                intent_digest,
                policy.policy_digest,
                "formal_verification",
                err.error_code(),
                &err.to_string(),
            )
            .await;
            return Err(err);
        }

        let verification_quorum_hubs: Vec<String> = committed_list
            .iter()
            .map(|(hub_id, _, _, _)| hub_id.clone())
            .collect();
        let attestations: Vec<CrossValidationAttestation> = committed_list
            .iter()
            .map(|(_, _, _, att)| att.clone())
            .collect();
        let (_, mut verdict, verdict_digest, _) = committed_list.remove(0);
        verdict.attestations = attestations.clone();

        // Layer 4: Pré-condição fail-closed do AcalMonitorService antes de assinar AuthorityToken.
        let acal_snapshot = self.acal_monitor.snapshot();
        if let Err(reason) = self.acal_monitor.is_epistemically_healthy() {
            let detail = format!(
                "{reason} (schema_active={}, process_model_active={}, broadcast_active={}, metacognition_active={}, last_tau_label={:?})",
                acal_snapshot.schema_active,
                acal_snapshot.process_model_active,
                acal_snapshot.broadcast_active,
                acal_snapshot.metacognition_active,
                acal_snapshot.last_tau_label,
            );
            let mut order = NetworkQuarantineOrder {
                protocol_version: PROTOCOL_VERSION.into(),
                order_id: format!("acal-q-{}", Uuid::new_v4()),
                issuer_hub_id: self.config.instance_id.clone(),
                region_id: self.config.region_id.clone(),
                reason: format!("acal_epistemic_failure:{detail}"),
                coherence_score_e6: 0,
                threshold_e6: 1_000_000,
                issued_at_unix: now_unix,
                expires_at_unix: now_unix.saturating_add(300),
                attestations: vec![],
                canonical_digest: Vec::new(),
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::OodHold as i32,
            };
            let order_digest = sign_quarantine_order(&mut order, &self.config.runtime_signing_key);
            let snapshot = quarantine_order_to_snapshot(&order);
            let _ = self
                .quarantine_ledger
                .append_batch_async(vec![
                    QuarantineLedgerOp::Prepare {
                        order: snapshot,
                        required_peer_hub_ids: Vec::new(),
                        now_unix,
                    },
                    QuarantineLedgerOp::Transition {
                        order_id: order.order_id.clone(),
                        to_state: EffectLedgerState::Execute,
                        pending_peer_hub_ids: Vec::new(),
                        acked_peer_hub_ids: Vec::new(),
                        receipt_digest: None,
                        reason: None,
                        now_unix,
                    },
                    QuarantineLedgerOp::Transition {
                        order_id: order.order_id.clone(),
                        to_state: EffectLedgerState::ReconciliationRequired,
                        pending_peer_hub_ids: Vec::new(),
                        acked_peer_hub_ids: Vec::new(),
                        receipt_digest: None,
                        reason: Some(format!("acal_epistemic_failure:{detail}")),
                        now_unix,
                    },
                ])
                .await;
            let ood_epoch = u64::try_from(order.issued_at_unix.max(0)).unwrap_or(0)
                / FLEET_OOD_EPOCH_WINDOW_SECS;
            let _ = self
                .report_fleet_ood_shift_if_configured(&order.order_id, order_digest, ood_epoch)
                .await;
            let err = FederationError::ContractRejected {
                stage: "acal_monitor",
                reason: detail,
            };
            self.record_block(
                store,
                &correlation_id,
                intent_digest,
                policy.policy_digest,
                "acal_monitor",
                err.error_code(),
                &err.to_string(),
            )
            .await;
            return Err(err);
        }

        // Layer 4: Fail-closed ACAL epistemic discipline (τ), anti-mimicry & attestation gate
        // BEFORE emitting AuthorityToken conditioned on approved lean4-ffi FormalVerdict + CommitCertificate.
        if contains_phenomenal_consciousness_claim(&proposal.proposed_output)
            || contains_phenomenal_consciousness_claim(&verdict.reason)
        {
            let err = FederationError::AcalEpistemicViolation {
                reason: "phenomenal consciousness claim detected in cognitive proposal or verdict"
                    .into(),
            };
            self.record_block(
                store,
                &correlation_id,
                intent_digest,
                policy.policy_digest,
                "acal_epistemic_gate",
                err.error_code(),
                &err.to_string(),
            )
            .await;
            return Err(err);
        }
        let acal_attestation = match self.acal_monitor.verify_authority_eligibility() {
            Ok(att) if att.calibration_error_e6 <= self.max_acal_calibration_error_e6 => att,
            Ok(att) => {
                let err = FederationError::AcalEpistemicViolation {
                    reason: format!(
                        "ACAL anti-mimicry calibration error {} exceeds max {}",
                        att.calibration_error_e6, self.max_acal_calibration_error_e6
                    ),
                };
                self.record_block(
                    store,
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "acal_epistemic_gate",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
            Err(reason) => {
                let err = FederationError::AcalEpistemicViolation { reason };
                self.record_block(
                    store,
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "acal_epistemic_gate",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
        };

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
            acal_attestation: Some(acal_attestation),
        };
        let authority_token_digest =
            sign_authority_token(&mut proto_authority_token, &self.config.runtime_signing_key);

        // Layer 4 -> Seam S7: Publicação off-chain fail-closed do AuthorityToken com OperationalEnvelope
        // imediatamente após o commit formal L9.
        let seam_s7_model_id = keccak256_bytes(proposal.model_id.as_bytes());
        let seam_s7_signer_key = self.config.runtime_signing_key.verifying_key().to_bytes();
        let seam_s7_expires_at =
            (now_unix.max(0) as u64).saturating_add(self.seam_s7_envelope_config.token_ttl_secs);
        let seam_s7_envelope = OnChainOperationalEnvelope {
            model_id: seam_s7_model_id,
            chain_id: self.seam_s7_envelope_config.chain_id,
            max_latency_ms: self.seam_s7_envelope_config.max_latency_ms,
            hardware_profile_hash: self.seam_s7_envelope_config.hardware_profile_hash,
        };
        let seam_s7_grant = OnChainAuthorityGrant {
            proposal_hash: proposal_digest,
            model_id: seam_s7_model_id,
            message_hash: intent_digest,
            signer_key: seam_s7_signer_key,
            token_digest: commit_cert_digest,
            expires_at: seam_s7_expires_at,
            prereg_refutation_hash: self.seam_s7_prereg_refutation_hash,
        };
        if let Some(ref publisher) = self.seam_s7_publisher {
            if let Err(grant_err) = seam_s7_grant.validate() {
                let err = FederationError::SeamS7PublicationFailed {
                    reason: grant_err.to_string(),
                };
                self.record_block(
                    store,
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "seam_s7_publish",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
            match publisher
                .register_authority_token_with_envelope(&seam_s7_grant, &seam_s7_envelope)
                .await
            {
                Ok(tx_hash) => {
                    if let Ok(mut guard) = self.active_seam_s7_authorities.lock() {
                        guard.push(PublishedSeamS7Authority {
                            token_id: token_id.clone(),
                            proposal_hash: proposal_digest,
                            model_id: seam_s7_model_id,
                            message_hash: intent_digest,
                            signer_key: seam_s7_signer_key,
                            commit_certificate_digest: commit_cert_digest,
                            expires_at: seam_s7_expires_at,
                            prereg_refutation_hash: self.seam_s7_prereg_refutation_hash,
                            envelope: seam_s7_envelope.clone(),
                            tx_hash: tx_hash.clone(),
                        });
                    }
                    let _ = self
                        .emit_correlated_audit(
                            &correlation_id,
                            "seam_s7_publish",
                            intent_digest,
                            "",
                            &format!(
                                "published;token_id={token_id};tx_hash={tx_hash};chain_id={};max_latency_ms={}",
                                seam_s7_envelope.chain_id, seam_s7_envelope.max_latency_ms
                            ),
                        )
                        .await;
                }
                Err(pub_err) => {
                    let err = FederationError::SeamS7PublicationFailed {
                        reason: pub_err.to_string(),
                    };
                    self.record_block(
                        store,
                        &correlation_id,
                        intent_digest,
                        policy.policy_digest,
                        "seam_s7_publish",
                        err.error_code(),
                        &err.to_string(),
                    )
                    .await;
                    return Err(err);
                }
            }
        } else if self.require_seam_s7_publisher {
            let err = FederationError::SeamS7PublicationFailed {
                reason: "strict Seam S7 mode enabled but no SeamS7AuthorityPublisher configured"
                    .into(),
            };
            self.record_block(
                store,
                &correlation_id,
                intent_digest,
                policy.policy_digest,
                "seam_s7_publish",
                err.error_code(),
                &err.to_string(),
            )
            .await;
            return Err(err);
        }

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
            formal_invariant_proof: None,
        };

        let agi_metrics = match telemetry_attestation
            .verify_and_extract(telemetry_verifying_key, core_intent.digest())
        {
            Ok(metrics) => metrics,
            Err(reason) => {
                let err = FederationError::ContainmentRejected(reason.to_string());
                self.record_block(
                    store,
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "containment",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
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
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "containment",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
        };

        // Layer 4.5: Fail-closed EmergentEffectAggregator check BEFORE Layer 5 execution dispatch.
        let effect_clock = self.next_logical_clock();
        let effect_vector = EffectVector {
            instance_id: self.config.instance_id.clone(),
            region_id: self.config.region_id.clone(),
            correlation_id: correlation_id.clone(),
            logical_clock: effect_clock,
            intent_digest: intent_digest.to_vec(),
            risk_cost_e6: self.effect_profile.risk_cost_e6,
            resource_delta_e6: self.effect_profile.resource_delta_e6,
            blast_radius_bps: self.effect_profile.blast_radius_bps,
            effect_domain: intent.intent_type.clone(),
        };
        match self
            .emergent_aggregator
            .evaluate_and_reserve(effect_vector)
            .await
        {
            Ok(ev) if ev.allowed => {}
            Ok(ev) => {
                let err = FederationError::EmergentInvariantViolated { reason: ev.reason };
                self.record_block(
                    store,
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "emergent_aggregation",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
            Err(agg_err) => {
                let err = FederationError::EmergentInvariantViolated { reason: agg_err };
                self.record_block(
                    store,
                    &correlation_id,
                    intent_digest,
                    policy.policy_digest,
                    "emergent_aggregation",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
        }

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
        let executed_at_unix = current_unix_secs();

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

        // Optional concurrent multi-hub anchoring in arkhe-evidence-service via pre-warmed channels
        // with early quorum exit.
        let anchor_targets: Vec<(String, EvidenceAnchorEndpoint)> = self
            .config
            .regional_hubs
            .iter()
            .filter_map(|h| {
                h.evidence_anchor
                    .as_ref()
                    .map(|anchor| (h.hub_id.clone(), anchor.clone()))
            })
            .collect();
        let mut evidence_anchor_digest = None;
        let mut anchor_quorum_hubs: Vec<String> = Vec::new();
        if !anchor_targets.is_empty() {
            let required_anchors = self.config.quorum_k.min(anchor_targets.len());
            let anchor_futs = anchor_targets.into_iter().map(|(hub_id, anchor_cfg)| {
                let registry = Arc::clone(&self.client_registry);
                let timeout = self.config.rpc_timeout;
                let proto_evidence_c = proto_evidence.clone();
                let proto_receipt_c = proto_receipt.clone();
                let attestations_c = attestations.clone();
                async move {
                    call_evidence_anchor_pooled(
                        registry,
                        &anchor_cfg,
                        timeout,
                        &proto_evidence_c,
                        &proto_receipt_c,
                        &attestations_c,
                    )
                    .await
                    .map(|(anchor_hash, checkpoint_root)| {
                        (hub_id.clone(), anchor_hash, checkpoint_root)
                    })
                    .map_err(|e| format!("hub={hub_id}: {e}"))
                }
            });
            let anchor_outcome =
                collect_quorum_concurrently(anchor_futs, required_anchors, |_, _| true).await;
            if anchor_outcome.successes.len() < required_anchors {
                let anchor_errors: Vec<String> = anchor_outcome
                    .failures
                    .into_iter()
                    .map(|(_, err)| err)
                    .collect();
                return Err(FederationError::QuorumNotMet {
                    stage: "evidence_anchor",
                    required: required_anchors,
                    achieved: anchor_outcome.successes.len(),
                    reason: anchor_errors.join("; "),
                });
            }
            anchor_quorum_hubs = anchor_outcome
                .successes
                .iter()
                .map(|(_, (hub_id, _, _))| hub_id.clone())
                .collect();
            let anchor_hash = anchor_outcome.successes[0].1 .1;
            let last_checkpoint_root = anchor_outcome
                .successes
                .last()
                .map(|(_, (_, _, root))| root.clone())
                .unwrap_or_default();
            evidence_anchor_digest = Some(anchor_hash);
            proto_evidence.anchored_checkpoint_hash = last_checkpoint_root;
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
            cognition_key: cognition_vk,
            verifier_quorum_keys: quorum_vks,
            quorum_threshold,
            runtime_key: self.config.runtime_signing_key.verifying_key(),
            expected_policy_digest: policy.policy_digest.0,
        };
        let verified = verify_federated_execution_receipt(&bundle, &trust)
            .map_err(|e| FederationError::ReceiptVerificationFailed(e.to_string()))?;

        let latency_ms = started.elapsed().as_millis() as u64;
        let audit_detail = format!(
            "EXECUTED;cognition_hub={cognition_hub_id};cognition_hedged={cognition_hedged};verification_quorum_hubs={};anchor_quorum_hubs={}",
            verification_quorum_hubs.join(","),
            anchor_quorum_hubs.join(","),
        );
        let (audit_clock, _) = self
            .emit_correlated_audit(
                &correlation_id,
                "complete",
                intent_digest,
                "",
                &audit_detail,
            )
            .await?;

        metrics::counter!(
            "arkhe_federation_work_total",
            "cognition_hub" => cognition_hub_id.clone(),
            "hedged" => if cognition_hedged { "true" } else { "false" }
        )
        .increment(1);
        metrics::histogram!("arkhe_federation_work_latency_ms").record(latency_ms as f64);
        tracing::info!(
            correlation_id = %correlation_id,
            cognition_hub = %cognition_hub_id,
            cognition_hedged,
            verification_quorum_hubs = ?verification_quorum_hubs,
            anchor_quorum_hubs = ?anchor_quorum_hubs,
            latency_ms,
            cached_channels = self.client_registry.cached_channel_count(),
            mtls_handshakes = self.client_registry.handshake_count(),
            "federated work executed across warm mTLS channels"
        );

        let audit_event = FederationAuditEvent {
            instance_id: self.config.instance_id.clone(),
            region_id: self.config.region_id.clone(),
            correlation_id,
            logical_clock: audit_clock,
            event: "federation.executed".into(),
            stage: "complete".into(),
            protocol_version: PROTOCOL_VERSION.into(),
            expected_protocol_version: PROTOCOL_VERSION.into(),
            intent_digest: hex::encode(intent_digest),
            error_code: None,
            reason: None,
            latency_ms,
            cognition_hub_id: Some(cognition_hub_id),
            cognition_hedged,
            verification_quorum_hubs,
            anchor_quorum_hubs,
        };

        Ok(FederatedExecutionOutcome {
            bundle,
            verified,
            authority_token: core_authority_token,
            evidence_anchor_digest,
            attestations,
            latency_ms,
            audit_event,
        })
    }

    async fn execute_hedged_cognition(
        &self,
        intent: &ProtoWorkIntent,
        intent_digest: [u8; 32],
    ) -> Result<(String, bool, CognitiveProposal, [u8; 32], VerifyingKey), FederationError> {
        let hub_ids: Vec<&str> = self
            .config
            .regional_hubs
            .iter()
            .map(|h| h.hub_id.as_str())
            .collect();
        let ranked = self.health_tracker.rank_hub_indices(&hub_ids);
        if ranked.is_empty() {
            return Err(FederationError::ServiceUnavailable {
                stage: "cognition",
                reason: "no regional cognition hub available".into(),
            });
        }
        let max_inflight = self.max_hedged_attempts.max(1).min(ranked.len());
        let mut join_set = tokio::task::JoinSet::new();
        let mut next_pos = 0usize;
        let mut in_flight_hubs: Vec<String> = Vec::new();
        let mut hedged = false;
        let mut last_err: Option<FederationError> = None;

        let spawn_hub = |idx: usize,
                         join_set: &mut tokio::task::JoinSet<_>,
                         in_flight_hubs: &mut Vec<String>| {
            let hub = self.config.regional_hubs[idx].clone();
            let registry = Arc::clone(&self.client_registry);
            let timeout = self.config.rpc_timeout;
            let intent_c = intent.clone();
            in_flight_hubs.push(hub.hub_id.clone());
            join_set.spawn(async move {
                let started = Instant::now();
                let res =
                    call_hub_cognition_pooled(registry, &hub, timeout, &intent_c, intent_digest)
                        .await;
                (hub.hub_id, res, started.elapsed())
            });
        };

        spawn_hub(ranked[next_pos], &mut join_set, &mut in_flight_hubs);
        next_pos += 1;

        while !join_set.is_empty() {
            let can_hedge = next_pos < ranked.len()
                && in_flight_hubs.len() < max_inflight
                && !self.hedge_delay.is_zero();

            let next_event = if can_hedge {
                tokio::select! {
                    joined = join_set.join_next() => Some(joined),
                    _ = tokio::time::sleep(self.hedge_delay) => None,
                }
            } else {
                Some(join_set.join_next().await)
            };

            match next_event {
                None => {
                    let primary_hub = in_flight_hubs
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "unknown".into());
                    let hedge_idx = ranked[next_pos];
                    let hedge_hub_id = self.config.regional_hubs[hedge_idx].hub_id.clone();
                    hedged = true;
                    metrics::counter!(
                        "arkhe_federation_cognition_hedges_total",
                        "primary_hub" => primary_hub.clone(),
                        "hedge_hub" => hedge_hub_id.clone()
                    )
                    .increment(1);
                    tracing::warn!(
                        primary_hub = %primary_hub,
                        hedge_hub = %hedge_hub_id,
                        hedge_delay_ms = self.hedge_delay.as_millis() as u64,
                        "hedging slow Layer 2 cognition RPC to backup regional hub"
                    );
                    spawn_hub(hedge_idx, &mut join_set, &mut in_flight_hubs);
                    next_pos += 1;
                }
                Some(Some(joined)) => {
                    let Ok((hub_id, res, elapsed)) = joined else {
                        continue;
                    };
                    in_flight_hubs.retain(|id| id != &hub_id);
                    match res {
                        Ok((proposal, proposal_digest, cognition_vk)) => {
                            self.health_tracker.record_success(&hub_id, elapsed);
                            if hedged {
                                for slow_hub in &in_flight_hubs {
                                    self.health_tracker
                                        .record_failure(slow_hub, elapsed.max(self.hedge_delay));
                                }
                            }
                            join_set.abort_all();
                            return Ok((hub_id, hedged, proposal, proposal_digest, cognition_vk));
                        }
                        Err(err) => {
                            self.health_tracker.record_failure(&hub_id, elapsed);
                            last_err = Some(err);
                            if next_pos < ranked.len() && in_flight_hubs.len() < max_inflight {
                                spawn_hub(ranked[next_pos], &mut join_set, &mut in_flight_hubs);
                                next_pos += 1;
                            }
                        }
                    }
                }
                Some(None) => break,
            }
        }

        Err(
            last_err.unwrap_or_else(|| FederationError::ServiceUnavailable {
                stage: "cognition",
                reason: "no regional cognition hub available".into(),
            }),
        )
    }
}

async fn call_hub_cognition_pooled(
    registry: Arc<dyn HubClientRegistry>,
    hub: &RegionalHubEndpoint,
    timeout: Duration,
    intent: &ProtoWorkIntent,
    intent_digest: [u8; 32],
) -> Result<(CognitiveProposal, [u8; 32], VerifyingKey), FederationError> {
    let spec = HubEndpointSpec::new(&hub.cognition_url, &hub.cognition_server_domain);
    let cog_channel =
        registry
            .get_channel(&spec)
            .await
            .map_err(|e| FederationError::ServiceUnavailable {
                stage: "cognition",
                reason: format!("hub={}: {e}", hub.hub_id),
            })?;
    let mut cog_client = CognitionServiceClient::new(cog_channel);
    let mut cog_req = tonic::Request::new(ProposeRequest {
        protocol_version: PROTOCOL_VERSION.into(),
        intent: Some(intent.clone()),
    });
    cog_req.set_timeout(timeout);

    let cog_resp = cog_client
        .propose(cog_req)
        .await
        .map_err(|status| FederationError::ServiceUnavailable {
            stage: "cognition",
            reason: format!("hub={}: {status}", hub.hub_id),
        })?
        .into_inner();
    if let Err(ContractError::ProtocolVersionMismatch { expected, actual }) =
        ensure_protocol_version(&cog_resp.protocol_version)
    {
        return Err(FederationError::ProtocolVersionMismatch { expected, actual });
    }
    let proposal = cog_resp
        .proposal
        .ok_or_else(|| FederationError::ContractRejected {
            stage: "cognition",
            reason: format!("hub={}: missing CognitiveProposal in response", hub.hub_id),
        })?;
    let proposal_digest =
        verify_proposal(&proposal, &hub.cognition_verifying_key).map_err(|e| match e {
            ContractError::ProtocolVersionMismatch { expected, actual } => {
                FederationError::ProtocolVersionMismatch { expected, actual }
            }
            other => FederationError::ContractRejected {
                stage: "cognition",
                reason: format!("hub={}: {other}", hub.hub_id),
            },
        })?;
    if proposal.intent_digest.as_slice() != intent_digest.as_slice() {
        return Err(FederationError::ContractRejected {
            stage: "cognition",
            reason: format!("hub={}: proposal.intent_digest mismatch", hub.hub_id),
        });
    }
    Ok((proposal, proposal_digest, hub.cognition_verifying_key))
}

async fn call_evidence_anchor_pooled(
    registry: Arc<dyn HubClientRegistry>,
    anchor_cfg: &EvidenceAnchorEndpoint,
    timeout: Duration,
    proto_evidence: &ProtoEvidenceEnvelope,
    proto_receipt: &ExecutionReceipt,
    attestations: &[CrossValidationAttestation],
) -> Result<([u8; 32], Vec<u8>), FederationError> {
    let spec = HubEndpointSpec::new(&anchor_cfg.url, &anchor_cfg.server_domain);
    let anchor_ch =
        registry
            .get_channel(&spec)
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
        attestations: attestations.to_vec(),
    });
    anchor_req.set_timeout(timeout);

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
    Ok((anchor_hash, anchor_resp.checkpoint_root))
}

/// gRPC [`FederationQuarantineService`] server adapter for [`FederationCoordinator`].
pub struct CoordinatorQuarantineService {
    coordinator: Arc<FederationCoordinator>,
    allowed_peers: Vec<String>,
}

#[tonic::async_trait]
impl FederationQuarantineService for CoordinatorQuarantineService {
    async fn report_coherence(
        &self,
        request: Request<CoherenceReport>,
    ) -> Result<Response<QuarantineAck>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let report = request.into_inner();
        let mut trusted = self.coordinator.config.trusted_quarantine_signers.clone();
        for hub in &self.coordinator.config.regional_hubs {
            if !trusted.contains(&hub.hub_verifying_key) {
                trusted.push(hub.hub_verifying_key);
            }
        }
        let verified = trusted
            .iter()
            .any(|vk| verify_coherence_report(&report, vk).is_ok());
        if !verified {
            return Err(Status::permission_denied(
                "FAIL_CLOSED: untrusted or invalid CoherenceReport signature",
            ));
        }

        let now = current_unix_secs();
        let mut quarantine_triggers: Vec<String> = Vec::new();
        if report.coherence_score_e6 < report.threshold_e6 || report.circuit_breaker_tripped {
            quarantine_triggers.push(format!(
                "coherence_drop:score={}<threshold={}:cb={}",
                report.coherence_score_e6, report.threshold_e6, report.circuit_breaker_tripped
            ));
        }
        if contains_phenomenal_consciousness_claim(&report.reason) {
            quarantine_triggers.push("acal_phenomenal_claim_rejected".to_string());
        }
        if let Err(local_err) = self.coordinator.acal_monitor.verify_authority_eligibility() {
            quarantine_triggers.push(format!("local_acal_violation:{local_err}"));
        }
        if let Some(att) = report.acal_attestation.as_ref() {
            if let Err(tau_err) = validate_acal_tau_discipline(att) {
                quarantine_triggers.push(format!("acal_tau_violation:{tau_err}"));
            }
            if !att.ablation_integrity_ok {
                quarantine_triggers.push(format!(
                    "acal_ablation_lesion:instance={}",
                    report.instance_id
                ));
            }
            if att.calibration_error_e6 > self.coordinator.max_acal_calibration_error_e6 {
                quarantine_triggers.push(format!(
                    "acal_calibration_error_exceeded:instance={}:err={}>max={}",
                    report.instance_id,
                    att.calibration_error_e6,
                    self.coordinator.max_acal_calibration_error_e6
                ));
            }
            if let Ok(mut guard) = self.coordinator.instance_calibration_errors_e6.lock() {
                guard.insert(report.instance_id.clone(), att.calibration_error_e6);
                if guard.len() >= 2 {
                    let min_err = guard.values().copied().min().unwrap_or(0);
                    let max_err = guard.values().copied().max().unwrap_or(0);
                    let spread = max_err.saturating_sub(min_err);
                    if spread
                        > self
                            .coordinator
                            .max_cross_instance_calibration_divergence_e6
                    {
                        quarantine_triggers.push(format!(
                            "acal_cross_instance_calibration_divergence:spread={spread}>max={}",
                            self.coordinator
                                .max_cross_instance_calibration_divergence_e6
                        ));
                    }
                }
            }
        }

        if !quarantine_triggers.is_empty() {
            let mut order = NetworkQuarantineOrder {
                protocol_version: PROTOCOL_VERSION.into(),
                order_id: format!("q-{}", Uuid::new_v4()),
                issuer_hub_id: self.coordinator.config.instance_id.clone(),
                region_id: self.coordinator.config.region_id.clone(),
                reason: format!("{}:{}", quarantine_triggers.join(";"), report.reason),
                coherence_score_e6: report.coherence_score_e6,
                threshold_e6: report.threshold_e6,
                issued_at_unix: now,
                expires_at_unix: now.saturating_add(300),
                attestations: vec![],
                canonical_digest: Vec::new(),
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::Quarantined as i32,
            };
            let order_digest =
                sign_quarantine_order(&mut order, &self.coordinator.config.runtime_signing_key);
            let order_digest_hex = hex::encode(order_digest);

            // Identifica todos os peers obrigatórios para o fan-out de quarentena L10.
            let quarantine_peers: Vec<RegionalHubEndpoint> = self
                .coordinator
                .config
                .regional_hubs
                .iter()
                .filter(|hub| hub.quarantine_url.is_some())
                .cloned()
                .collect();
            let required_peer_hub_ids: Vec<String> = quarantine_peers
                .iter()
                .map(|peer| peer.hub_id.clone())
                .collect();

            // 1. Prepare durável (fsync) ANTES de disparar qualquer RPC de fan-out.
            self.coordinator
                .quarantine_ledger
                .prepare_async(
                    quarantine_order_to_snapshot(&order),
                    required_peer_hub_ids.clone(),
                    now,
                )
                .await
                .map_err(|e| Status::internal(e.to_string()))?;

            self.coordinator
                .emit_correlated_audit(
                    &order.order_id,
                    "network_quarantine_report",
                    order_digest,
                    "NETWORK_QUARANTINED",
                    &order.reason,
                )
                .await
                .map_err(|e| Status::internal(e.to_string()))?;

            self.coordinator
                .cascade_revoke_seam_s7_authorities(&order.order_id, order_digest, &order.reason)
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;

            let ood_epoch = u64::try_from(order.issued_at_unix.max(0)).unwrap_or(0)
                / FLEET_OOD_EPOCH_WINDOW_SECS;
            self.coordinator
                .report_fleet_ood_shift_if_configured(&order.order_id, order_digest, ood_epoch)
                .await
                .map_err(|e| Status::unavailable(e.to_string()))?;

            // 2. Avança para Execute ao iniciar o despacho / RPCs de propagação.
            self.coordinator
                .quarantine_ledger
                .transition_async(
                    &order.order_id,
                    EffectLedgerState::Execute,
                    required_peer_hub_ids.clone(),
                    Vec::new(),
                    None,
                    None,
                    now,
                )
                .await
                .map_err(|e| Status::internal(e.to_string()))?;

            if quarantine_peers.is_empty() {
                // Sem peers configurados: confirma Commit local imediatamente.
                self.coordinator
                    .quarantine_ledger
                    .transition_async(
                        &order.order_id,
                        EffectLedgerState::Commit,
                        Vec::new(),
                        Vec::new(),
                        Some(order_digest_hex),
                        None,
                        now,
                    )
                    .await
                    .map_err(|e| Status::internal(e.to_string()))?;
            } else {
                // Fan-out paralelo da NetworkQuarantineOrder assinada para todos os peers obrigatórios.
                let mtls = self.coordinator.config.mtls.clone();
                let rpc_timeout = self.coordinator.config.rpc_timeout;
                let expected_order_id = order.order_id.clone();
                let fanout_futs = quarantine_peers.iter().map(|peer| {
                    let peer = peer.clone();
                    let order_c = order.clone();
                    let mtls_c = mtls.clone();
                    let expected_id = expected_order_id.clone();
                    async move {
                        let url = peer.quarantine_url.as_deref().ok_or_else(|| {
                            format!("peer {} missing quarantine_url", peer.hub_id)
                        })?;
                        let domain = peer.quarantine_server_domain.as_deref().ok_or_else(|| {
                            format!("peer {} missing quarantine_server_domain", peer.hub_id)
                        })?;
                        let ch = connect_mtls_channel(url, domain, &mtls_c, rpc_timeout)
                            .await
                            .map_err(|e| {
                                format!("peer {} mTLS connect failed: {e}", peer.hub_id)
                            })?;
                        let mut client = FederationQuarantineServiceClient::new(ch);
                        let mut req = tonic::Request::new(order_c);
                        req.set_timeout(rpc_timeout);
                        let ack = client
                            .propagate_quarantine(req)
                            .await
                            .map_err(|s| {
                                format!("peer {} propagate_quarantine failed: {s}", peer.hub_id)
                            })?
                            .into_inner();
                        verify_quarantine_ack(&ack, &peer.hub_verifying_key).map_err(|e| {
                            format!("peer {} invalid QuarantineAck: {e}", peer.hub_id)
                        })?;
                        if !ack.quarantine_active {
                            return Err(format!(
                                "peer {} returned quarantine_active=false",
                                peer.hub_id
                            ));
                        }
                        if ack.order_id != expected_id {
                            return Err(format!(
                                "peer {} returned mismatched order_id '{}' (expected '{}')",
                                peer.hub_id, ack.order_id, expected_id
                            ));
                        }
                        Ok::<(String, QuarantineAck), String>((peer.hub_id, ack))
                    }
                });
                let outcome =
                    collect_quorum_concurrently(fanout_futs, quarantine_peers.len(), |_, _| false)
                        .await;

                let acked_peer_hub_ids: Vec<String> = outcome
                    .successes
                    .iter()
                    .map(|(_, (hub_id, _))| hub_id.clone())
                    .collect();
                let acked_set: HashSet<&str> =
                    acked_peer_hub_ids.iter().map(String::as_str).collect();
                let missing_peer_hub_ids: Vec<String> = quarantine_peers
                    .iter()
                    .filter(|peer| !acked_set.contains(peer.hub_id.as_str()))
                    .map(|peer| peer.hub_id.clone())
                    .collect();

                if missing_peer_hub_ids.is_empty() {
                    // 3a. Commit somente com QuarantineAck verificado de TODOS os peers obrigatórios.
                    self.coordinator
                        .quarantine_ledger
                        .transition_async(
                            &order.order_id,
                            EffectLedgerState::Commit,
                            Vec::new(),
                            acked_peer_hub_ids,
                            Some(order_digest_hex),
                            None,
                            now,
                        )
                        .await
                        .map_err(|e| Status::internal(e.to_string()))?;
                } else {
                    // 3b. Falha parcial ou total: grava RECONCILIATION_REQUIRED duravelmente (fsync)
                    // com os peers faltantes mantendo a quarentena local ativa (fail-closed).
                    let errors: Vec<String> =
                        outcome.failures.into_iter().map(|(_, err)| err).collect();
                    let failure_reason = format!(
                        "quarantine fan-out incomplete for order={} (acked={}/{}, pending_peers=[{}]): {}",
                        order.order_id,
                        acked_peer_hub_ids.len(),
                        quarantine_peers.len(),
                        missing_peer_hub_ids.join(","),
                        errors.join("; ")
                    );
                    self.coordinator
                        .quarantine_ledger
                        .transition_async(
                            &order.order_id,
                            EffectLedgerState::ReconciliationRequired,
                            missing_peer_hub_ids,
                            acked_peer_hub_ids,
                            None,
                            Some(failure_reason.clone()),
                            now,
                        )
                        .await
                        .map_err(|e| Status::internal(e.to_string()))?;
                    return Err(Status::unavailable(format!(
                        "FAIL_CLOSED: RECONCILIATION_REQUIRED: {failure_reason}"
                    )));
                }
            }

            let mut ack = QuarantineAck {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: self.coordinator.config.instance_id.clone(),
                region_id: self.coordinator.config.region_id.clone(),
                order_id: order.order_id,
                quarantine_active: true,
                acked_at_unix: now,
                signer_public_key: Vec::new(),
                signature: Vec::new(),
                ood_hold_state: OodHoldState::Quarantined as i32,
            };
            sign_quarantine_ack(&mut ack, &self.coordinator.config.runtime_signing_key);
            return Ok(Response::new(ack));
        }

        let mut ack = QuarantineAck {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: self.coordinator.config.instance_id.clone(),
            region_id: self.coordinator.config.region_id.clone(),
            order_id: String::new(),
            quarantine_active: self.coordinator.active_quarantine(now).is_some(),
            acked_at_unix: now,
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            ood_hold_state: if self.coordinator.active_quarantine(now).is_some() {
                OodHoldState::Quarantined as i32
            } else {
                OodHoldState::Nominal as i32
            },
        };
        sign_quarantine_ack(&mut ack, &self.coordinator.config.runtime_signing_key);
        Ok(Response::new(ack))
    }

    async fn propagate_quarantine(
        &self,
        request: Request<NetworkQuarantineOrder>,
    ) -> Result<Response<QuarantineAck>, Status> {
        validate_request_peer_identity(&request, &self.allowed_peers)?;
        let order = request.into_inner();
        let ack = self
            .coordinator
            .apply_network_quarantine_order(order, current_unix_secs())
            .await
            .map_err(|e| Status::permission_denied(e.to_string()))?;
        Ok(Response::new(ack))
    }
}

#[async_trait::async_trait]
impl crate::readiness_barrier::PostCrashReconciliationSource for FederationCoordinator {
    async fn pending_reconciliation_count(&self) -> Result<usize, String> {
        self.quarantine_ledger
            .pending_reconciliation_entries()
            .map(|entries| entries.len())
            .map_err(|e| e.to_string())
    }
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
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

fn acal_attestation_to_claim(att: &AcalEpistemicAttestation) -> AcalEpistemicAttestationClaim {
    AcalEpistemicAttestationClaim {
        tau_label: att.tau_label.clone(),
        provenance: att.provenance.clone(),
        ablation_integrity_ok: att.ablation_integrity_ok,
        calibration_error_e6: att.calibration_error_e6,
        attestation_digest: att.attestation_digest.clone(),
    }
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
            acal_attestation: authority_token
                .acal_attestation
                .as_ref()
                .map(acal_attestation_to_claim),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    struct AbortGuard(Arc<AtomicBool>);
    impl Drop for AbortGuard {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn collect_quorum_exits_early_aborts_stalled_and_preserves_index_order() {
        let stalled_dropped = Arc::new(AtomicBool::new(false));
        let dropped_clone = stalled_dropped.clone();

        let futs: Vec<
            std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<&'static str, &'static str>> + Send>,
            >,
        > = vec![
            Box::pin(async move {
                let _guard = AbortGuard(dropped_clone);
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok("hub-0")
            }),
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(60)).await;
                Ok("hub-1")
            }),
            Box::pin(async { Ok("hub-2") }),
        ];

        let started = Instant::now();
        let outcome = collect_quorum_concurrently(futs, 2, |_, _| true).await;
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(1),
            "expected early quorum exit well below stalled task duration, got {elapsed:?}"
        );
        assert_eq!(outcome.successes, vec![(1, "hub-1"), (2, "hub-2")]);
        assert!(outcome.failures.is_empty());

        // Give the runtime a tick to drop the aborted task.
        tokio::task::yield_now().await;
        assert!(
            stalled_dropped.load(Ordering::SeqCst),
            "stalled task must be aborted immediately after quorum is reached"
        );
    }

    #[tokio::test]
    async fn collect_quorum_exits_early_when_quorum_becomes_impossible() {
        let stalled_dropped = Arc::new(AtomicBool::new(false));
        let dropped_clone = stalled_dropped.clone();

        let futs: Vec<
            std::pin::Pin<
                Box<dyn std::future::Future<Output = Result<&'static str, &'static str>> + Send>,
            >,
        > = vec![
            Box::pin(async move {
                let _guard = AbortGuard(dropped_clone);
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok("hub-0")
            }),
            Box::pin(async { Err("err-1") }),
            Box::pin(async { Err("err-2") }),
        ];

        let started = Instant::now();
        let outcome = collect_quorum_concurrently(futs, 2, |_, _| true).await;
        let elapsed = started.elapsed();

        assert!(
            elapsed < Duration::from_secs(1),
            "expected early exit on impossible quorum, got {elapsed:?}"
        );
        assert!(outcome.successes.is_empty());
        assert_eq!(outcome.failures, vec![(1, "err-1"), (2, "err-2")]);

        tokio::task::yield_now().await;
        assert!(
            stalled_dropped.load(Ordering::SeqCst),
            "stalled task must be aborted when quorum becomes impossible"
        );
    }
}
