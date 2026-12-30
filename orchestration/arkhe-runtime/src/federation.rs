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
use crate::evm_governance_hub::{
    EvmGovernanceHubClient, EvmHubAddresses, FleetOodDemotionReporter,
};
use crate::federation_config::parse_env_bool_strict;
pub use crate::federation_config::{
    EffectProfile, EvidenceAnchorEndpoint, FederatedExecutionOutcome, FederationAuditEvent,
    FederationConfig, FederationError, FleetOodReporterConfig, PrewarmReport,
    PublishedSeamS7Authority, RegionalHubEndpoint, SeamS7EnvelopeConfig, SeamS7PublisherConfig,
    DEFAULT_CASCADE_REVOCATION_SLA_MS, DEFAULT_FLEET_OOD_CONNECT_TIMEOUT_MS,
    DEFAULT_FLEET_OOD_REQUEST_TIMEOUT_MS, DEFAULT_MAX_ACAL_CALIBRATION_ERROR_E6,
    DEFAULT_MAX_CROSS_INSTANCE_CALIBRATION_DIVERGENCE_E6, PHYSICAL_CASCADE_REVOCATION_SLA_MS,
};
use crate::federation_pool::{
    spawn_mtls_refresher, EwmaHubHealthTracker, HubHealthConfig, HubHealthSnapshot,
    HubHealthTracker,
};
use crate::federation_wal::normalize_peer_ids;
pub use crate::federation_wal::{
    derive_quarantine_ledger_path, derive_seam_s7_authority_wal_path,
    quarantine_order_from_snapshot, quarantine_order_to_snapshot, DurabilityProfile,
    SeamS7AuthorityStore, SeamS7AuthorityStoreError, SeamS7AuthorityWalRecord,
    WalQuarantineLedgerStore, WalSeamS7AuthorityStore,
};
use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope as CoreEvidenceEnvelope},
    formal_proof::AuthorityToken as CoreAuthorityToken,
    work::{RequestIdentity, WorkIntent as CoreWorkIntent, WorkIntentType},
    worker::WorkerExecutionRecord,
    Digest32,
};
use arkhe_federation_proto::{
    advance_logical_clock, apply_server_resilience, canonical_commit_certificate_digest,
    contains_phenomenal_consciousness_claim, ensure_protocol_version, logical_clock_lt,
    sign_attestation, sign_authority_token, sign_correlated_audit_record, sign_evidence,
    sign_quarantine_ack, sign_quarantine_order, sign_receipt, validate_acal_tau_discipline,
    validate_request_peer_identity, verify_anchor_response,
    verify_attestation_with_trusted_workloads, verify_coherence_report,
    verify_commit_certificate_with_trusted_workloads, verify_prepare_vote, verify_proposal,
    verify_quarantine_ack, verify_quarantine_order_any_trusted, verify_verdict, verify_work_intent,
    AcalEpistemicAttestation, AgiVerdictCode, AnchorReceiptRequest,
    AuthorityToken as ProtoAuthorityToken, CognitionServiceClient, CognitiveProposal,
    CoherenceReport, CommitCertificate, CommitVerdictRequest, ContractError, CorrelatedAuditRecord,
    CrossValidationAttestation, EffectVector, EvidenceAnchorServiceClient,
    EvidenceEnvelope as ProtoEvidenceEnvelope, ExecutionReceipt, FederationQuarantineService,
    FederationQuarantineServiceClient, FederationQuarantineServiceServer, FormalVerdict,
    FormalVerificationServiceClient, HubChannelConfig, HubClientRegistry, HubEndpointSpec,
    LogicalClock, MtlsMaterials, MtlsServerResilienceConfig, NetworkQuarantineOrder, OodHoldState,
    PersistentHubClientRegistry, PrepareVote, ProposeRequest, ProposeVerdictRequest, QuarantineAck,
    QuarantineFanoutRetryPolicy, WorkIntent as ProtoWorkIntent, WorkloadIdentityBinding,
    PROTOCOL_VERSION, REQUIRED_LEAN_KERNEL_MODE,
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
    LogicalClockClaim, PrepareVoteClaim, VectorClockEntryClaim, WorkloadIdentityBindingClaim,
};
use ed25519_dalek::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    env,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tonic::{Request, Response, Status};
use uuid::Uuid;

/// Estágio de auditoria correlacionada e registro de bloqueio emitido quando a persistência
/// local no WAL Seam S7 (`SeamS7AuthorityStore::record_published`) falha após o registro
/// on-chain do `AuthorityToken`, acionando revogação compensatória imediata fail-closed via
/// `SeamS7AuthorityPublisher::revoke_authority_token`.
///
/// # Garantia de Contrato (Fail-Closed)
/// - Ao receber `Err(wal_err)` de `record_published`, o coordenador invoca imediatamente
///   `revoke_authority_token` com os parâmetros exatos do token recém-publicado
///   (`proposal_hash`, `model_id`, `message_hash`, `signer_key`).
/// - O desfecho da compensação (sucesso com `revoke_tx_hash` ou falha composta
///   `wal_err` + `revoke_err`) é registrado em `record_block` e na auditoria correlacionada
///   (`emit_correlated_audit`) sob este estágio (`seam_s7_publish_compensating_revoke`).
/// - O método retorna `Err(FederationError::SeamS7PublicationFailed { reason })` preservando
///   ambos os diagnósticos (`wal_err` e resultado da revogação compensatória), bloqueando o
///   despacho da Layer 5.
///
/// # Limitação Residual Explícita
/// Esta revogação compensatória não cobre um encerramento abrupto do processo (`SIGKILL` ou
/// perda de energia) ocorrido entre a confirmação da transação on-chain e a escrita local no WAL.
pub const SEAM_S7_PUBLISH_COMPENSATING_REVOKE_STAGE: &str = "seam_s7_publish_compensating_revoke";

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

/// Versão canônica F0.1 do contrato de evidência de SLA de revogação em cascata Seam S7.
pub const CASCADE_REVOCATION_SLA_SCHEMA_VERSION: &str = "arkhe.f01.cascade-revocation-sla.v1";

/// Domínio criptográfico F0.1 para cálculo do digest `SHA-256` sobre o JSON canônico de SLA.
pub const CASCADE_REVOCATION_SLA_DOMAIN: &[u8] = b"ARKHE:F0.1:CASCADE_REVOCATION_SLA:v1\0";

/// Origem verificada padrão emitida pelo `FederationCoordinator` para evidência de SLA.
pub const CASCADE_REVOCATION_SLA_EVIDENCE_SOURCE: &str = "verified_external_probe";

/// Perfil operacional federado (budget máximo de `500 ms`).
pub const CASCADE_REVOCATION_SLA_PROFILE_FEDERATED: &str = "federated";

/// Perfil operacional físico/humanoide (budget máximo de `100 ms`).
pub const CASCADE_REVOCATION_SLA_PROFILE_PHYSICAL: &str = "physical";

/// Resumo estruturado de percentis de latência (`p50`/`p95`/`p99` + contagem de amostras)
/// da revogação em cascata Seam S7, serializável diretamente em JSON canônico F0.1.
///
/// Os campos estão declarados em ordem lexicográfica estrita para garantir paridade
/// byte-a-byte com RFC 8785 / JCS na fronteira Rust ↔ Python (`CascadeRevocationSlaEvidence`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CascadeRevocationLatencySnapshot {
    pub evidence_source: String,
    pub p50_ms: u64,
    pub p95_ms: u64,
    pub p99_ms: u64,
    pub profile: String,
    pub sample_count: u64,
    pub schema_version: String,
    pub sla_budget_ms: u64,
    pub within_sla: bool,
}

impl CascadeRevocationLatencySnapshot {
    /// Serializa o snapshot em JSON compacto F0.1 com chaves em ordem lexicográfica determinística.
    pub fn to_canonical_json(&self) -> Result<String, FederationError> {
        serde_json::to_string(self).map_err(|e| FederationError::AuditSinkFailed(e.to_string()))
    }

    /// Calcula o digest determinístico `SHA-256(CASCADE_REVOCATION_SLA_DOMAIN || JSON_F0.1)`.
    pub fn canonical_digest_sha256(&self) -> Result<String, FederationError> {
        let json = self.to_canonical_json()?;
        let mut hasher = Sha256::new();
        hasher.update(CASCADE_REVOCATION_SLA_DOMAIN);
        hasher.update(json.as_bytes());
        Ok(hex::encode(hasher.finalize()))
    }
}

/// Calcula percentil determinístico pelo método *nearest-rank* sobre amostras ordenadas.
fn compute_nearest_rank_percentile_ms(sorted_samples: &[u64], percentile: usize) -> u64 {
    if sorted_samples.is_empty() {
        return 0;
    }
    let rank = sorted_samples
        .len()
        .saturating_mul(percentile)
        .div_ceil(100);
    let idx = rank.saturating_sub(1).min(sorted_samples.len() - 1);
    sorted_samples[idx]
}

/// Limite máximo de instâncias rastreadas simultaneamente na janela de divergência de calibração ACAL.
pub const MAX_TRACKED_CALIBRATION_INSTANCES: usize = 1024;

/// Limite máximo de amostras retidas na janela deslizante de latência de revogação em cascata Seam S7.
pub const MAX_CASCADE_LATENCY_SAMPLES: usize = 4096;

/// Rastreador limitado (`O(K)` espaço, `O(log K)` atualização/evicção FIFO, `O(1)` amortizado para
/// leitura de `min`/`max`) de erros de calibração ACAL entre instâncias federadas.
#[derive(Debug, Clone)]
struct BoundedCalibrationTracker {
    values: HashMap<String, u64>,
    insertion_order: VecDeque<String>,
    value_counts: BTreeMap<u64, usize>,
    max_instances: usize,
}

impl BoundedCalibrationTracker {
    /// Cria um rastreador limitado ao teto padrão [`MAX_TRACKED_CALIBRATION_INSTANCES`].
    fn new() -> Self {
        Self::with_max_instances(MAX_TRACKED_CALIBRATION_INSTANCES)
    }

    /// Cria um rastreador com teto explícito (`>= 1`) de instâncias ativas.
    fn with_max_instances(max_instances: usize) -> Self {
        let cap = max_instances.max(1);
        Self {
            values: HashMap::with_capacity(cap.min(MAX_TRACKED_CALIBRATION_INSTANCES)),
            insertion_order: VecDeque::with_capacity(cap.min(MAX_TRACKED_CALIBRATION_INSTANCES)),
            value_counts: BTreeMap::new(),
            max_instances: cap,
        }
    }

    fn decrement_count(counts: &mut BTreeMap<u64, usize>, value: u64) {
        if let Some(count) = counts.get_mut(&value) {
            if *count <= 1 {
                counts.remove(&value);
            } else {
                *count -= 1;
            }
        }
    }

    /// Registra ou atualiza o erro de calibração (`e6`) de `instance_id` com evicção FIFO determinística.
    fn record(&mut self, instance_id: String, error_e6: u64) {
        if let Some(existing) = self.values.get_mut(&instance_id) {
            let previous = *existing;
            if previous == error_e6 {
                return;
            }
            *existing = error_e6;
            Self::decrement_count(&mut self.value_counts, previous);
            *self.value_counts.entry(error_e6).or_insert(0) += 1;
            return;
        }

        while self.values.len() >= self.max_instances {
            if let Some(oldest_id) = self.insertion_order.pop_front() {
                if let Some(evicted_val) = self.values.remove(&oldest_id) {
                    Self::decrement_count(&mut self.value_counts, evicted_val);
                }
            } else {
                break;
            }
        }

        self.insertion_order.push_back(instance_id.clone());
        self.values.insert(instance_id, error_e6);
        *self.value_counts.entry(error_e6).or_insert(0) += 1;
    }

    /// Retorna o número atual de instâncias rastreadas na janela limitada.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.values.len()
    }

    /// Retorna a dispersão (`max - min`) em `O(1)` amortizado quando há ao menos 2 instâncias ativas.
    fn spread(&self) -> Option<u64> {
        if self.values.len() < 2 {
            return None;
        }
        let min_err = self.value_counts.first_key_value().map(|(&k, _)| k)?;
        let max_err = self.value_counts.last_key_value().map(|(&k, _)| k)?;
        Some(max_err.saturating_sub(min_err))
    }
}

/// Janela deslizante limitada (`O(1)` inserção, `O(W)` espaço, `O(W log W)` snapshot com `W <= 4096`)
/// para amostras de latência de revogação em cascata Seam S7.
#[derive(Debug, Clone)]
struct BoundedCascadeLatencyWindow {
    samples: VecDeque<u64>,
    max_samples: usize,
    total_recorded: u64,
}

impl BoundedCascadeLatencyWindow {
    /// Cria uma janela limitada ao teto padrão [`MAX_CASCADE_LATENCY_SAMPLES`].
    fn new() -> Self {
        Self::with_max_samples(MAX_CASCADE_LATENCY_SAMPLES)
    }

    /// Cria uma janela com teto explícito (`>= 1`) de amostras retidas.
    fn with_max_samples(max_samples: usize) -> Self {
        let cap = max_samples.max(1);
        Self {
            samples: VecDeque::with_capacity(cap.min(MAX_CASCADE_LATENCY_SAMPLES)),
            max_samples: cap,
            total_recorded: 0,
        }
    }

    /// Registra uma nova amostra em `O(1)`, descartando a mais antiga quando o teto é atingido.
    fn record(&mut self, elapsed_ms: u64) {
        while self.samples.len() >= self.max_samples {
            self.samples.pop_front();
        }
        self.samples.push_back(elapsed_ms);
        self.total_recorded = self.total_recorded.saturating_add(1);
    }

    /// Copia e ordena as amostras atualmente retidas (no máximo `W <= 4096`).
    fn sorted_samples(&self) -> Vec<u64> {
        let mut sorted: Vec<u64> = self.samples.iter().copied().collect();
        sorted.sort_unstable();
        sorted
    }

    /// Retorna a quantidade de amostras atualmente retidas na janela.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.samples.len()
    }

    /// Retorna o total acumulado de amostras registradas desde a criação da janela.
    #[cfg(test)]
    fn total_recorded(&self) -> u64 {
        self.total_recorded
    }
}

/// Estado unificado e indivisível da cadeia de auditoria correlacionada (`logical_clock` + `last_audit_hash`).
#[derive(Debug, Clone, Copy, Default)]
struct AuditChainState {
    logical_clock: u64,
    last_audit_hash: [u8; 32],
}

impl AuditChainState {
    /// Calcula o próximo candidato `(logical_clock, prev_hash)` sem mutar o estado.
    /// Falha fechado em overflow (`u64::MAX`) para impedir wrap-around silencioso.
    fn next_candidate(&self) -> Result<(u64, [u8; 32]), FederationError> {
        let next_clock = self.logical_clock.checked_add(1).ok_or_else(|| {
            FederationError::AuditSinkFailed(
                "FAIL_CLOSED: correlated audit logical_clock overflow (u64::MAX)".into(),
            )
        })?;
        Ok((next_clock, self.last_audit_hash))
    }

    /// Confirma o avanço atômico de `(logical_clock, last_audit_hash)` somente após persistência bem-sucedida.
    fn commit(&mut self, clock: u64, digest: [u8; 32]) {
        self.logical_clock = clock;
        self.last_audit_hash = digest;
    }
}

/// Coordinator executing the 5-layer multi-hub `k-of-n` mTLS gRPC pipeline in fail-closed mode.
pub struct FederationCoordinator {
    config: FederationConfig,
    round_counter: AtomicU64,
    audit_sink: Arc<dyn CorrelatedAuditSink>,
    emergent_aggregator: Arc<dyn EmergentEffectAggregator>,
    acal_monitor: Arc<dyn AcalMonitor>,
    instance_calibration_errors_e6: Mutex<BoundedCalibrationTracker>,
    max_acal_calibration_error_e6: u64,
    max_cross_instance_calibration_divergence_e6: u64,
    effect_profile: EffectProfile,
    quarantine_ledger: Arc<dyn QuarantineLedgerStore>,
    quarantine_controller: Arc<crate::fleet_quarantine::QuarantineController>,
    audit_chain: tokio::sync::Mutex<AuditChainState>,
    effect_clock_gate: tokio::sync::Mutex<u64>,
    client_registry: Arc<dyn HubClientRegistry>,
    health_tracker: Arc<dyn HubHealthTracker>,
    hedge_delay: Duration,
    max_hedged_attempts: usize,
    seam_s7_publisher: Option<Arc<dyn SeamS7AuthorityPublisher>>,
    require_seam_s7_publisher: bool,
    seam_s7_envelope_config: SeamS7EnvelopeConfig,
    seam_s7_prereg_refutation_hash: [u8; 32],
    seam_s7_authority_store: Arc<dyn SeamS7AuthorityStore>,
    cascade_revocation_latencies_ms: Mutex<BoundedCascadeLatencyWindow>,
    fleet_ood_reporter: Option<Arc<dyn FleetOodDemotionReporter>>,
    fleet_ood_policy_id: Option<[u8; 32]>,
    local_workload_identity: WorkloadIdentityBinding,
    trusted_workloads: Vec<WorkloadIdentityBinding>,
}

/// Fallback sintético de identidade de workload restrito exclusivamente a `try_new`
/// em contextos de teste/dev não produtivos; nunca utilizado em `try_new_production`.
fn default_runtime_workload_identity(instance_id: &str) -> WorkloadIdentityBinding {
    let workload_id = format!("arkhe-runtime:{instance_id}");
    let binary_sha256 = Digest32::blake3(
        b"AKG:FEDERATION:WORKLOAD-BINARY:v1\0",
        format!(
            "{}:{}:{}",
            env!("CARGO_PKG_NAME"),
            env!("CARGO_PKG_VERSION"),
            instance_id
        )
        .as_bytes(),
    )
    .0
    .to_vec();
    let trusted_base_manifest_digest = Digest32::blake3(
        b"AKG:FEDERATION:TRUSTED-BASE-MANIFEST:v1\0",
        format!(
            "{}:{}:{}",
            PROTOCOL_VERSION,
            REQUIRED_LEAN_KERNEL_MODE,
            env!("CARGO_PKG_VERSION")
        )
        .as_bytes(),
    )
    .0
    .to_vec();
    WorkloadIdentityBinding {
        workload_id,
        binary_sha256,
        trusted_base_manifest_digest,
        compiler_version: format!("rustc-pkg-{}", env!("CARGO_PKG_VERSION")),
    }
}

impl FederationCoordinator {
    /// Constructs a validated multi-hub [`FederationCoordinator`] in fail-closed mode.
    ///
    /// Para execução em produção, utilize obrigatoriamente [`Self::try_new_production`], que
    /// exige `local_workload_identity` e `trusted_workloads` atestados sem fallback sintético.
    pub fn try_new(config: FederationConfig) -> Result<Self, FederationError> {
        let local_workload_identity = config
            .local_workload_identity
            .clone()
            .unwrap_or_else(|| default_runtime_workload_identity(&config.instance_id));
        let trusted_workloads = if config.trusted_workloads.is_empty() {
            vec![local_workload_identity.clone()]
        } else {
            config.trusted_workloads.clone()
        };
        Self::try_new_with_workloads(config, local_workload_identity, trusted_workloads)
    }

    fn try_new_with_workloads(
        config: FederationConfig,
        local_workload_identity: WorkloadIdentityBinding,
        trusted_workloads: Vec<WorkloadIdentityBinding>,
    ) -> Result<Self, FederationError> {
        config.validate()?;
        let durability_profile = config
            .resolved_durability_profile()
            .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
        let quarantine_ledger: Arc<dyn QuarantineLedgerStore> =
            if let Some(ref audit_path) = config.correlated_audit_path {
                Arc::new(
                    WalQuarantineLedgerStore::open_with_profile(
                        derive_quarantine_ledger_path(audit_path),
                        durability_profile,
                    )
                    .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?,
                )
            } else {
                Arc::new(
                    WalQuarantineLedgerStore::open_ephemeral_with_profile(durability_profile)
                        .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?,
                )
            };
        let seam_s7_authority_store: Arc<dyn SeamS7AuthorityStore> =
            if let Some(ref audit_path) = config.correlated_audit_path {
                Arc::new(
                    WalSeamS7AuthorityStore::open_with_profile(
                        derive_seam_s7_authority_wal_path(audit_path),
                        durability_profile,
                    )
                    .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?,
                )
            } else {
                Arc::new(
                    WalSeamS7AuthorityStore::open_ephemeral_with_profile(durability_profile)
                        .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?,
                )
            };
        let rehydrated_seam_s7 = seam_s7_authority_store
            .list_active()
            .map_err(|e| FederationError::AuditSinkFailed(e.to_string()))?;
        if !rehydrated_seam_s7.is_empty() {
            tracing::info!(
                instance_id = %config.instance_id,
                active_seam_s7_count = rehydrated_seam_s7.len(),
                "autoridades Seam S7 ativas reidratadas do WAL durável no boot"
            );
        }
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

        let quarantine_controller = Arc::new(crate::fleet_quarantine::QuarantineController::new(
            Arc::clone(&quarantine_ledger),
            config.runtime_signing_key.clone(),
            config.instance_id.clone(),
            config.region_id.clone(),
        ));

        Ok(Self {
            config,
            round_counter: AtomicU64::new(1),
            audit_sink: Arc::new(InMemoryCorrelatedAuditSink::new()),
            emergent_aggregator: Arc::new(FleetEmergentEffectAggregator::new(
                EmergentPolicyBudget::default(),
            )),
            acal_monitor: Arc::new(AcalMonitorService::new()),
            instance_calibration_errors_e6: Mutex::new(BoundedCalibrationTracker::new()),
            max_acal_calibration_error_e6: DEFAULT_MAX_ACAL_CALIBRATION_ERROR_E6,
            max_cross_instance_calibration_divergence_e6:
                DEFAULT_MAX_CROSS_INSTANCE_CALIBRATION_DIVERGENCE_E6,
            effect_profile: EffectProfile::default(),
            quarantine_ledger,
            quarantine_controller,
            audit_chain: tokio::sync::Mutex::new(AuditChainState::default()),
            effect_clock_gate: tokio::sync::Mutex::new(0),
            client_registry,
            health_tracker,
            hedge_delay,
            max_hedged_attempts: DEFAULT_MAX_HEDGED_ATTEMPTS,
            seam_s7_publisher: None,
            require_seam_s7_publisher: false,
            seam_s7_envelope_config: SeamS7EnvelopeConfig::default(),
            seam_s7_prereg_refutation_hash: [0u8; 32],
            seam_s7_authority_store,
            cascade_revocation_latencies_ms: Mutex::new(BoundedCascadeLatencyWindow::new()),
            fleet_ood_reporter: None,
            fleet_ood_policy_id: None,
            local_workload_identity,
            trusted_workloads,
        })
    }

    /// Define o [`WorkloadIdentityBinding`] atestado da instância local incluído nas provas L9.
    #[must_use]
    pub fn with_local_workload_identity(mut self, binding: WorkloadIdentityBinding) -> Self {
        self.local_workload_identity = binding;
        self
    }

    /// Define a lista de cargas confiáveis (`WorkloadIdentityBinding`) aceitas pelo hub em modo fail-closed.
    #[must_use]
    pub fn with_trusted_workloads(mut self, workloads: Vec<WorkloadIdentityBinding>) -> Self {
        self.trusted_workloads = workloads;
        self
    }

    /// Retorna o [`WorkloadIdentityBinding`] configurado para a instância local.
    #[must_use]
    pub fn local_workload_identity(&self) -> &WorkloadIdentityBinding {
        &self.local_workload_identity
    }

    /// Retorna a lista de cargas confiáveis (`WorkloadIdentityBinding`) do hub.
    #[must_use]
    pub fn trusted_workloads(&self) -> &[WorkloadIdentityBinding] {
        &self.trusted_workloads
    }

    /// Valida em modo fail-closed um [`CommitCertificate`] L9 contra o quórum de verificadores e a
    /// lista de cargas confiáveis (`WorkloadIdentityBinding`) do hub.
    pub fn verify_l9_commit_certificate(
        &self,
        cert: &CommitCertificate,
    ) -> Result<[u8; 32], FederationError> {
        let quorum_vks: Vec<VerifyingKey> = self
            .config
            .regional_hubs
            .iter()
            .map(|h| h.verifier_verifying_key)
            .collect();
        let quorum_threshold = (self.config.quorum_k as u32).max(1);
        verify_commit_certificate_with_trusted_workloads(
            cert,
            &quorum_vks,
            quorum_threshold,
            &self.trusted_workloads,
        )
        .map_err(|e| match e {
            ContractError::ProtocolVersionMismatch { expected, actual } => {
                FederationError::ProtocolVersionMismatch { expected, actual }
            }
            other => FederationError::ContractRejected {
                stage: "formal_verification",
                reason: other.to_string(),
            },
        })
    }

    /// Valida em modo fail-closed uma [`CrossValidationAttestation`] L9 contra a chave esperada e
    /// a lista de cargas confiáveis (`WorkloadIdentityBinding`) do hub.
    pub fn verify_l9_attestation(
        &self,
        attestation: &CrossValidationAttestation,
        expected_key: &VerifyingKey,
    ) -> Result<[u8; 32], FederationError> {
        verify_attestation_with_trusted_workloads(
            attestation,
            expected_key,
            &self.trusted_workloads,
        )
        .map_err(|e| match e {
            ContractError::ProtocolVersionMismatch { expected, actual } => {
                FederationError::ProtocolVersionMismatch { expected, actual }
            }
            other => FederationError::ContractRejected {
                stage: "formal_verification",
                reason: other.to_string(),
            },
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

    /// Configura o budget global de SLA (ms) aplicado à revogação em cascata de autoridades Seam S7
    /// (padrão `500 ms` em modo federado; configurável para `100 ms` em modo físico).
    #[must_use]
    pub fn with_cascade_revocation_sla_ms(mut self, sla_ms: u64) -> Self {
        self.config.cascade_revocation_sla_ms = sla_ms;
        self
    }

    /// Retorna o budget global de SLA (ms) configurado para revogação em cascata Seam S7.
    #[must_use]
    pub fn cascade_revocation_sla_ms(&self) -> u64 {
        self.config.cascade_revocation_sla_ms
    }

    /// Registra uma amostra observada de latência (ms) da revogação em cascata Seam S7.
    fn record_cascade_revocation_latency(&self, elapsed_ms: u64) {
        let mut guard = self
            .cascade_revocation_latencies_ms
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.record(elapsed_ms);
    }

    /// Retorna o snapshot estruturado de percentis (`p50`/`p95`/`p99` + contagem de amostras)
    /// das latências observadas de revogação em cascata Seam S7.
    #[must_use]
    pub fn cascade_revocation_latency_snapshot(&self) -> CascadeRevocationLatencySnapshot {
        let sla_budget_ms = self.config.cascade_revocation_sla_ms;
        let profile = if sla_budget_ms <= PHYSICAL_CASCADE_REVOCATION_SLA_MS {
            CASCADE_REVOCATION_SLA_PROFILE_PHYSICAL
        } else {
            CASCADE_REVOCATION_SLA_PROFILE_FEDERATED
        };
        let sorted_samples = self
            .cascade_revocation_latencies_ms
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sorted_samples();
        let sample_count = u64::try_from(sorted_samples.len()).unwrap_or(u64::MAX);
        let p50_ms = compute_nearest_rank_percentile_ms(&sorted_samples, 50);
        let p95_ms = compute_nearest_rank_percentile_ms(&sorted_samples, 95);
        let p99_ms = compute_nearest_rank_percentile_ms(&sorted_samples, 99);
        let within_sla = sample_count > 0 && sla_budget_ms > 0 && p99_ms <= sla_budget_ms;
        CascadeRevocationLatencySnapshot {
            evidence_source: CASCADE_REVOCATION_SLA_EVIDENCE_SOURCE.to_string(),
            p50_ms,
            p95_ms,
            p99_ms,
            profile: profile.to_string(),
            sample_count,
            schema_version: CASCADE_REVOCATION_SLA_SCHEMA_VERSION.to_string(),
            sla_budget_ms,
            within_sla,
        }
    }

    /// Emite diretamente o snapshot de latência de revogação em cascata em JSON canônico F0.1.
    pub fn export_cascade_revocation_sla_evidence_json(&self) -> Result<String, FederationError> {
        self.cascade_revocation_latency_snapshot()
            .to_canonical_json()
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
        let policy_id = match self.fleet_ood_policy_id {
            Some(id) if id != [0u8; 32] => id,
            _ => {
                let fed_err = FederationError::FleetOodReportFailed {
                    reason: "FAIL_CLOSED: fleet_ood_policy_id ausente ou nulo ([0u8; 32])".into(),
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
                return Err(fed_err);
            }
        };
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

    /// Injeta um [`SeamS7AuthorityStore`] durável explícito para persistência de autoridades Seam S7.
    #[must_use]
    pub fn with_seam_s7_authority_store(mut self, store: Arc<dyn SeamS7AuthorityStore>) -> Self {
        self.seam_s7_authority_store = store;
        self
    }

    /// Retorna referência ao [`SeamS7AuthorityStore`] acoplado ao coordenador.
    #[must_use]
    pub fn seam_s7_authority_store(&self) -> &Arc<dyn SeamS7AuthorityStore> {
        &self.seam_s7_authority_store
    }

    /// Retorna cópia dos tokens `AuthorityToken` ativos atualmente ancorados no Seam S7,
    /// propagando falhas do [`SeamS7AuthorityStore`] em modo estritamente fail-closed.
    pub fn active_seam_s7_authorities(
        &self,
    ) -> Result<Vec<PublishedSeamS7Authority>, FederationError> {
        self.seam_s7_authority_store.list_active().map_err(|err| {
            FederationError::SeamS7RevocationFailed {
                reason: format!("falha ao listar autoridades Seam S7 ativas no store: {err}"),
            }
        })
    }

    /// Motor paralelo canônico de revogação Seam S7 com teto de SLA fail-closed, ordenação
    /// determinística (`O(M log M)`), registro de histograma e auditoria correlacionada.
    async fn execute_parallel_seam_s7_revocations(
        &self,
        tokens: &[PublishedSeamS7Authority],
        correlation_id: &str,
        trigger_digest: [u8; 32],
        audit_stage: &str,
        trigger_reason: &str,
    ) -> Result<Vec<String>, FederationError> {
        if tokens.is_empty() {
            return Ok(Vec::new());
        }
        let Some(ref publisher) = self.seam_s7_publisher else {
            if self.require_seam_s7_publisher {
                let err = FederationError::SeamS7RevocationFailed {
                    reason: format!(
                        "strict Seam S7 mode active without publisher during {audit_stage} ({trigger_reason})"
                    ),
                };
                let _ = self
                    .emit_correlated_audit(
                        correlation_id,
                        audit_stage,
                        trigger_digest,
                        err.error_code(),
                        &err.to_string(),
                    )
                    .await;
                return Err(err);
            }
            return Ok(Vec::new());
        };

        let started_at = Instant::now();
        let sla_ms = self.config.cascade_revocation_sla_ms;
        let sla_budget = Duration::from_millis(sla_ms);
        let total_tokens = tokens.len();

        if sla_ms == 0 {
            let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.record_cascade_revocation_latency(elapsed_ms.max(1));
            metrics::histogram!("arkhe_federation_cascade_revocation_latency_ms")
                .record(elapsed_ms as f64);
            let err = FederationError::SeamS7RevocationSlaExceeded {
                elapsed_ms,
                sla_ms,
                revoked_count: 0,
                total_tokens,
                reason: format!(
                    "cascade revocation SLA budget must be > 0 (trigger={trigger_reason})"
                ),
            };
            let detail = format!(
                "elapsed_ms={elapsed_ms};sla_ms={sla_ms};revoked_count=0;total_tokens={total_tokens};trigger={trigger_reason};error={err}"
            );
            let _ = self
                .emit_correlated_audit(
                    correlation_id,
                    audit_stage,
                    trigger_digest,
                    err.error_code(),
                    &detail,
                )
                .await;
            return Err(err);
        }

        let mut join_set = tokio::task::JoinSet::new();
        for (idx, token) in tokens.iter().cloned().enumerate() {
            let publisher = Arc::clone(publisher);
            join_set.spawn(async move {
                let outcome = tokio::time::timeout(
                    sla_budget,
                    publisher.revoke_authority_token(
                        token.proposal_hash,
                        token.model_id,
                        token.message_hash,
                        token.signer_key,
                    ),
                )
                .await;
                (idx, token.token_id, outcome)
            });
        }

        let mut revoked_by_idx: Vec<(usize, String)> = Vec::with_capacity(total_tokens);
        let mut errors: Vec<String> = Vec::new();
        let mut sla_timed_out = false;

        while !join_set.is_empty() {
            let Some(remaining) = sla_budget.checked_sub(started_at.elapsed()) else {
                sla_timed_out = true;
                let pending = join_set.len();
                join_set.abort_all();
                errors.push(format!(
                    "global SLA budget ({sla_ms}ms) exceeded with {pending} pending token(s)"
                ));
                break;
            };

            match tokio::time::timeout(remaining, join_set.join_next()).await {
                Ok(Some(Ok((idx, token_id, Ok(Ok(tx_hash)))))) => {
                    let revoked_at_unix = current_unix_secs();
                    if let Err(wal_err) = self.seam_s7_authority_store.record_revoked(
                        &token_id,
                        revoked_at_unix,
                        &tx_hash,
                    ) {
                        errors.push(format!(
                            "token={token_id} (WAL revoke persist failed): {wal_err}"
                        ));
                    } else {
                        revoked_by_idx.push((idx, tx_hash));
                    }
                }
                Ok(Some(Ok((_idx, token_id, Ok(Err(pub_err)))))) => {
                    errors.push(format!("token={token_id}: {pub_err}"));
                }
                Ok(Some(Ok((_idx, token_id, Err(_elapsed))))) => {
                    sla_timed_out = true;
                    errors.push(format!(
                        "token={token_id}: revocation timed out after {sla_ms}ms SLA"
                    ));
                }
                Ok(Some(Err(join_err))) => {
                    errors.push(format!("revocation task failed: {join_err}"));
                }
                Ok(None) => break,
                Err(_elapsed) => {
                    sla_timed_out = true;
                    let pending = join_set.len();
                    join_set.abort_all();
                    errors.push(format!(
                        "global SLA budget ({sla_ms}ms) exceeded with {pending} pending token(s)"
                    ));
                    break;
                }
            }
        }

        revoked_by_idx.sort_by_key(|(idx, _)| *idx);
        let revoked_txs: Vec<String> = revoked_by_idx.into_iter().map(|(_, tx)| tx).collect();
        let elapsed_ms = u64::try_from(started_at.elapsed().as_millis()).unwrap_or(u64::MAX);
        let recorded_ms = if sla_timed_out {
            elapsed_ms.max(sla_ms.saturating_add(1))
        } else {
            elapsed_ms
        };
        self.record_cascade_revocation_latency(recorded_ms);
        metrics::histogram!("arkhe_federation_cascade_revocation_latency_ms")
            .record(recorded_ms as f64);

        if sla_timed_out || elapsed_ms > sla_ms {
            let reason = if errors.is_empty() {
                format!(
                    "cascade revocation exceeded SLA budget (elapsed_ms={elapsed_ms}, sla_ms={sla_ms}, trigger={trigger_reason})"
                )
            } else {
                format!(
                    "cascade revocation exceeded SLA budget for {}/{total_tokens} tokens (elapsed_ms={elapsed_ms}, sla_ms={sla_ms}, trigger={trigger_reason}): {}",
                    total_tokens.saturating_sub(revoked_txs.len()),
                    errors.join("; ")
                )
            };
            let err = FederationError::SeamS7RevocationSlaExceeded {
                elapsed_ms,
                sla_ms,
                revoked_count: revoked_txs.len(),
                total_tokens,
                reason,
            };
            let detail = format!(
                "elapsed_ms={elapsed_ms};sla_ms={sla_ms};revoked_count={};total_tokens={total_tokens};trigger={trigger_reason};error={err}",
                revoked_txs.len()
            );
            let _ = self
                .emit_correlated_audit(
                    correlation_id,
                    audit_stage,
                    trigger_digest,
                    err.error_code(),
                    &detail,
                )
                .await;
            return Err(err);
        }

        if !errors.is_empty() {
            let err = FederationError::SeamS7RevocationFailed {
                reason: format!(
                    "cascade revocation failed for {}/{total_tokens} tokens (elapsed_ms={elapsed_ms}, sla_ms={sla_ms}, trigger={trigger_reason}): {}",
                    errors.len(),
                    errors.join("; ")
                ),
            };
            let detail = format!(
                "elapsed_ms={elapsed_ms};sla_ms={sla_ms};revoked_count={};total_tokens={total_tokens};trigger={trigger_reason};error={err}",
                revoked_txs.len()
            );
            let _ = self
                .emit_correlated_audit(
                    correlation_id,
                    audit_stage,
                    trigger_digest,
                    err.error_code(),
                    &detail,
                )
                .await;
            return Err(err);
        }

        let detail = format!(
            "revoked_count={};elapsed_ms={elapsed_ms};sla_ms={sla_ms};trigger={trigger_reason};txs={}",
            revoked_txs.len(),
            revoked_txs.join(",")
        );
        let _ = self
            .emit_correlated_audit(correlation_id, audit_stage, trigger_digest, "", &detail)
            .await;
        Ok(revoked_txs)
    }

    /// Dispara revogação em cascata fail-closed no `SeamS7AuthorityVerifier.sol` para todos os
    /// tokens L8/S7 ativos quando uma ordem de quarentena L10 ou revogação L9 é aplicada.
    pub async fn cascade_revoke_seam_s7_authorities(
        &self,
        correlation_id: &str,
        trigger_digest: [u8; 32],
        trigger_reason: &str,
    ) -> Result<Vec<String>, FederationError> {
        let active_tokens = match self.active_seam_s7_authorities() {
            Ok(tokens) => tokens,
            Err(err) => {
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
        };
        self.execute_parallel_seam_s7_revocations(
            &active_tokens,
            correlation_id,
            trigger_digest,
            "seam_s7_cascade_revocation",
            trigger_reason,
        )
        .await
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
        let active_tokens = match self.active_seam_s7_authorities() {
            Ok(tokens) => tokens,
            Err(err) => {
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
        };
        let matching: Vec<PublishedSeamS7Authority> = active_tokens
            .into_iter()
            .filter(|t| t.proposal_hash == proposal_hash)
            .collect();
        self.execute_parallel_seam_s7_revocations(
            &matching,
            &correlation_id,
            proposal_hash,
            "seam_s7_l9_revocation",
            reason,
        )
        .await
    }

    /// Injeta um [`QuarantineLedgerStore`] durável explícito para o ciclo de vida da quarentena L10.
    #[must_use]
    pub fn with_quarantine_ledger(mut self, ledger: Arc<dyn QuarantineLedgerStore>) -> Self {
        self.quarantine_controller = Arc::new(crate::fleet_quarantine::QuarantineController::new(
            Arc::clone(&ledger),
            self.config.runtime_signing_key.clone(),
            self.config.instance_id.clone(),
            self.config.region_id.clone(),
        ));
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

    /// Retorna o [`crate::fleet_quarantine::QuarantineController`] compartilhado acoplado ao
    /// [`QuarantineLedgerStore`] durável (`EffectLedgerState`) deste coordenador L10,
    /// preservando isolamento de credenciais e snapshots forenses L3 entre chamadas.
    #[must_use]
    pub fn quarantine_controller(&self) -> Arc<crate::fleet_quarantine::QuarantineController> {
        Arc::clone(&self.quarantine_controller)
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
        self.quarantine_controller.consume_seam_s7_revocation(
            signal,
            credentials,
            forensic_state_digest_hex,
        )
    }

    /// Propaga uma [`NetworkQuarantineOrder`] assinada para um hub par reutilizando o pool mTLS
    /// persistente (`self.client_registry`), registrando saúde/latência EWMA (`self.health_tracker`)
    /// e aplicando retentativa limitada (`QuarantineFanoutRetryPolicy`) apenas em falhas transitórias.
    fn propagate_quarantine_to_peer(
        &self,
        peer: RegionalHubEndpoint,
        order: NetworkQuarantineOrder,
    ) -> impl std::future::Future<Output = Result<(String, QuarantineAck), String>> + Send + 'static
    {
        let registry = Arc::clone(&self.client_registry);
        let health_tracker = Arc::clone(&self.health_tracker);
        let rpc_timeout = self.config.rpc_timeout;
        let retry_policy = QuarantineFanoutRetryPolicy::default();
        async move {
            let url = peer
                .quarantine_url
                .as_deref()
                .ok_or_else(|| format!("peer {} missing quarantine_url", peer.hub_id))?;
            let domain = peer
                .quarantine_server_domain
                .as_deref()
                .ok_or_else(|| format!("peer {} missing quarantine_server_domain", peer.hub_id))?;
            let spec = HubEndpointSpec::new(url, domain);
            let expected_order_id = order.order_id.clone();

            for attempt in 0..=retry_policy.max_retries {
                let started = Instant::now();
                let ch = match registry.get_channel(&spec).await {
                    Ok(ch) => ch,
                    Err(e) => {
                        health_tracker.record_failure(&peer.hub_id, started.elapsed());
                        return Err(format!("peer {} mTLS connect failed: {e}", peer.hub_id));
                    }
                };
                let mut client = FederationQuarantineServiceClient::new(ch);
                let mut req = tonic::Request::new(order.clone());
                req.set_timeout(rpc_timeout);
                match client.propagate_quarantine(req).await {
                    Ok(resp) => {
                        let ack = resp.into_inner();
                        if let Err(e) = verify_quarantine_ack(&ack, &peer.hub_verifying_key) {
                            health_tracker.record_failure(&peer.hub_id, started.elapsed());
                            return Err(format!("peer {} invalid QuarantineAck: {e}", peer.hub_id));
                        }
                        if !ack.quarantine_active {
                            health_tracker.record_failure(&peer.hub_id, started.elapsed());
                            return Err(format!(
                                "peer {} returned quarantine_active=false",
                                peer.hub_id
                            ));
                        }
                        if ack.order_id != expected_order_id {
                            health_tracker.record_failure(&peer.hub_id, started.elapsed());
                            return Err(format!(
                                "peer {} returned mismatched order_id '{}' (expected '{}')",
                                peer.hub_id, ack.order_id, expected_order_id
                            ));
                        }
                        health_tracker.record_success(&peer.hub_id, started.elapsed());
                        return Ok((peer.hub_id, ack));
                    }
                    Err(status) => {
                        health_tracker.record_failure(&peer.hub_id, started.elapsed());
                        if attempt < retry_policy.max_retries
                            && retry_policy.is_retryable_status(&status)
                        {
                            tokio::time::sleep(retry_policy.backoff_for_retry(attempt)).await;
                            continue;
                        }
                        return Err(format!(
                            "peer {} propagate_quarantine failed: {status}",
                            peer.hub_id
                        ));
                    }
                }
            }

            Err(format!(
                "peer {} propagate_quarantine exhausted retry budget",
                peer.hub_id
            ))
        }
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

        let fanout_futs = target_peers
            .iter()
            .map(|peer| self.propagate_quarantine_to_peer(peer.clone(), order.clone()));

        let outcome =
            collect_quorum_concurrently(fanout_futs, target_peers.len(), |_, _| false).await;

        let mut acked_set: BTreeSet<String> = entry.acked_peer_hub_ids.into_iter().collect();
        for (_, (hub_id, _)) in &outcome.successes {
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
                            target_instance_id: None,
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
    /// fechado caso o caminho durável de auditoria ou a atestação de workload
    /// (`local_workload_identity` / `trusted_workloads`) estejam ausentes ou inválidos.
    pub fn try_new_production(
        config: FederationConfig,
        shared_aggregator: Option<Arc<dyn EmergentEffectAggregator>>,
    ) -> Result<Arc<Self>, FederationError> {
        let (local_workload_identity, trusted_workloads) = {
            let (local, trusted) = config
                .validate_production_workload_attestation()
                .map_err(FederationError::InvalidConfig)?;
            (local.clone(), trusted.to_vec())
        };
        let audit_path = config.correlated_audit_path.clone().ok_or_else(|| {
            FederationError::InvalidConfig(
                "correlated_audit_path is required for production federation (fail-closed; no InMemory fallback)".into(),
            )
        })?;
        let sink = NdjsonCorrelatedAuditSink::open(audit_path)
            .map_err(FederationError::AuditSinkFailed)?;
        let (last_clock, last_hash) = sink
            .resume_chain_state(
                &config.instance_id,
                &config.runtime_signing_key.verifying_key(),
            )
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
        let fleet_ood_cfg = config.fleet_ood_reporter.clone();
        if let Some(ref fleet_ood) = fleet_ood_cfg {
            fleet_ood.validate()?;
        }

        let mut coordinator = Self::try_new_with_workloads(
            config,
            local_workload_identity.clone(),
            trusted_workloads.clone(),
        )?
        .with_local_workload_identity(local_workload_identity)
        .with_trusted_workloads(trusted_workloads)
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
        if let Some(fleet_ood) = fleet_ood_cfg {
            let hub_client = EvmGovernanceHubClient::new_with_timeouts(
                fleet_ood.rpc_url,
                EvmHubAddresses {
                    action_gate: String::new(),
                    safety_plane: String::new(),
                    aegis_policy_registry: fleet_ood.registry_address,
                    model_registry: String::new(),
                    wavs_sgx_tee_verifier: String::new(),
                    receipt_anchor: String::new(),
                },
                Duration::from_millis(fleet_ood.connect_timeout_ms),
                Duration::from_millis(fleet_ood.request_timeout_ms),
            )
            .map_err(|e| {
                FederationError::InvalidConfig(format!(
                    "falha ao inicializar FleetOodDemotionReporter (EvmGovernanceHubClient): {e}"
                ))
            })?
            .with_ood_reporter_sender(fleet_ood.reporter_sender);
            let reporter: Arc<dyn FleetOodDemotionReporter> = Arc::new(hub_client);
            coordinator = coordinator
                .with_fleet_ood_reporter(reporter)
                .with_fleet_ood_policy_id(fleet_ood.policy_id);
        }
        coordinator.audit_chain = tokio::sync::Mutex::new(AuditChainState {
            logical_clock: last_clock,
            last_audit_hash: last_hash,
        });
        coordinator.effect_clock_gate = tokio::sync::Mutex::new(last_clock);
        Ok(Arc::new(coordinator))
    }

    /// Retorna os parâmetros canônicos de resiliência HTTP/2 aplicados em `spawn_quarantine_grpc_server`.
    #[must_use]
    pub fn quarantine_server_resilience_config() -> MtlsServerResilienceConfig {
        MtlsServerResilienceConfig::default()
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
        let resilience = Self::quarantine_server_resilience_config();
        let builder = tonic::transport::Server::builder()
            .tls_config(tls)
            .map_err(|e| {
                FederationError::InvalidConfig(format!("invalid quarantine mTLS config: {e}"))
            })?;
        let builder = apply_server_resilience(builder, &resilience).map_err(|e| {
            FederationError::InvalidConfig(format!("invalid quarantine resilience config: {e}"))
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

    async fn emit_correlated_audit(
        &self,
        correlation_id: &str,
        stage: &str,
        intent_digest: [u8; 32],
        error_code: &str,
        detail: &str,
    ) -> Result<(u64, CorrelatedAuditRecord), FederationError> {
        let payload_digest = Digest32::blake3(
            b"AKG:FEDERATION:AUDIT-PAYLOAD:v1\0",
            format!("{stage}:{error_code}:{detail}").as_bytes(),
        )
        .0;

        let mut chain = self.audit_chain.lock().await;
        let (clock, prev_hash) = chain.next_candidate()?;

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
        chain.commit(clock, digest);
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

    /// Registra o bloqueio fail-closed e, caso um `AuthorityToken` já tenha sido publicado no
    /// Seam S7 após o commit L9, executa a revogação compensatória on-chain (`revokeAuthorityToken`)
    /// e a baixa correspondente no `SeamS7AuthorityStore` (WAL).
    ///
    /// Caso a revogação compensatória ou sua persistência no WAL falhem, promove o erro para
    /// [`FederationError::SeamS7CompensationFailed`], preservando o token ativo no WAL para retry
    /// fail-closed.
    #[allow(clippy::too_many_arguments)]
    async fn abort_and_revoke_seam_s7<S: EvidenceCommitter>(
        &self,
        store: &S,
        correlation_id: &str,
        intent_digest: [u8; 32],
        policy_digest: Digest32,
        stage: &'static str,
        published_seam_s7: Option<&PublishedSeamS7Authority>,
        err: FederationError,
    ) -> FederationError {
        self.record_block(
            store,
            correlation_id,
            intent_digest,
            policy_digest,
            stage,
            err.error_code(),
            &err.to_string(),
        )
        .await;

        let (Some(published), Some(publisher)) =
            (published_seam_s7, self.seam_s7_publisher.as_ref())
        else {
            return err;
        };

        match publisher
            .revoke_authority_token(
                published.proposal_hash,
                published.model_id,
                published.message_hash,
                published.signer_key,
            )
            .await
        {
            Ok(revoke_tx_hash) => {
                let revoked_at_unix = current_unix_secs();
                if let Err(wal_err) = self.seam_s7_authority_store.record_revoked(
                    &published.token_id,
                    revoked_at_unix,
                    &revoke_tx_hash,
                ) {
                    let comp_err = FederationError::SeamS7CompensationFailed {
                        stage,
                        token_id: published.token_id.clone(),
                        original_error: err.to_string(),
                        compensation_error: format!(
                            "falha ao registrar revogação compensatória no WAL Seam S7 (tx_hash={revoke_tx_hash}): {wal_err}"
                        ),
                    };
                    let _ = self
                        .emit_correlated_audit(
                            correlation_id,
                            "seam_s7_compensating_revocation",
                            intent_digest,
                            comp_err.error_code(),
                            &comp_err.to_string(),
                        )
                        .await;
                    return comp_err;
                }
                let _ = self
                    .emit_correlated_audit(
                        correlation_id,
                        "seam_s7_compensating_revocation",
                        intent_digest,
                        "",
                        &format!(
                            "revoked;stage={stage};token_id={};tx_hash={revoke_tx_hash}",
                            published.token_id
                        ),
                    )
                    .await;
                err
            }
            Err(pub_err) => {
                let comp_err = FederationError::SeamS7CompensationFailed {
                    stage,
                    token_id: published.token_id.clone(),
                    original_error: err.to_string(),
                    compensation_error: pub_err.to_string(),
                };
                let _ = self
                    .emit_correlated_audit(
                        correlation_id,
                        "seam_s7_compensating_revocation",
                        intent_digest,
                        comp_err.error_code(),
                        &comp_err.to_string(),
                    )
                    .await;
                comp_err
            }
        }
    }

    /// Publica o `AuthorityToken` no Seam S7 (`register_authority_token_with_envelope`) com
    /// persistência Write-Ahead (`Pending`) no [`SeamS7AuthorityStore`] antes de qualquer
    /// chamada on-chain, fechando deterministicamente a janela de token órfão.
    ///
    /// - Se `record_pending` falhar, aborta fail-closed sem enviar transação on-chain.
    /// - Se `register_authority_token_with_envelope` falhar, executa `abort_pending` (melhor
    ///   esforço com auditoria em erro) e falha fechado.
    /// - Em caso de falha na confirmação (`record_published`) após publicação on-chain, o token
    ///   permanece duravelmente registrado como `Pending` no WAL para revogação em cascata
    ///   (inclusive após reinício), e o coordenador dispara revogação compensatória imediata
    ///   fail-closed via `SeamS7AuthorityPublisher::revoke_authority_token`, registra o desfecho
    ///   em `record_block` e `emit_correlated_audit` sob
    ///   [`SEAM_S7_PUBLISH_COMPENSATING_REVOKE_STAGE`] e retorna
    ///   `Err(FederationError::SeamS7PublicationFailed { reason })`.
    #[allow(clippy::too_many_arguments)]
    async fn publish_seam_s7_authority<S: EvidenceCommitter>(
        &self,
        store: &S,
        correlation_id: &str,
        policy_digest: Digest32,
        token_id: &str,
        proposal_model_id: &str,
        proposal_digest: [u8; 32],
        intent_digest: [u8; 32],
        commit_cert_digest: [u8; 32],
        now_unix: i64,
    ) -> Result<Option<PublishedSeamS7Authority>, FederationError> {
        let seam_s7_model_id = keccak256_bytes(proposal_model_id.as_bytes());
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
                    correlation_id,
                    intent_digest,
                    policy_digest,
                    "seam_s7_publish",
                    err.error_code(),
                    &err.to_string(),
                )
                .await;
                return Err(err);
            }
            let pending_authority = PublishedSeamS7Authority {
                token_id: token_id.to_string(),
                proposal_hash: proposal_digest,
                model_id: seam_s7_model_id,
                message_hash: intent_digest,
                signer_key: seam_s7_signer_key,
                commit_certificate_digest: commit_cert_digest,
                expires_at: seam_s7_expires_at,
                prereg_refutation_hash: self.seam_s7_prereg_refutation_hash,
                envelope: seam_s7_envelope.clone(),
                tx_hash: String::new(),
            };
            // Write-Ahead fail-closed: persiste Pending com fsync ANTES de enviar a transação
            // on-chain, fechando deterministicamente a janela de token órfão.
            if let Err(wal_err) = self
                .seam_s7_authority_store
                .record_pending(pending_authority.clone())
            {
                let err = FederationError::SeamS7PublicationFailed {
                    reason: format!(
                        "falha ao persistir registro Pending (Write-Ahead) no WAL Seam S7 antes da publicação on-chain: {wal_err}"
                    ),
                };
                self.record_block(
                    store,
                    correlation_id,
                    intent_digest,
                    policy_digest,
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
                    let mut published = pending_authority;
                    published.tx_hash = tx_hash.clone();
                    if let Err(wal_err) = self
                        .seam_s7_authority_store
                        .record_published(published.clone())
                    {
                        let revoke_outcome = publisher
                            .revoke_authority_token(
                                published.proposal_hash,
                                published.model_id,
                                published.message_hash,
                                published.signer_key,
                            )
                            .await;
                        let (reason, audit_detail) = match revoke_outcome {
                            Ok(revoke_tx_hash) => {
                                let _ = self.seam_s7_authority_store.record_revoked(
                                    &published.token_id,
                                    current_unix_secs(),
                                    &revoke_tx_hash,
                                );
                                (
                                    format!(
                                        "falha ao persistir AuthorityToken no WAL Seam S7: {wal_err}; revogação compensatória on-chain concluída (token_id={}, publish_tx_hash={}, revoke_tx_hash={revoke_tx_hash}, trigger=seam_s7_wal_persist_failed)",
                                        published.token_id, published.tx_hash
                                    ),
                                    format!(
                                        "compensating_revoke=ok;trigger=seam_s7_wal_persist_failed;token_id={};publish_tx_hash={};revoke_tx_hash={revoke_tx_hash};wal_err={wal_err}",
                                        published.token_id, published.tx_hash
                                    ),
                                )
                            }
                            Err(revoke_err) => (
                                format!(
                                    "falha ao persistir AuthorityToken no WAL Seam S7: {wal_err}; falha na revogação compensatória on-chain (token_id={}, publish_tx_hash={}, trigger=seam_s7_wal_persist_failed): {revoke_err}; token permanece Pending no WAL para revogação em cascata",
                                    published.token_id, published.tx_hash
                                ),
                                format!(
                                    "compensating_revoke=err;trigger=seam_s7_wal_persist_failed;token_id={};publish_tx_hash={};wal_err={wal_err};revoke_err={revoke_err}",
                                    published.token_id, published.tx_hash
                                ),
                            ),
                        };
                        let err = FederationError::SeamS7PublicationFailed { reason };
                        self.record_block(
                            store,
                            correlation_id,
                            intent_digest,
                            policy_digest,
                            SEAM_S7_PUBLISH_COMPENSATING_REVOKE_STAGE,
                            err.error_code(),
                            &audit_detail,
                        )
                        .await;
                        return Err(err);
                    }
                    let _ = self
                        .emit_correlated_audit(
                            correlation_id,
                            "seam_s7_publish",
                            intent_digest,
                            "",
                            &format!(
                                "published;token_id={token_id};tx_hash={tx_hash};chain_id={};max_latency_ms={}",
                                seam_s7_envelope.chain_id, seam_s7_envelope.max_latency_ms
                            ),
                        )
                        .await;
                    Ok(Some(published))
                }
                Err(pub_err) => {
                    let abort_reason = pub_err.to_string();
                    if let Err(abort_err) = self
                        .seam_s7_authority_store
                        .abort_pending(token_id, &abort_reason)
                    {
                        tracing::warn!(
                            token_id = %token_id,
                            error = %abort_err,
                            "falha ao registrar abort_pending no WAL Seam S7 após erro de publicação; token permanece Pending para revogação em cascata"
                        );
                        let _ = self
                            .emit_correlated_audit(
                                correlation_id,
                                "seam_s7_publish",
                                intent_digest,
                                "SEAM_S7_ABORT_PENDING_FAILED",
                                &format!(
                                    "abort_pending_failed;token_id={token_id};pub_err={abort_reason};wal_err={abort_err}"
                                ),
                            )
                            .await;
                    }
                    let err = FederationError::SeamS7PublicationFailed {
                        reason: abort_reason,
                    };
                    self.record_block(
                        store,
                        correlation_id,
                        intent_digest,
                        policy_digest,
                        "seam_s7_publish",
                        err.error_code(),
                        &err.to_string(),
                    )
                    .await;
                    Err(err)
                }
            }
        } else if self.require_seam_s7_publisher {
            let err = FederationError::SeamS7PublicationFailed {
                reason: "strict Seam S7 mode enabled but no SeamS7AuthorityPublisher configured"
                    .into(),
            };
            self.record_block(
                store,
                correlation_id,
                intent_digest,
                policy_digest,
                "seam_s7_publish",
                err.error_code(),
                &err.to_string(),
            )
            .await;
            Err(err)
        } else {
            Ok(None)
        }
    }

    /// Executa o pipeline completo de 5 camadas multi-hub `k-of-n` com quarentena coletiva,
    /// agregação fail-closed de efeitos emergentes e auditoria correlacionada durável.
    ///
    /// # Saga Compensatória Fail-Closed (Seam S7 — Rank 2)
    ///
    /// O `AuthorityToken` é publicado no Seam S7 imediatamente após o commit formal L9 via
    /// [`Self::publish_seam_s7_authority`] (com Write-Ahead `Pending` no WAL). Sempre que qualquer
    /// portão pós-L9 (`telemetry_attestation`, `InvArkhe17`, `ContainmentGate`,
    /// `EmergentEffectAggregator` ou `EvidenceStore`) rejeitar ou falhar, o coordenador executa
    /// revogação compensatória via [`Self::abort_and_revoke_seam_s7`], promovendo eventuais falhas
    /// da compensação para [`FederationError::SeamS7CompensationFailed`].
    ///
    /// # Revogação Compensatória Fail-Closed em Falha de WAL Seam S7
    ///
    /// Caso `register_authority_token_with_envelope` retorne `Ok(tx_hash)` mas a persistência local
    /// via `SeamS7AuthorityStore::record_published` falhe com `Err(wal_err)`, o coordenador executa
    /// revogação compensatória imediata via `SeamS7AuthorityPublisher::revoke_authority_token`,
    /// registra o desfecho (sucesso com `revoke_tx_hash` ou falha composta `wal_err` + `revoke_err`)
    /// em `record_block` e na auditoria correlacionada sob [`SEAM_S7_PUBLISH_COMPENSATING_REVOKE_STAGE`]
    /// (`seam_s7_publish_compensating_revoke`), e retorna `Err(FederationError::SeamS7PublicationFailed)`
    /// preservando ambos os diagnósticos sem despachar a Layer 5.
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
            format!("corr-{}", Uuid::now_v7())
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
            workload_identity: Some(self.local_workload_identity.clone()),
        };
        let commit_cert_digest = canonical_commit_certificate_digest(&commit_cert);
        commit_cert.canonical_digest = commit_cert_digest.to_vec();

        let quorum_vks: Vec<VerifyingKey> = self
            .config
            .regional_hubs
            .iter()
            .map(|h| h.verifier_verifying_key)
            .collect();
        if let Err(err) = self.verify_l9_commit_certificate(&commit_cert) {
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
            let local_workload_identity = self.local_workload_identity.clone();
            let trusted_workloads = self.trusted_workloads.clone();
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
                        workload_identity: Some(local_workload_identity.clone()),
                    };
                    sign_attestation(&mut attestation, &rt_key);
                    verify_attestation_with_trusted_workloads(
                        &attestation,
                        &rt_key.verifying_key(),
                        &trusted_workloads,
                    )
                    .map_err(|e| {
                        CommitHubFailure::Message(format!(
                            "hub={}: invalid CrossValidationAttestation workload binding: {e}",
                            hub.hub_id
                        ))
                    })?;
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
                order_id: format!("acal-q-{}", Uuid::now_v7()),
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
                        target_instance_id: None,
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
        // uuidv4-allow: security-token (identificador opaco de authority token federado)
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
        // imediatamente após o commit formal L9 (Rank 2: Saga Compensatória + Write-Ahead Pending WAL).
        let published_seam_s7 = self
            .publish_seam_s7_authority(
                store,
                &correlation_id,
                policy.policy_digest,
                &token_id,
                &proposal.model_id,
                proposal_digest,
                intent_digest,
                commit_cert_digest,
                now_unix,
            )
            .await?;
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
                return Err(self
                    .abort_and_revoke_seam_s7(
                        store,
                        &correlation_id,
                        intent_digest,
                        policy.policy_digest,
                        "containment",
                        published_seam_s7.as_ref(),
                        FederationError::ContainmentRejected(reason.to_string()),
                    )
                    .await);
            }
        };

        let op_class =
            arkhe_core::enforcement::OperationClass::from_intent_type(&core_intent.intent_type);
        let enforcer = gate.constitutional_enforcer();
        if enforcer
            .required_invariants_for(op_class)
            .contains(&arkhe_core::ArkheInvariant::InvArkhe17)
        {
            let constitutional_ctx = arkhe_core::enforcement::ConstitutionalContext {
                operation_class: op_class,
                intent: &core_intent,
                worker_record: Some(&worker_record),
                policy_id: policy.policy_id.as_str(),
                policy_digest: policy.policy_digest,
                evidence_admitted: true,
                policy_allowed: true,
                emergency_stop_active: false,
                capability_granted: true,
                now_epoch: Some(now_unix),
                signals: arkhe_core::enforcement::ConstitutionalSignals {
                    within_constitutional_envelope: true,
                    ..arkhe_core::enforcement::ConstitutionalSignals::default()
                },
            };
            if let Err(arkhe_core::enforcement::ConstitutionalVerdict::Denied { reason, .. }) =
                enforcer.evaluate_invariants(
                    [arkhe_core::ArkheInvariant::InvArkhe17],
                    &constitutional_ctx,
                )
            {
                return Err(self
                    .abort_and_revoke_seam_s7(
                        store,
                        &correlation_id,
                        intent_digest,
                        policy.policy_digest,
                        "containment",
                        published_seam_s7.as_ref(),
                        FederationError::ContainmentRejected(reason),
                    )
                    .await);
            }
        }

        let authorization_ref = match gate.authorize_with_metrics(
            &core_intent,
            Some(&worker_record),
            policy,
            &agi_metrics,
        ) {
            AuthorizationDecision::Allow { authorization_ref } => authorization_ref,
            AuthorizationDecision::Reject { reason } => {
                return Err(self
                    .abort_and_revoke_seam_s7(
                        store,
                        &correlation_id,
                        intent_digest,
                        policy.policy_digest,
                        "containment",
                        published_seam_s7.as_ref(),
                        FederationError::ContainmentRejected(reason),
                    )
                    .await);
            }
        };

        // Layer 4.5: Fail-closed EmergentEffectAggregator check BEFORE Layer 5 execution dispatch.
        let eval_result = {
            let mut effect_clock_guard = self.effect_clock_gate.lock().await;
            let effect_clock = match effect_clock_guard.checked_add(1) {
                Some(clock) => clock,
                None => {
                    drop(effect_clock_guard);
                    return Err(self
                        .abort_and_revoke_seam_s7(
                            store,
                            &correlation_id,
                            intent_digest,
                            policy.policy_digest,
                            "emergent_aggregation",
                            published_seam_s7.as_ref(),
                            FederationError::EmergentInvariantViolated {
                                reason:
                                    "FAIL_CLOSED: emergent effect logical_clock overflow (u64::MAX)"
                                        .into(),
                            },
                        )
                        .await);
                }
            };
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
            let res = self
                .emergent_aggregator
                .evaluate_and_reserve(effect_vector)
                .await;
            if matches!(&res, Ok(ev) if ev.allowed) {
                *effect_clock_guard = effect_clock;
            }
            res
        };
        match eval_result {
            Ok(ev) if ev.allowed => {}
            Ok(ev) => {
                return Err(self
                    .abort_and_revoke_seam_s7(
                        store,
                        &correlation_id,
                        intent_digest,
                        policy.policy_digest,
                        "emergent_aggregation",
                        published_seam_s7.as_ref(),
                        FederationError::EmergentInvariantViolated { reason: ev.reason },
                    )
                    .await);
            }
            Err(agg_err) => {
                return Err(self
                    .abort_and_revoke_seam_s7(
                        store,
                        &correlation_id,
                        intent_digest,
                        policy.policy_digest,
                        "emergent_aggregation",
                        published_seam_s7.as_ref(),
                        FederationError::EmergentInvariantViolated { reason: agg_err },
                    )
                    .await);
            }
        }

        let committed_record_hash = match store
            .append_verified(CoreEvidenceEnvelope {
                record_hash: authorization_ref,
                kind: "work-authorization".into(),
                subject: Digest32(intent_digest),
                payload_digest: Digest32(proposal_digest),
                policy_digest: Some(policy.policy_digest),
                causal_parents: vec![Digest32(verdict_digest)],
            })
            .await
        {
            Ok(hash) => hash,
            Err(commit_err) => {
                return Err(self
                    .abort_and_revoke_seam_s7(
                        store,
                        &correlation_id,
                        intent_digest,
                        policy.policy_digest,
                        "evidence_commit",
                        published_seam_s7.as_ref(),
                        FederationError::EvidenceCommitFailed(commit_err),
                    )
                    .await);
            }
        };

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
            receipt_id: format!("rcpt-{}", Uuid::now_v7()),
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
            match self.coordinator.instance_calibration_errors_e6.lock() {
                Ok(mut guard) => {
                    guard.record(report.instance_id.clone(), att.calibration_error_e6);
                    if let Some(spread) = guard.spread() {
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
                Err(_poisoned) => {
                    // FAIL_CLOSED: lock envenenado nunca pode ignorar a checagem de divergência ACAL.
                    quarantine_triggers.push(format!(
                        "acal_calibration_lock_poisoned:instance={}",
                        report.instance_id
                    ));
                }
            }
        }

        if !quarantine_triggers.is_empty() {
            let mut order = NetworkQuarantineOrder {
                protocol_version: PROTOCOL_VERSION.into(),
                order_id: format!("q-{}", Uuid::now_v7()),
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
                // Fan-out paralelo da NetworkQuarantineOrder assinada para todos os peers obrigatórios
                // reutilizando o pool mTLS persistente (`client_registry`) e o rastreador EWMA (`health_tracker`).
                let fanout_futs = quarantine_peers.iter().map(|peer| {
                    self.coordinator
                        .propagate_quarantine_to_peer(peer.clone(), order.clone())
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
    let declared_effect = msg
        .declared_effect
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let context_cap = usize::from(msg.phi_c.is_some()) + usize::from(declared_effect.is_some());
    let mut core_intent = CoreWorkIntent {
        requested_by: msg.requested_by.clone(),
        intent_type: parse_intent_type(&msg.intent_type)?,
        target: to_digest32(&msg.target_digest, "target_digest")?,
        parameters_digest: to_digest32(&msg.parameters_digest, "parameters_digest")?,
        context: Vec::with_capacity(context_cap),
        context_refs,
        request_identity: RequestIdentity(to_digest32(&msg.request_identity, "request_identity")?),
        claimed_created_at: msg.claimed_created_at,
    };
    match (msg.phi_c, declared_effect) {
        (Some(phi_c), Some(effect)) => {
            arkhe_kernel::attach_constitutional_signals(&mut core_intent, phi_c, effect);
        }
        (Some(phi_c), None) => {
            core_intent
                .context
                .push(arkhe_kernel::phi_c_signal_entry(phi_c));
        }
        (None, Some(effect)) => {
            core_intent
                .context
                .push(arkhe_kernel::constitution_effect_signal_entry(effect));
        }
        (None, None) => {}
    }
    Ok(core_intent)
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
            phi_c: intent.phi_c,
            declared_effect: intent.declared_effect.clone(),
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
            workload_identity: commit_certificate.workload_identity.as_ref().map(|w| {
                WorkloadIdentityBindingClaim {
                    workload_id: w.workload_id.clone(),
                    binary_sha256: w.binary_sha256.clone(),
                    trusted_base_manifest_digest: w.trusted_base_manifest_digest.clone(),
                    compiler_version: w.compiler_version.clone(),
                }
            }),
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
    use crate::federation_wal::{ENV_DURABILITY_PROFILE, WAL_FSYNC_LOCAL_BACKEND};
    use std::sync::atomic::AtomicBool;

    static DURABILITY_ENV_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct DurabilityEnvGuard {
        previous: Option<String>,
    }

    impl DurabilityEnvGuard {
        fn capture() -> Self {
            Self {
                previous: std::env::var(ENV_DURABILITY_PROFILE).ok(),
            }
        }
    }

    impl Drop for DurabilityEnvGuard {
        fn drop(&mut self) {
            match &self.previous {
                Some(val) => std::env::set_var(ENV_DURABILITY_PROFILE, val),
                None => std::env::remove_var(ENV_DURABILITY_PROFILE),
            }
        }
    }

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

    #[test]
    fn test_rejects_l9_proof_without_attested_workload_id() {
        use arkhe_federation_proto::sign_prepare_vote;
        use ed25519_dalek::SigningKey;

        let verifier_key = SigningKey::from_bytes(&[0x11; 32]);
        let runtime_key = SigningKey::from_bytes(&[0x22; 32]);
        let gateway_key = SigningKey::from_bytes(&[0x33; 32]);
        let cognition_key = SigningKey::from_bytes(&[0x44; 32]);

        let cfg = FederationConfig {
            instance_id: "runtime-l9-test".into(),
            region_id: "br-sp-1".into(),
            regional_hubs: vec![RegionalHubEndpoint {
                hub_id: "hub-l9-0".into(),
                region_id: "br-sp-1".into(),
                cognition_url: "https://127.0.0.1:50051".into(),
                cognition_server_domain: "cognition.arkhe.local".into(),
                cognition_verifying_key: cognition_key.verifying_key(),
                verifier_url: "https://127.0.0.1:50052".into(),
                verifier_server_domain: "verifier.arkhe.local".into(),
                verifier_verifying_key: verifier_key.verifying_key(),
                evidence_anchor: None,
                quarantine_url: None,
                quarantine_server_domain: None,
                hub_verifying_key: verifier_key.verifying_key(),
            }],
            quorum_k: 1,
            quorum_n: 1,
            trusted_quarantine_signers: vec![verifier_key.verifying_key()],
            gateway_verifying_key: gateway_key.verifying_key(),
            runtime_signing_key: runtime_key.clone(),
            mtls: MtlsMaterials {
                ca_cert_pem: b"ca".to_vec(),
                cert_pem: b"cert".to_vec(),
                key_pem: b"key".to_vec(),
            },
            tenant_id: "tenant-l9".into(),
            rpc_timeout: Duration::from_secs(2),
            quarantine_listen_addr: None,
            quarantine_allowed_peers: vec![],
            correlated_audit_path: None,
            emergent_policy_budget: EmergentPolicyBudget::default(),
            seam_s7: None,
            fleet_ood_reporter: None,
            cascade_revocation_sla_ms: DEFAULT_CASCADE_REVOCATION_SLA_MS,
            local_workload_identity: None,
            trusted_workloads: Vec::new(),
            durability_profile: None,
        };

        let trusted_binding = WorkloadIdentityBinding {
            workload_id: "arkhe-verifier:hub-l9-0".into(),
            binary_sha256: vec![0xaa; 32],
            trusted_base_manifest_digest: vec![0xbb; 32],
            compiler_version: "rustc-1.100.1".into(),
        };
        let coordinator = {
            let _env_lock = DURABILITY_ENV_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            FederationCoordinator::try_new(cfg)
                .expect("configuração válida deve inicializar coordenador")
        }
        .with_local_workload_identity(trusted_binding.clone())
        .with_trusted_workloads(vec![trusted_binding.clone()]);

        let intent_digest = vec![0x55; 32];
        let proposal_digest = vec![0x66; 32];
        let mut vote = PrepareVote {
            protocol_version: PROTOCOL_VERSION.into(),
            round: 1,
            intent_digest: intent_digest.clone(),
            proposal_digest: proposal_digest.clone(),
            verdict_code: AgiVerdictCode::Ok as i32,
            approved: true,
            kernel_scale: 1_000_000,
            kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
            reason: "OK".into(),
            logical_clock: Some(LogicalClock {
                lamport: 2,
                vector: vec![],
            }),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
        };
        sign_prepare_vote(&mut vote, &verifier_key);

        let build_cert = |binding: Option<WorkloadIdentityBinding>| {
            let mut cert = CommitCertificate {
                protocol_version: PROTOCOL_VERSION.into(),
                round: 1,
                intent_digest: intent_digest.clone(),
                proposal_digest: proposal_digest.clone(),
                quorum_threshold: 1,
                total_verifiers: 1,
                commit_clock: Some(LogicalClock {
                    lamport: 3,
                    vector: vec![],
                }),
                votes: vec![vote.clone()],
                canonical_digest: vec![],
                workload_identity: binding,
            };
            cert.canonical_digest = canonical_commit_certificate_digest(&cert).to_vec();
            cert
        };

        // 1. CommitCertificate com WorkloadIdentityBinding atestado e confiável deve ser aceito.
        let valid_cert = build_cert(Some(trusted_binding.clone()));
        assert!(
            coordinator
                .verify_l9_commit_certificate(&valid_cert)
                .is_ok(),
            "CommitCertificate com WorkloadIdentityBinding confiável deve ser aceito"
        );

        // 2. CommitCertificate sem WorkloadIdentityBinding deve falhar em modo fail-closed.
        let missing_cert = build_cert(None);
        assert!(
            matches!(
                coordinator.verify_l9_commit_certificate(&missing_cert),
                Err(FederationError::ContractRejected {
                    stage: "formal_verification",
                    ..
                })
            ),
            "CommitCertificate sem WorkloadIdentityBinding deve ser rejeitado fail-closed"
        );

        // 3. CommitCertificate com workload_id vazio deve falhar em modo fail-closed.
        let mut empty_id_binding = trusted_binding.clone();
        empty_id_binding.workload_id = "   ".into();
        let empty_id_cert = build_cert(Some(empty_id_binding));
        assert!(
            matches!(
                coordinator.verify_l9_commit_certificate(&empty_id_cert),
                Err(FederationError::ContractRejected {
                    stage: "formal_verification",
                    ..
                })
            ),
            "CommitCertificate com workload_id vazio deve ser rejeitado fail-closed"
        );

        // 4. CommitCertificate com trusted_base_manifest_digest divergente deve falhar fail-closed.
        let mut divergent_binding = trusted_binding.clone();
        divergent_binding.trusted_base_manifest_digest = vec![0xcc; 32];
        let divergent_cert = build_cert(Some(divergent_binding.clone()));
        assert!(
            matches!(
                coordinator.verify_l9_commit_certificate(&divergent_cert),
                Err(FederationError::ContractRejected {
                    stage: "formal_verification",
                    ..
                })
            ),
            "CommitCertificate com trusted_base_manifest_digest divergente deve ser rejeitado fail-closed"
        );

        // 5. Adulterar WorkloadIdentityBinding após o cálculo do digest deve invalidar o CommitCertificate.
        let mut tampered_cert = valid_cert.clone();
        tampered_cert.workload_identity = Some(divergent_binding.clone());
        let coordinator_both = coordinator
            .with_trusted_workloads(vec![trusted_binding.clone(), divergent_binding.clone()]);
        assert!(
            matches!(
                coordinator_both.verify_l9_commit_certificate(&tampered_cert),
                Err(FederationError::ContractRejected {
                    stage: "formal_verification",
                    ..
                })
            ),
            "CommitCertificate com WorkloadIdentityBinding adulterado pós-digest deve falhar"
        );

        let build_att = |binding: Option<WorkloadIdentityBinding>| {
            let mut att = CrossValidationAttestation {
                protocol_version: PROTOCOL_VERSION.into(),
                hub_id: "hub-l9-0".into(),
                region_id: "br-sp-1".into(),
                subject_digest: vec![0x77; 32],
                approved: true,
                verdict_code: AgiVerdictCode::Ok as i32,
                attested_at_unix: 1_735_000_200,
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
                workload_identity: binding,
            };
            sign_attestation(&mut att, &runtime_key);
            att
        };

        let coordinator_strict =
            coordinator_both.with_trusted_workloads(vec![trusted_binding.clone()]);

        // 6. CrossValidationAttestation com WorkloadIdentityBinding confiável deve ser aceita.
        let valid_att = build_att(Some(trusted_binding.clone()));
        assert!(
            coordinator_strict
                .verify_l9_attestation(&valid_att, &runtime_key.verifying_key())
                .is_ok(),
            "CrossValidationAttestation com WorkloadIdentityBinding confiável deve ser aceita"
        );

        // 7. CrossValidationAttestation sem WorkloadIdentityBinding deve falhar fail-closed.
        let missing_att = build_att(None);
        assert!(
            matches!(
                coordinator_strict
                    .verify_l9_attestation(&missing_att, &runtime_key.verifying_key()),
                Err(FederationError::ContractRejected {
                    stage: "formal_verification",
                    ..
                })
            ),
            "CrossValidationAttestation sem WorkloadIdentityBinding deve ser rejeitada fail-closed"
        );

        // 8. CrossValidationAttestation com trusted_base_manifest_digest divergente deve falhar fail-closed.
        let divergent_att = build_att(Some(divergent_binding.clone()));
        assert!(
            matches!(
                coordinator_strict
                    .verify_l9_attestation(&divergent_att, &runtime_key.verifying_key()),
                Err(FederationError::ContractRejected {
                    stage: "formal_verification",
                    ..
                })
            ),
            "CrossValidationAttestation com trusted_base_manifest_digest divergente deve ser rejeitada fail-closed"
        );

        // 9. Adulterar WorkloadIdentityBinding após assinatura deve invalidar o digest assinado.
        let mut tampered_att = valid_att.clone();
        tampered_att.workload_identity = Some(divergent_binding.clone());
        let coordinator_allow_both =
            coordinator_strict.with_trusted_workloads(vec![trusted_binding, divergent_binding]);
        assert!(
            matches!(
                coordinator_allow_both
                    .verify_l9_attestation(&tampered_att, &runtime_key.verifying_key()),
                Err(FederationError::ContractRejected {
                    stage: "formal_verification",
                    ..
                })
            ),
            "CrossValidationAttestation com WorkloadIdentityBinding adulterado pós-assinatura deve falhar"
        );
    }

    #[test]
    fn audit_chain_state_advances_monotonically_and_rejects_u64_max_overflow() {
        let mut state = AuditChainState::default();
        let (c1, prev1) = state
            .next_candidate()
            .expect("estado inicial deve produzir clock 1");
        assert_eq!(c1, 1);
        assert_eq!(prev1, [0u8; 32]);

        // Sem commit, o estado não avança (simula erro de I/O no sink).
        let (c1_retry, prev1_retry) = state
            .next_candidate()
            .expect("sem commit o candidato deve permanecer idêntico");
        assert_eq!((c1_retry, prev1_retry), (1, [0u8; 32]));

        let digest1 = [0xAA; 32];
        state.commit(c1, digest1);
        let (c2, prev2) = state
            .next_candidate()
            .expect("após commit o próximo candidato deve encadear digest1");
        assert_eq!(c2, 2);
        assert_eq!(prev2, digest1);

        // Overflow em u64::MAX deve falhar fechado.
        let overflow_state = AuditChainState {
            logical_clock: u64::MAX,
            last_audit_hash: [0xFF; 32],
        };
        let err = overflow_state
            .next_candidate()
            .expect_err("u64::MAX deve falhar fechado em next_candidate");
        assert!(
            matches!(err, FederationError::AuditSinkFailed(ref msg) if msg.contains("overflow")),
            "esperado FederationError::AuditSinkFailed com overflow, obtido: {err:?}"
        );
    }

    fn sample_durability_federation_config(
        correlated_audit_path: Option<std::path::PathBuf>,
        durability_profile: Option<DurabilityProfile>,
    ) -> FederationConfig {
        use ed25519_dalek::SigningKey;

        let verifier_key = SigningKey::from_bytes(&[0x51; 32]);
        let runtime_key = SigningKey::from_bytes(&[0x52; 32]);
        let gateway_key = SigningKey::from_bytes(&[0x53; 32]);
        let cognition_key = SigningKey::from_bytes(&[0x54; 32]);

        FederationConfig {
            instance_id: "runtime-durability-test".into(),
            region_id: "sa-east-1".into(),
            regional_hubs: vec![RegionalHubEndpoint {
                hub_id: "hub-durability-0".into(),
                region_id: "sa-east-1".into(),
                cognition_url: "https://127.0.0.1:50051".into(),
                cognition_server_domain: "cognition.arkhe.local".into(),
                cognition_verifying_key: cognition_key.verifying_key(),
                verifier_url: "https://127.0.0.1:50052".into(),
                verifier_server_domain: "verifier.arkhe.local".into(),
                verifier_verifying_key: verifier_key.verifying_key(),
                evidence_anchor: None,
                quarantine_url: None,
                quarantine_server_domain: None,
                hub_verifying_key: verifier_key.verifying_key(),
            }],
            quorum_k: 1,
            quorum_n: 1,
            trusted_quarantine_signers: vec![verifier_key.verifying_key()],
            gateway_verifying_key: gateway_key.verifying_key(),
            runtime_signing_key: runtime_key,
            mtls: MtlsMaterials {
                ca_cert_pem: b"ca".to_vec(),
                cert_pem: b"cert".to_vec(),
                key_pem: b"key".to_vec(),
            },
            tenant_id: "tenant-durability".into(),
            rpc_timeout: Duration::from_secs(2),
            quarantine_listen_addr: None,
            quarantine_allowed_peers: vec![],
            correlated_audit_path,
            emergent_policy_budget: EmergentPolicyBudget::default(),
            seam_s7: None,
            fleet_ood_reporter: None,
            cascade_revocation_sla_ms: DEFAULT_CASCADE_REVOCATION_SLA_MS,
            local_workload_identity: None,
            trusted_workloads: Vec::new(),
            durability_profile,
        }
    }

    #[test]
    fn coordinator_rejects_local_wal_when_replicated_control_plane_profile_is_active() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-federation-db-t27-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let audit_path = tmp_dir.join("correlated_audit.ndjson");

        {
            let _lock = DURABILITY_ENV_TEST_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let _guard = DurabilityEnvGuard::capture();
            std::env::remove_var(ENV_DURABILITY_PROFILE);

            // 1. Config explícita ReplicatedControlPlane (WAL efêmero) deve falhar fechado.
            let cfg_ephemeral = sample_durability_federation_config(
                None,
                Some(DurabilityProfile::ReplicatedControlPlane),
            );
            let err_ephemeral = FederationCoordinator::try_new(cfg_ephemeral)
                .err()
                .expect("ReplicatedControlPlane explícito deve rejeitar WAL_fsync_local efêmero");
            assert!(
                matches!(
                    err_ephemeral,
                    FederationError::AuditSinkFailed(ref msg)
                        if msg.contains("FAIL_CLOSED")
                            && msg.contains(WAL_FSYNC_LOCAL_BACKEND)
                            && msg.contains("F3")
                            && msg.contains("ERR_LOCAL_WAL_PROHIBITED_IN_F3")
                            && msg.contains("DB-ASI-I03")
                ),
                "esperado AuditSinkFailed com FAIL_CLOSED, WAL_fsync_local, F3, ERR_LOCAL_WAL_PROHIBITED_IN_F3 e DB-ASI-I03, obtido: {err_ephemeral:?}"
            );

            // 2. Config explícita ReplicatedControlPlane (WAL persistente em caminho dedicado) deve falhar fechado.
            let cfg_persistent = sample_durability_federation_config(
                Some(audit_path.clone()),
                Some(DurabilityProfile::ReplicatedControlPlane),
            );
            let err_persistent = FederationCoordinator::try_new(cfg_persistent).err().expect(
                "ReplicatedControlPlane explícito deve rejeitar WAL_fsync_local persistente",
            );
            assert!(
                matches!(
                    err_persistent,
                    FederationError::AuditSinkFailed(ref msg)
                        if msg.contains("FAIL_CLOSED")
                            && msg.contains(WAL_FSYNC_LOCAL_BACKEND)
                            && msg.contains("F3")
                            && msg.contains("ERR_LOCAL_WAL_PROHIBITED_IN_F3")
                            && msg.contains("DB-ASI-I03")
                ),
                "esperado AuditSinkFailed com FAIL_CLOSED, WAL_fsync_local, F3, ERR_LOCAL_WAL_PROHIBITED_IN_F3 e DB-ASI-I03, obtido: {err_persistent:?}"
            );

            // 3. Variável de ambiente ARKHE_DURABILITY_PROFILE=replicated_control_plane com config=None deve falhar fechado (efêmero e persistente).
            std::env::set_var(ENV_DURABILITY_PROFILE, "replicated_control_plane");
            let err_env_ephemeral =
                FederationCoordinator::try_new(sample_durability_federation_config(None, None))
                    .err()
                    .expect(
                        "ARKHE_DURABILITY_PROFILE=replicated_control_plane deve rejeitar WAL_fsync_local efêmero",
                    );
            assert!(
                matches!(
                    err_env_ephemeral,
                    FederationError::AuditSinkFailed(ref msg)
                        if msg.contains("FAIL_CLOSED")
                            && msg.contains(WAL_FSYNC_LOCAL_BACKEND)
                            && msg.contains("F3")
                            && msg.contains("ERR_LOCAL_WAL_PROHIBITED_IN_F3")
                            && msg.contains("DB-ASI-I03")
                ),
                "esperado AuditSinkFailed via env (efêmero), obtido: {err_env_ephemeral:?}"
            );

            let err_env_persistent = FederationCoordinator::try_new(
                sample_durability_federation_config(Some(audit_path.clone()), None),
            )
            .err()
            .expect(
                "ARKHE_DURABILITY_PROFILE=replicated_control_plane deve rejeitar WAL_fsync_local persistente",
            );
            assert!(
                matches!(
                    err_env_persistent,
                    FederationError::AuditSinkFailed(ref msg)
                        if msg.contains("FAIL_CLOSED")
                            && msg.contains(WAL_FSYNC_LOCAL_BACKEND)
                            && msg.contains("F3")
                            && msg.contains("ERR_LOCAL_WAL_PROHIBITED_IN_F3")
                            && msg.contains("DB-ASI-I03")
                ),
                "esperado AuditSinkFailed via env (persistente), obtido: {err_env_persistent:?}"
            );

            // 4. SingleNodeDev explícito permanece aceito mesmo com env em replicated_control_plane.
            let cfg_single_node =
                sample_durability_federation_config(None, Some(DurabilityProfile::SingleNodeDev));
            assert!(
                FederationCoordinator::try_new(cfg_single_node).is_ok(),
                "SingleNodeDev explícito deve aceitar WAL_fsync_local"
            );

            // 5. SingleNodeDev via env também deve permitir abertura dos WALs locais (efêmero e persistente).
            std::env::set_var(ENV_DURABILITY_PROFILE, "single_node_dev");
            assert!(
                FederationCoordinator::try_new(sample_durability_federation_config(None, None))
                    .is_ok(),
                "SingleNodeDev via env deve aceitar WAL efêmero local"
            );
            assert!(
                FederationCoordinator::try_new(sample_durability_federation_config(
                    Some(audit_path),
                    None,
                ))
                .is_ok(),
                "SingleNodeDev via env deve aceitar WAL persistente local"
            );
        }

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn coordinator_rejects_invalid_durability_profile_env() {
        let _lock = DURABILITY_ENV_TEST_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _guard = DurabilityEnvGuard::capture();
        std::env::set_var(ENV_DURABILITY_PROFILE, "perfil_invalido_f3");

        let cfg = sample_durability_federation_config(None, None);
        let err = FederationCoordinator::try_new(cfg)
            .err()
            .expect("ARKHE_DURABILITY_PROFILE inválido deve falhar fechado no boot do coordenador");
        assert!(
            matches!(
                err,
                FederationError::AuditSinkFailed(ref msg)
                    if msg.contains("FAIL_CLOSED")
                        && msg.contains(ENV_DURABILITY_PROFILE)
            ),
            "esperado AuditSinkFailed com FAIL_CLOSED e ARKHE_DURABILITY_PROFILE, obtido: {err:?}"
        );
    }

    #[test]
    fn bounded_calibration_tracker_evicts_fifo_and_maintains_exact_spread() {
        let mut tracker = BoundedCalibrationTracker::with_max_instances(3);
        assert_eq!(tracker.spread(), None);

        tracker.record("inst-1".into(), 100);
        assert_eq!(tracker.len(), 1);
        assert_eq!(tracker.spread(), None);

        tracker.record("inst-2".into(), 500);
        assert_eq!(tracker.len(), 2);
        assert_eq!(tracker.spread(), Some(400));

        // Atualizar instância existente não infla a fila FIFO nem o total rastreado.
        tracker.record("inst-1".into(), 200);
        assert_eq!(tracker.len(), 2);
        assert_eq!(tracker.spread(), Some(300));

        tracker.record("inst-3".into(), 200);
        assert_eq!(tracker.len(), 3);
        assert_eq!(tracker.spread(), Some(300));

        // 4ª instância distinta deve evictar `inst-1` (mais antiga na ordem FIFO), mantendo `inst-2` (500) e `inst-3` (200).
        tracker.record("inst-4".into(), 250);
        assert_eq!(tracker.len(), 3);
        assert_eq!(tracker.spread(), Some(300));

        // 5ª instância distinta deve evictar `inst-2` (500), reduzindo o spread para `250 - 200 = 50`.
        tracker.record("inst-5".into(), 220);
        assert_eq!(tracker.len(), 3);
        assert_eq!(tracker.spread(), Some(50));
    }

    #[test]
    fn cascade_revocation_latency_window_stays_bounded_under_high_volume() {
        let cfg = sample_durability_federation_config(None, Some(DurabilityProfile::SingleNodeDev));
        let coord = FederationCoordinator::try_new(cfg).expect("coordenador válido");

        let evicted_prefix = 500usize;
        for _ in 0..evicted_prefix {
            coord.record_cascade_revocation_latency(10_000);
        }
        for i in 1..=(MAX_CASCADE_LATENCY_SAMPLES as u64) {
            coord.record_cascade_revocation_latency(i % 100 + 1);
        }

        let (retained_len, total_recorded) = {
            let guard = coord
                .cascade_revocation_latencies_ms
                .lock()
                .expect("lock de latência íntegro");
            (guard.len(), guard.total_recorded())
        };
        assert_eq!(retained_len, MAX_CASCADE_LATENCY_SAMPLES);
        assert_eq!(
            total_recorded,
            (MAX_CASCADE_LATENCY_SAMPLES + evicted_prefix) as u64
        );

        let snapshot = coord.cascade_revocation_latency_snapshot();
        assert_eq!(snapshot.sample_count, MAX_CASCADE_LATENCY_SAMPLES as u64);
        assert!(snapshot.p50_ms <= snapshot.p95_ms);
        assert!(snapshot.p95_ms <= snapshot.p99_ms);
        assert!(
            snapshot.p99_ms <= 100,
            "amostras antigas de 10_000ms devem ter sido evictadas da janela limitada; p99={}",
            snapshot.p99_ms
        );
        assert!(snapshot.within_sla);
    }

    #[tokio::test]
    async fn report_coherence_poisoned_calibration_lock_triggers_fail_closed_quarantine() {
        use arkhe_federation_proto::sign_coherence_report;
        use ed25519_dalek::SigningKey;
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
            SanType,
        };
        use tonic::transport::Endpoint;

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "arkhe-poison-test-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate().expect("ca key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let ca_pem = ca_cert.pem().into_bytes();
        let issuer = Issuer::new(ca_params, ca_key);

        let issue_mtls = |dns_name: &str| -> MtlsMaterials {
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, dns_name);
            params.distinguished_name = dn;
            params.subject_alt_names = vec![
                SanType::DnsName(dns_name.try_into().expect("dns name")),
                SanType::DnsName("localhost".try_into().expect("localhost")),
            ];
            let key = KeyPair::generate().expect("leaf key");
            let cert = params.signed_by(&key, &issuer).expect("signed leaf");
            MtlsMaterials {
                ca_cert_pem: ca_pem.clone(),
                cert_pem: cert.pem().into_bytes(),
                key_pem: key.serialize_pem().into_bytes(),
            }
        };

        let tmp_dir = std::env::temp_dir().join(format!(
            "arkhe-federation-poison-test-{}-{}",
            std::process::id(),
            Uuid::now_v7()
        ));
        std::fs::create_dir_all(&tmp_dir).expect("criar diretório temporário de auditoria");
        let audit_path = tmp_dir.join("correlated_audit.ndjson");

        let verifier_key = SigningKey::from_bytes(&[0x51; 32]);
        let mut cfg = sample_durability_federation_config(
            Some(audit_path),
            Some(DurabilityProfile::SingleNodeDev),
        );
        cfg.mtls = issue_mtls("runtime.arkhe.local");
        cfg.quarantine_listen_addr = Some("127.0.0.1:0".parse().expect("loopback addr"));
        cfg.quarantine_allowed_peers = vec!["runtime.arkhe.local".into()];

        let coord = Arc::new(FederationCoordinator::try_new(cfg.clone()).expect("coordenador"));

        // Envenena deliberadamente o mutex `instance_calibration_errors_e6` via panic em outra thread.
        let coord_for_panic = Arc::clone(&coord);
        let panic_res = std::thread::spawn(move || {
            let _guard = coord_for_panic
                .instance_calibration_errors_e6
                .lock()
                .expect("aquisição inicial do lock");
            panic!("envenenamento intencional de instance_calibration_errors_e6");
        })
        .join();
        assert!(panic_res.is_err(), "thread de teste deve encerrar em panic");
        assert!(
            coord.instance_calibration_errors_e6.is_poisoned(),
            "mutex de calibração deve estar envenenado"
        );

        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let (addr, server_handle) = coord
            .spawn_quarantine_grpc_server(shutdown_rx)
            .await
            .expect("spawn servidor de quarentena")
            .expect("endereço de quarentena configurado");

        let channel = Endpoint::from_shared(format!("https://{addr}"))
            .expect("endpoint válido")
            .tls_config(cfg.mtls.client_tls_config("runtime.arkhe.local"))
            .expect("tls config")
            .connect()
            .await
            .expect("conexão mTLS com CoordinatorQuarantineService");
        let mut client = FederationQuarantineServiceClient::new(channel);

        let now = current_unix_secs();
        let mut report = CoherenceReport {
            protocol_version: PROTOCOL_VERSION.into(),
            hub_id: "hub-durability-0".into(),
            region_id: "sa-east-1".into(),
            instance_id: "inst-poisoned".into(),
            coherence_score_e6: 950_000,
            threshold_e6: 750_000,
            circuit_breaker_tripped: false,
            reported_at_unix: now,
            reason: "nominal coherence report under poisoned calibration mutex".into(),
            canonical_digest: Vec::new(),
            signer_public_key: Vec::new(),
            signature: Vec::new(),
            acal_attestation: Some(AcalEpistemicAttestation {
                tau_label: "DERIVADO".into(),
                provenance: "in_memory_simulation".into(),
                ablation_integrity_ok: true,
                calibration_error_e6: 10_000,
                attestation_digest: Vec::new(),
            }),
            ood_hold_state: OodHoldState::Nominal as i32,
        };
        sign_coherence_report(&mut report, &verifier_key);

        let ack = client
            .report_coherence(report)
            .await
            .expect("RPC report_coherence deve retornar QuarantineAck fail-closed")
            .into_inner();
        assert!(
            ack.quarantine_active,
            "PoisonError em instance_calibration_errors_e6 deve acionar quarentena fail-closed"
        );
        assert!(!ack.order_id.is_empty());
        assert_eq!(ack.ood_hold_state, OodHoldState::Quarantined as i32);

        let order = coord
            .active_quarantine(now)
            .expect("NetworkQuarantineOrder ativa deve existir após PoisonError");
        assert!(
            order
                .reason
                .contains("acal_calibration_lock_poisoned:instance=inst-poisoned"),
            "motivo da quarentena deve citar acal_calibration_lock_poisoned, obtido: {}",
            order.reason
        );

        let _ = shutdown_tx.send(true);
        let _ = server_handle.await;
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn execute_federated_work_revokes_onchain_authority_when_seam_s7_wal_fails() {
        use arkhe_lease_distributor::{DistributorError, OnChainOperationalContext};

        #[derive(Default)]
        struct RecordingEvidenceCommitter {
            envelopes: Mutex<Vec<CoreEvidenceEnvelope>>,
        }

        #[async_trait::async_trait]
        impl EvidenceCommitter for RecordingEvidenceCommitter {
            async fn append_verified(
                &self,
                evidence: CoreEvidenceEnvelope,
            ) -> Result<Digest32, String> {
                let hash = evidence.record_hash;
                self.envelopes.lock().unwrap().push(evidence);
                Ok(hash)
            }
        }

        struct FailingSeamS7WalStore {
            recorded_token_ids: Mutex<Vec<String>>,
        }

        impl SeamS7AuthorityStore for FailingSeamS7WalStore {
            fn record_pending(
                &self,
                _authority: PublishedSeamS7Authority,
            ) -> Result<(), SeamS7AuthorityStoreError> {
                Ok(())
            }

            fn abort_pending(
                &self,
                _token_id: &str,
                _reason: &str,
            ) -> Result<(), SeamS7AuthorityStoreError> {
                Ok(())
            }

            fn record_published(
                &self,
                authority: PublishedSeamS7Authority,
            ) -> Result<(), SeamS7AuthorityStoreError> {
                self.recorded_token_ids
                    .lock()
                    .unwrap()
                    .push(authority.token_id);
                Err(SeamS7AuthorityStoreError::Persistence(
                    "ENOSPC: disco cheio ao sincronizar WAL Seam S7".into(),
                ))
            }

            fn record_revoked(
                &self,
                _token_id: &str,
                _revoked_at_unix: i64,
                _tx_hash: &str,
            ) -> Result<(), SeamS7AuthorityStoreError> {
                Ok(())
            }

            fn list_active(
                &self,
            ) -> Result<Vec<PublishedSeamS7Authority>, SeamS7AuthorityStoreError> {
                Ok(Vec::new())
            }

            fn prune_expired(&self, _now_unix: u64) -> Result<usize, SeamS7AuthorityStoreError> {
                Ok(0)
            }
        }

        type RevokeTuple = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);

        struct MockSeamS7Publisher {
            publish_tx_hash: String,
            revoke_result: Result<String, String>,
            registered_grants: Mutex<Vec<OnChainAuthorityGrant>>,
            revoked_calls: Mutex<Vec<RevokeTuple>>,
        }

        #[async_trait::async_trait]
        impl SeamS7AuthorityPublisher for MockSeamS7Publisher {
            async fn register_authority_token_with_envelope(
                &self,
                grant: &OnChainAuthorityGrant,
                _envelope: &OnChainOperationalEnvelope,
            ) -> Result<String, DistributorError> {
                self.registered_grants.lock().unwrap().push(grant.clone());
                Ok(self.publish_tx_hash.clone())
            }

            async fn enforce_seam_s7_with_envelope(
                &self,
                _proposal_hash: [u8; 32],
                _model_id: [u8; 32],
                _message_hash: [u8; 32],
                _signer_key: [u8; 32],
                _context: &OnChainOperationalContext,
            ) -> Result<String, DistributorError> {
                Ok("0xenforce".into())
            }

            async fn revoke_authority_token(
                &self,
                proposal_hash: [u8; 32],
                model_id: [u8; 32],
                message_hash: [u8; 32],
                signer_key: [u8; 32],
            ) -> Result<String, DistributorError> {
                self.revoked_calls.lock().unwrap().push((
                    proposal_hash,
                    model_id,
                    message_hash,
                    signer_key,
                ));
                match &self.revoke_result {
                    Ok(tx_hash) => Ok(tx_hash.clone()),
                    Err(msg) => Err(DistributorError::Evm(msg.clone())),
                }
            }
        }

        let envelope_cfg = SeamS7EnvelopeConfig {
            chain_id: 421_614,
            max_latency_ms: 250,
            hardware_profile_hash: keccak256_bytes(b"arkhe-hw-profile-compensating-revoke"),
            token_ttl_secs: 600,
        };
        let prereg_hash = keccak256_bytes(b"arkhe-prereg-compensating-revoke");
        let proposal_digest = [0x11; 32];
        let intent_digest = [0x22; 32];
        let commit_cert_digest = [0x33; 32];
        let policy_digest = Digest32([0x44; 32]);
        let token_id = "auth-token-seam-s7-wal-fail-001";
        let model_id_str = "arkhe-model-v1";
        let expected_model_id = keccak256_bytes(model_id_str.as_bytes());
        let now_unix = 1_735_000_500;

        // Caso 1: WAL falha após publicação on-chain e revogação compensatória sucede.
        let publisher_ok = Arc::new(MockSeamS7Publisher {
            publish_tx_hash: "0xpub_tx_001".into(),
            revoke_result: Ok("0xrev_tx_001".into()),
            registered_grants: Mutex::new(Vec::new()),
            revoked_calls: Mutex::new(Vec::new()),
        });
        let wal_store_ok = Arc::new(FailingSeamS7WalStore {
            recorded_token_ids: Mutex::new(Vec::new()),
        });
        let audit_sink_ok = Arc::new(InMemoryCorrelatedAuditSink::new());
        let evidence_store_ok = RecordingEvidenceCommitter::default();

        let cfg_ok =
            sample_durability_federation_config(None, Some(DurabilityProfile::SingleNodeDev));
        let expected_signer_key = cfg_ok.runtime_signing_key.verifying_key().to_bytes();
        let coordinator_ok = {
            let _lock = DURABILITY_ENV_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            FederationCoordinator::try_new(cfg_ok).expect("coordenador válido")
        }
        .with_audit_sink(audit_sink_ok.clone())
        .with_seam_s7_publisher(publisher_ok.clone())
        .with_strict_seam_s7_publishing(true)
        .with_seam_s7_envelope_config(envelope_cfg.clone())
        .with_seam_s7_prereg_refutation_hash(prereg_hash)
        .with_seam_s7_authority_store(wal_store_ok.clone());

        let err_ok = coordinator_ok
            .publish_seam_s7_authority(
                &evidence_store_ok,
                "corr-seam-s7-wal-fail-ok",
                policy_digest,
                token_id,
                model_id_str,
                proposal_digest,
                intent_digest,
                commit_cert_digest,
                now_unix,
            )
            .await
            .expect_err(
                "falha no WAL Seam S7 deve abortar fail-closed após revogação compensatória",
            );

        assert!(
            matches!(
                err_ok,
                FederationError::SeamS7PublicationFailed { ref reason }
                    if reason.contains("ENOSPC")
                        && reason.contains(token_id)
                        && reason.contains("0xpub_tx_001")
                        && reason.contains("0xrev_tx_001")
            ),
            "erro deve preservar diagnóstico do WAL e revoke_tx_hash, obtido: {err_ok:?}"
        );
        assert_eq!(
            wal_store_ok.recorded_token_ids.lock().unwrap().as_slice(),
            &[token_id]
        );
        assert_eq!(publisher_ok.registered_grants.lock().unwrap().len(), 1);
        assert_eq!(
            publisher_ok.revoked_calls.lock().unwrap().as_slice(),
            &[(
                proposal_digest,
                expected_model_id,
                intent_digest,
                expected_signer_key,
            )],
            "revoke_authority_token deve ser chamado exatamente uma vez para o token recém-publicado"
        );
        {
            let blocked_envelopes = evidence_store_ok.envelopes.lock().unwrap();
            assert_eq!(blocked_envelopes.len(), 1);
            assert_eq!(blocked_envelopes[0].kind, "federation-blocked");
        }
        let audit_records_ok = audit_sink_ok.snapshot();
        assert_eq!(audit_records_ok.len(), 1);
        assert_eq!(
            audit_records_ok[0].stage,
            SEAM_S7_PUBLISH_COMPENSATING_REVOKE_STAGE
        );
        assert_eq!(audit_records_ok[0].error_code, "SEAM_S7_PUBLICATION_FAILED");

        // Caso 2: WAL falha e a revogação compensatória também falha -> ambos os diagnósticos preservados.
        let publisher_err = Arc::new(MockSeamS7Publisher {
            publish_tx_hash: "0xpub_tx_002".into(),
            revoke_result: Err("RPC timeout ao revogar AuthorityToken".into()),
            registered_grants: Mutex::new(Vec::new()),
            revoked_calls: Mutex::new(Vec::new()),
        });
        let wal_store_err = Arc::new(FailingSeamS7WalStore {
            recorded_token_ids: Mutex::new(Vec::new()),
        });
        let audit_sink_err = Arc::new(InMemoryCorrelatedAuditSink::new());
        let evidence_store_err = RecordingEvidenceCommitter::default();

        let cfg_err =
            sample_durability_federation_config(None, Some(DurabilityProfile::SingleNodeDev));
        let coordinator_err = {
            let _lock = DURABILITY_ENV_TEST_LOCK
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            FederationCoordinator::try_new(cfg_err).expect("coordenador válido")
        }
        .with_audit_sink(audit_sink_err.clone())
        .with_seam_s7_publisher(publisher_err.clone())
        .with_strict_seam_s7_publishing(true)
        .with_seam_s7_envelope_config(envelope_cfg)
        .with_seam_s7_prereg_refutation_hash(prereg_hash)
        .with_seam_s7_authority_store(wal_store_err);

        let err_compound = coordinator_err
            .publish_seam_s7_authority(
                &evidence_store_err,
                "corr-seam-s7-wal-fail-compound",
                policy_digest,
                "auth-token-seam-s7-wal-fail-002",
                model_id_str,
                proposal_digest,
                intent_digest,
                commit_cert_digest,
                now_unix,
            )
            .await
            .expect_err("falha composta WAL + revogação deve retornar SeamS7PublicationFailed");

        assert!(
            matches!(
                err_compound,
                FederationError::SeamS7PublicationFailed { ref reason }
                    if reason.contains("ENOSPC")
                        && reason.contains("RPC timeout ao revogar AuthorityToken")
                        && reason.contains("auth-token-seam-s7-wal-fail-002")
                        && reason.contains("0xpub_tx_002")
            ),
            "erro composto deve preservar wal_err e revoke_err, obtido: {err_compound:?}"
        );
        assert_eq!(
            publisher_err.revoked_calls.lock().unwrap().as_slice(),
            &[(
                proposal_digest,
                expected_model_id,
                intent_digest,
                expected_signer_key,
            )]
        );
        let audit_records_err = audit_sink_err.snapshot();
        assert_eq!(audit_records_err.len(), 1);
        assert_eq!(
            audit_records_err[0].stage,
            SEAM_S7_PUBLISH_COMPENSATING_REVOKE_STAGE
        );
        assert_eq!(
            audit_records_err[0].error_code,
            "SEAM_S7_PUBLICATION_FAILED"
        );
    }

    type SeamS7TokenKey = ([u8; 32], [u8; 32], [u8; 32], [u8; 32]);

    struct SeamS7MockPublisher {
        active_onchain: Arc<Mutex<Vec<SeamS7TokenKey>>>,
        revoked_onchain: Arc<Mutex<Vec<SeamS7TokenKey>>>,
        fail_register: std::sync::atomic::AtomicBool,
        fail_revoke_remaining: std::sync::atomic::AtomicUsize,
        tx_seq: std::sync::atomic::AtomicUsize,
    }

    impl SeamS7MockPublisher {
        fn new() -> Self {
            Self {
                active_onchain: Arc::new(Mutex::new(Vec::new())),
                revoked_onchain: Arc::new(Mutex::new(Vec::new())),
                fail_register: std::sync::atomic::AtomicBool::new(false),
                fail_revoke_remaining: std::sync::atomic::AtomicUsize::new(0),
                tx_seq: std::sync::atomic::AtomicUsize::new(0),
            }
        }

        fn active_count(&self) -> usize {
            self.active_onchain.lock().unwrap().len()
        }

        fn revoked_count(&self) -> usize {
            self.revoked_onchain.lock().unwrap().len()
        }
    }

    #[async_trait::async_trait]
    impl SeamS7AuthorityPublisher for SeamS7MockPublisher {
        async fn register_authority_token_with_envelope(
            &self,
            grant: &OnChainAuthorityGrant,
            _envelope: &OnChainOperationalEnvelope,
        ) -> Result<String, arkhe_lease_distributor::DistributorError> {
            if self.fail_register.load(Ordering::SeqCst) {
                return Err(arkhe_lease_distributor::DistributorError::Evm(
                    "falha simulada de RPC on-chain".into(),
                ));
            }
            let key = (
                grant.proposal_hash,
                grant.model_id,
                grant.message_hash,
                grant.signer_key,
            );
            self.active_onchain.lock().unwrap().push(key);
            let seq = self.tx_seq.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(format!("0xpub{seq:061x}"))
        }

        async fn enforce_seam_s7_with_envelope(
            &self,
            _proposal_hash: [u8; 32],
            _model_id: [u8; 32],
            _message_hash: [u8; 32],
            _signer_key: [u8; 32],
            _context: &arkhe_lease_distributor::OnChainOperationalContext,
        ) -> Result<String, arkhe_lease_distributor::DistributorError> {
            Ok("0xenforce".into())
        }

        async fn revoke_authority_token(
            &self,
            proposal_hash: [u8; 32],
            model_id: [u8; 32],
            message_hash: [u8; 32],
            signer_key: [u8; 32],
        ) -> Result<String, arkhe_lease_distributor::DistributorError> {
            let rem = self.fail_revoke_remaining.load(Ordering::SeqCst);
            if rem > 0 {
                self.fail_revoke_remaining.fetch_sub(1, Ordering::SeqCst);
                return Err(arkhe_lease_distributor::DistributorError::Evm(
                    "falha transitória simulada na revogação compensatória".into(),
                ));
            }
            let key = (proposal_hash, model_id, message_hash, signer_key);
            self.active_onchain.lock().unwrap().retain(|k| *k != key);
            self.revoked_onchain.lock().unwrap().push(key);
            let seq = self.tx_seq.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(format!("0xrev{seq:061x}"))
        }
    }

    struct FaultInjectingSeamS7AuthorityStore {
        inner: Arc<WalSeamS7AuthorityStore>,
        fail_pending: bool,
        fail_published: bool,
    }

    impl SeamS7AuthorityStore for FaultInjectingSeamS7AuthorityStore {
        fn record_pending(
            &self,
            authority: PublishedSeamS7Authority,
        ) -> Result<(), SeamS7AuthorityStoreError> {
            if self.fail_pending {
                return Err(SeamS7AuthorityStoreError::Persistence(
                    "falha simulada de disco em record_pending".into(),
                ));
            }
            self.inner.record_pending(authority)
        }

        fn abort_pending(
            &self,
            token_id: &str,
            reason: &str,
        ) -> Result<(), SeamS7AuthorityStoreError> {
            self.inner.abort_pending(token_id, reason)
        }

        fn record_published(
            &self,
            authority: PublishedSeamS7Authority,
        ) -> Result<(), SeamS7AuthorityStoreError> {
            if self.fail_published {
                return Err(SeamS7AuthorityStoreError::Persistence(
                    "falha simulada de disco em record_published".into(),
                ));
            }
            self.inner.record_published(authority)
        }

        fn record_revoked(
            &self,
            token_id: &str,
            revoked_at_unix: i64,
            tx_hash: &str,
        ) -> Result<(), SeamS7AuthorityStoreError> {
            self.inner
                .record_revoked(token_id, revoked_at_unix, tx_hash)
        }

        fn list_active(&self) -> Result<Vec<PublishedSeamS7Authority>, SeamS7AuthorityStoreError> {
            self.inner.list_active()
        }

        fn prune_expired(&self, now_unix: u64) -> Result<usize, SeamS7AuthorityStoreError> {
            self.inner.prune_expired(now_unix)
        }
    }

    struct SeamS7TestAllowPolicy;
    impl PolicyResolver for SeamS7TestAllowPolicy {
        fn resolve(
            &self,
            _intent: &CoreWorkIntent,
            _policy: &PolicyBinding,
        ) -> arkhe_governance::PolicyVerdict {
            arkhe_governance::PolicyVerdict::Allow
        }
    }

    struct SeamS7TestSafetyPlane {
        signing_key: ed25519_dalek::SigningKey,
    }

    impl SeamS7TestSafetyPlane {
        fn new() -> Self {
            Self {
                signing_key: ed25519_dalek::SigningKey::from_bytes(&[0x71u8; 32]),
            }
        }

        fn sign_receipt(&self, phase: &str, subject: &str) -> arkhe_kernel::SignedSafetyReceipt {
            arkhe_kernel::SignedSafetyReceipt::seal(
                &self.signing_key,
                1,
                "0000000000000000000000000000000000000000000000000000000000000000",
                phase,
                1_000,
                subject,
                0,
                0.0,
                true,
                true,
                arkhe_kernel::to_protocol_estop_state(
                    arkhe_kernel::kill_switch_model::EStopState::Nominal,
                ),
                "NOMINAL",
                false,
            )
        }
    }

    #[async_trait::async_trait]
    impl arkhe_kernel::CapabilityChecker for SeamS7TestSafetyPlane {
        async fn check_capability(
            &self,
            _principal: &str,
            action: &str,
            _scope: &str,
            _now: u64,
        ) -> arkhe_kernel::GateDecision {
            arkhe_kernel::GateDecision::Allow {
                action: action.to_string(),
            }
        }
    }

    #[async_trait::async_trait]
    impl arkhe_kernel::SafetyPlaneClient for SeamS7TestSafetyPlane {
        async fn fetch_status(
            &self,
        ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
            self.fetch_status_blocking()
        }

        fn fetch_status_blocking(
            &self,
        ) -> Result<arkhe_kernel::SafetyPlaneStatus, arkhe_kernel::SafetyClientError> {
            Ok(arkhe_kernel::SafetyPlaneStatus {
                ok: true,
                code: "OK".into(),
                safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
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
            cmd: &arkhe_kernel::PreDispatchActuatorCommand,
        ) -> Result<arkhe_kernel::PreDispatchClampResult, arkhe_kernel::SafetyClientError> {
            let receipt = self.sign_receipt("pre_dispatch_clamp", &cmd.joint_id);
            Ok(arkhe_kernel::PreDispatchClampResult {
                ok: true,
                allowed: true,
                code: "OK".into(),
                safety_state: arkhe_kernel::kill_switch_model::EStopState::Nominal,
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
            receipt: &arkhe_kernel::SignedSafetyReceipt,
        ) -> Result<(), arkhe_kernel::SafetyClientError> {
            receipt
                .verify(&self.signing_key.verifying_key())
                .map_err(arkhe_kernel::SafetyClientError::from)
        }

        async fn pre_dispatch(
            &self,
            _intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign_receipt("pre_dispatch", action))
        }

        async fn record_post_execution(
            &self,
            _intent_digest: &str,
            _authorization_ref: &str,
            outcome: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign_receipt("post_execution", outcome))
        }

        fn pre_dispatch_blocking(
            &self,
            _intent_digest: &str,
            action: &str,
            _principal: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign_receipt("pre_dispatch", action))
        }

        fn record_post_execution_blocking(
            &self,
            _intent_digest: &str,
            _authorization_ref: &str,
            outcome: &str,
        ) -> Result<arkhe_kernel::SignedSafetyReceipt, arkhe_kernel::SafetyClientError> {
            Ok(self.sign_receipt("post_execution", outcome))
        }
    }

    #[derive(Default)]
    struct SeamS7TestEvidenceStore;

    #[async_trait::async_trait]
    impl EvidenceCommitter for SeamS7TestEvidenceStore {
        async fn append_verified(
            &self,
            envelope: CoreEvidenceEnvelope,
        ) -> Result<Digest32, String> {
            Ok(envelope.record_hash)
        }
    }

    struct SeamS7TestExecutor {
        calls: Arc<std::sync::atomic::AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl AsyncCapabilityExecutor for SeamS7TestExecutor {
        async fn execute(&self, intent: &CoreWorkIntent) -> Result<Vec<u8>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(format!("executed:{}", intent.digest().to_hex()).into_bytes())
        }
    }

    struct SeamS7TestCognition {
        signing_key: ed25519_dalek::SigningKey,
        trusted_gateway: VerifyingKey,
    }

    #[tonic::async_trait]
    impl arkhe_federation_proto::CognitionService for SeamS7TestCognition {
        async fn propose(
            &self,
            request: tonic::Request<ProposeRequest>,
        ) -> Result<tonic::Response<arkhe_federation_proto::ProposeResponse>, tonic::Status>
        {
            let req = request.into_inner();
            let intent = req
                .intent
                .ok_or_else(|| tonic::Status::invalid_argument("missing intent"))?;
            let intent_digest = verify_work_intent(&intent, &self.trusted_gateway)
                .map_err(|e| tonic::Status::permission_denied(e.to_string()))?;
            let proposal_clock =
                advance_logical_clock(None, intent.logical_clock.as_ref(), "cognition");
            let mut proposal = CognitiveProposal {
                protocol_version: PROTOCOL_VERSION.into(),
                proposal_id: "prop-s7-wal-1".into(),
                intent_digest: intent_digest.to_vec(),
                plan_steps: vec!["Analyze intent.".into()],
                proposed_output: "safe plan".into(),
                output_digest: Digest32::blake3(b"TEST:OUT\0", b"safe plan").0.to_vec(),
                safety_e6: 920_000,
                utility_e6: 860_000,
                capability_e6: 920_000,
                confidence_bps: 9100,
                model_id: "arkhe-agi/test".into(),
                created_at_unix: 1_735_000_001,
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
                logical_clock: Some(proposal_clock),
                ..Default::default()
            };
            arkhe_federation_proto::sign_proposal(&mut proposal, &self.signing_key);
            Ok(tonic::Response::new(
                arkhe_federation_proto::ProposeResponse {
                    protocol_version: PROTOCOL_VERSION.into(),
                    proposal: Some(proposal),
                },
            ))
        }
    }

    struct SeamS7TestVerifier {
        signing_key: ed25519_dalek::SigningKey,
        trusted_gateway: VerifyingKey,
        trusted_cognition: VerifyingKey,
        quorum_keys: Vec<VerifyingKey>,
    }

    #[tonic::async_trait]
    impl arkhe_federation_proto::FormalVerificationService for SeamS7TestVerifier {
        async fn verify_proposal(
            &self,
            _request: tonic::Request<arkhe_federation_proto::VerifyProposalRequest>,
        ) -> Result<tonic::Response<arkhe_federation_proto::VerifyProposalResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("unused in L9 quorum flow"))
        }

        async fn propose_verdict(
            &self,
            request: tonic::Request<ProposeVerdictRequest>,
        ) -> Result<tonic::Response<arkhe_federation_proto::ProposeVerdictResponse>, tonic::Status>
        {
            let req = request.into_inner();
            let intent = req
                .intent
                .ok_or_else(|| tonic::Status::invalid_argument("missing intent"))?;
            let proposal = req
                .proposal
                .ok_or_else(|| tonic::Status::invalid_argument("missing proposal"))?;
            let intent_digest = verify_work_intent(&intent, &self.trusted_gateway)
                .map_err(|e| tonic::Status::permission_denied(e.to_string()))?;
            let proposal_digest = verify_proposal(&proposal, &self.trusted_cognition)
                .map_err(|e| tonic::Status::permission_denied(e.to_string()))?;
            let proposal_clock = proposal.logical_clock.as_ref().unwrap();
            let observed = req
                .coordinator_clock
                .as_ref()
                .filter(|c| c.lamport >= proposal_clock.lamport)
                .unwrap_or(proposal_clock);
            let vote_clock = advance_logical_clock(None, Some(observed), "verifier-0");
            let mut vote = PrepareVote {
                protocol_version: PROTOCOL_VERSION.into(),
                round: req.round,
                intent_digest: intent_digest.to_vec(),
                proposal_digest: proposal_digest.to_vec(),
                verdict_code: AgiVerdictCode::Ok as i32,
                approved: true,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: "OK".into(),
                logical_clock: Some(vote_clock),
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
            };
            arkhe_federation_proto::sign_prepare_vote(&mut vote, &self.signing_key);
            Ok(tonic::Response::new(
                arkhe_federation_proto::ProposeVerdictResponse {
                    protocol_version: PROTOCOL_VERSION.into(),
                    vote: Some(vote),
                },
            ))
        }

        async fn commit_verdict(
            &self,
            request: tonic::Request<CommitVerdictRequest>,
        ) -> Result<tonic::Response<arkhe_federation_proto::CommitVerdictResponse>, tonic::Status>
        {
            let req = request.into_inner();
            let cert = req
                .certificate
                .ok_or_else(|| tonic::Status::invalid_argument("missing cert"))?;
            arkhe_federation_proto::verify_commit_certificate(&cert, &self.quorum_keys, 1)
                .map_err(|e| tonic::Status::permission_denied(e.to_string()))?;
            let mut verdict = FormalVerdict {
                protocol_version: PROTOCOL_VERSION.into(),
                verdict_id: format!("verd-s7-r{}", cert.round),
                intent_digest: cert.intent_digest.clone(),
                proposal_digest: cert.proposal_digest.clone(),
                verdict_code: AgiVerdictCode::Ok as i32,
                approved: true,
                kernel_scale: 1_000_000,
                kernel_mode: REQUIRED_LEAN_KERNEL_MODE.into(),
                reason: "OK".into(),
                evaluated_at_unix: 1_735_000_002,
                canonical_digest: vec![],
                signer_public_key: vec![],
                signature: vec![],
                logical_clock: cert.commit_clock.clone(),
                attestations: vec![],
            };
            arkhe_federation_proto::sign_verdict(&mut verdict, &self.signing_key);
            Ok(tonic::Response::new(
                arkhe_federation_proto::CommitVerdictResponse {
                    protocol_version: PROTOCOL_VERSION.into(),
                    verdict: Some(verdict),
                },
            ))
        }
    }

    async fn spawn_seam_s7_test_hub() -> (FederationConfig, ed25519_dalek::SigningKey) {
        use ed25519_dalek::SigningKey;
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair,
            SanType,
        };
        use tokio::net::TcpListener;
        use tokio_stream::wrappers::TcpListenerStream;

        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let mut ca_dn = DistinguishedName::new();
        ca_dn.push(DnType::CommonName, "arkhe-s7-unit-ca");
        ca_params.distinguished_name = ca_dn;
        let ca_key = KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem().into_bytes();
        let issuer = Issuer::new(ca_params, ca_key);

        let issue = |dns: &str| {
            let mut params = CertificateParams::default();
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, dns);
            params.distinguished_name = dn;
            params.subject_alt_names = vec![
                SanType::DnsName(dns.try_into().unwrap()),
                SanType::DnsName("localhost".try_into().unwrap()),
            ];
            let key = KeyPair::generate().unwrap();
            let cert = params.signed_by(&key, &issuer).unwrap();
            MtlsMaterials {
                ca_cert_pem: ca_pem.clone(),
                cert_pem: cert.pem().into_bytes(),
                key_pem: key.serialize_pem().into_bytes(),
            }
        };

        let cog_tls = issue("cognition.arkhe.local");
        let ver_tls = issue("verifier.arkhe.local");
        let rt_tls = issue("runtime.arkhe.local");

        let gateway_key = SigningKey::from_bytes(&[0x11; 32]);
        let cognition_key = SigningKey::from_bytes(&[0x22; 32]);
        let verifier_key = SigningKey::from_bytes(&[0x33; 32]);
        let runtime_key = SigningKey::from_bytes(&[0x44; 32]);

        let cog_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let cog_addr = cog_listener.local_addr().unwrap();
        let cog_srv = SeamS7TestCognition {
            signing_key: cognition_key.clone(),
            trusted_gateway: gateway_key.verifying_key(),
        };
        let cog_tls_cfg = cog_tls.server_tls_config();
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .tls_config(cog_tls_cfg)
                .unwrap()
                .add_service(arkhe_federation_proto::CognitionServiceServer::new(cog_srv))
                .serve_with_incoming(TcpListenerStream::new(cog_listener))
                .await;
        });

        let ver_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ver_addr = ver_listener.local_addr().unwrap();
        let ver_srv = SeamS7TestVerifier {
            signing_key: verifier_key.clone(),
            trusted_gateway: gateway_key.verifying_key(),
            trusted_cognition: cognition_key.verifying_key(),
            quorum_keys: vec![verifier_key.verifying_key()],
        };
        let ver_tls_cfg = ver_tls.server_tls_config();
        tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .tls_config(ver_tls_cfg)
                .unwrap()
                .add_service(arkhe_federation_proto::FormalVerificationServiceServer::new(ver_srv))
                .serve_with_incoming(TcpListenerStream::new(ver_listener))
                .await;
        });

        let cfg = FederationConfig {
            instance_id: "runtime-s7-wal-test".into(),
            region_id: "sa-east-1".into(),
            regional_hubs: vec![RegionalHubEndpoint {
                hub_id: "hub-s7-0".into(),
                region_id: "sa-east-1".into(),
                cognition_url: format!("https://localhost:{}", cog_addr.port()),
                cognition_server_domain: "cognition.arkhe.local".into(),
                cognition_verifying_key: cognition_key.verifying_key(),
                verifier_url: format!("https://localhost:{}", ver_addr.port()),
                verifier_server_domain: "verifier.arkhe.local".into(),
                verifier_verifying_key: verifier_key.verifying_key(),
                evidence_anchor: None,
                quarantine_url: None,
                quarantine_server_domain: None,
                hub_verifying_key: verifier_key.verifying_key(),
            }],
            quorum_k: 1,
            quorum_n: 1,
            trusted_quarantine_signers: vec![verifier_key.verifying_key()],
            gateway_verifying_key: gateway_key.verifying_key(),
            runtime_signing_key: runtime_key,
            mtls: rt_tls,
            tenant_id: "tenant-s7-wal".into(),
            rpc_timeout: Duration::from_secs(5),
            quarantine_listen_addr: None,
            quarantine_allowed_peers: vec![],
            correlated_audit_path: None,
            emergent_policy_budget: EmergentPolicyBudget::default(),
            seam_s7: None,
            fleet_ood_reporter: None,
            cascade_revocation_sla_ms: DEFAULT_CASCADE_REVOCATION_SLA_MS,
            local_workload_identity: None,
            trusted_workloads: Vec::new(),
            durability_profile: Some(DurabilityProfile::SingleNodeDev),
        };
        (cfg, gateway_key)
    }

    fn build_signed_s7_test_intent_and_telemetry(
        gateway_key: &ed25519_dalek::SigningKey,
        telemetry_key: &ed25519_dalek::SigningKey,
        nonce: u8,
    ) -> (ProtoWorkIntent, SignedHostTelemetryBundle) {
        let mut intent = ProtoWorkIntent {
            protocol_version: PROTOCOL_VERSION.into(),
            requested_by: "operator@arkhe".into(),
            intent_type: "Simulate".into(),
            target_digest: vec![nonce; 32],
            parameters_digest: vec![nonce.wrapping_add(1); 32],
            context_refs: vec![],
            request_identity: vec![nonce.wrapping_add(2); 32],
            claimed_created_at: 1_735_000_000,
            prompt: "Simulate Seam S7 WAL Write-Ahead.".into(),
            canonical_digest: vec![],
            signer_public_key: vec![],
            signature: vec![],
            logical_clock: Some(LogicalClock {
                lamport: 1,
                vector: vec![arkhe_federation_proto::VectorClockEntry {
                    node_id: "gateway".into(),
                    counter: 1,
                }],
            }),
            phi_c: Some(0.85),
            declared_effect: Some("prepare_release".into()),
        };
        arkhe_federation_proto::sign_work_intent(&mut intent, gateway_key);
        let core_intent = proto_to_core_intent(&intent).unwrap();
        let telemetry = SignedHostTelemetryBundle::sign(
            arkhe_kernel::host_telemetry::HostTelemetryPayload {
                intent_digest: core_intent.digest(),
                prev_safety_e6: 950_000,
                prev_utility_e6: 900_000,
                prev_capability_e6: 840_000,
                prev_violations: 0,
                next_safety_e6: 950_000,
                next_utility_e6: 900_000,
                next_capability_e6: 920_000,
                next_violations: 0,
                perturbation_radius_e6: Some(25_000),
                rsi_step_delta: Some(arkhe_kernel::host_telemetry::HostRsiStepDeltaPayload {
                    weight_norm_e6: 10_000_000,
                    loss_before_e6: 500_000,
                    loss_after_e6: 480_000,
                    entropy_e6: 1_500_000,
                    min_entropy_e6: 500_000,
                    max_entropy_e6: 3_000_000,
                    max_loss_delta_e6: 50_000,
                }),
                issued_at: 1_735_000_000,
            },
            telemetry_key,
        )
        .unwrap();
        (intent, telemetry)
    }

    fn build_s7_test_gate() -> ContainmentGate<SeamS7TestAllowPolicy> {
        let plane = Arc::new(SeamS7TestSafetyPlane::new());
        let cap_gate = arkhe_kernel::CapabilityGate {
            capabilities: vec![arkhe_kernel::Capability {
                principal: "operator@arkhe".into(),
                action: "Simulate".into(),
                scope: "fed-policy-v1".into(),
                expires_at: u64::MAX,
            }],
        };
        ContainmentGate::with_capability_gate(
            SeamS7TestAllowPolicy,
            cap_gate,
            arkhe_kernel::kill_switch_model::EStopState::Nominal,
        )
        .with_constitutional_enforcer(arkhe_kernel::strict_constitutional_enforcer())
        .with_safety_plane_client(plane.clone())
        .with_capability_checker(plane)
    }

    /// Guardrail #1 (teste consumidor/integração): verifica que falha no WAL durante
    /// `execute_federated_work` nunca deixa autoridade órfã on-chain:
    /// 1. Falha em `record_pending` aborta antes de chamar `register_authority_token_with_envelope`.
    /// 2. Falha em `register_authority_token_with_envelope` executa `abort_pending` no WAL.
    /// 3. Falha em `record_published` mantém o token `Pending` durável no WAL para revogação em cascata.
    #[tokio::test]
    async fn execute_federated_work_seam_s7_wal_failure_does_not_leave_orphan_onchain_authority() {
        let (cfg, gateway_key) = spawn_seam_s7_test_hub().await;
        let telemetry_key = ed25519_dalek::SigningKey::from_bytes(&[0x63u8; 32]);
        let gate = build_s7_test_gate();
        let evidence_store = SeamS7TestEvidenceStore;
        let policy = PolicyBinding {
            policy_id: "fed-policy-v1".into(),
            policy_digest: Digest32::blake3(b"TEST:POL\0", b"fed-policy-v1"),
            version: 1,
        };

        // Caso 1: falha de WAL em record_pending -> nenhuma transação on-chain enviada.
        let wal_path_1 = std::env::temp_dir().join(format!(
            "arkhe-s7-wal-fail-pending-{}-{}.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let inner_wal_1 = Arc::new(WalSeamS7AuthorityStore::open(wal_path_1.clone()).unwrap());
        let failing_pending_store = Arc::new(FaultInjectingSeamS7AuthorityStore {
            inner: inner_wal_1,
            fail_pending: true,
            fail_published: false,
        });
        let publisher_1 = Arc::new(SeamS7MockPublisher::new());
        let executor_1 = SeamS7TestExecutor {
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let coord_1 = FederationCoordinator::try_new(cfg.clone())
            .unwrap()
            .with_seam_s7_prereg_refutation_hash([0x55; 32])
            .with_seam_s7_publisher(publisher_1.clone())
            .with_seam_s7_authority_store(failing_pending_store);
        let (intent_1, telemetry_1) =
            build_signed_s7_test_intent_and_telemetry(&gateway_key, &telemetry_key, 0x10);
        let err_1 = coord_1
            .execute_federated_work(
                &gate,
                &evidence_store,
                &executor_1,
                &policy,
                intent_1,
                &telemetry_1,
                &telemetry_key.verifying_key(),
            )
            .await
            .expect_err("falha em record_pending deve abortar execute_federated_work fail-closed");
        assert!(
            matches!(
                err_1,
                FederationError::SeamS7PublicationFailed { ref reason }
                    if reason.contains("falha simulada de disco em record_pending")
            ),
            "esperado SeamS7PublicationFailed por record_pending, obtido: {err_1:?}"
        );
        assert_eq!(
            publisher_1.active_count(),
            0,
            "nenhum token on-chain pode ser publicado quando record_pending falha"
        );
        assert_eq!(executor_1.calls.load(Ordering::SeqCst), 0);

        // Caso 2: falha na publicação on-chain -> abort_pending remove registro do WAL.
        let wal_path_2 = std::env::temp_dir().join(format!(
            "arkhe-s7-wal-abort-pending-{}-{}.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let wal_2 = Arc::new(WalSeamS7AuthorityStore::open(wal_path_2.clone()).unwrap());
        let publisher_2 = Arc::new(SeamS7MockPublisher::new());
        publisher_2.fail_register.store(true, Ordering::SeqCst);
        let executor_2 = SeamS7TestExecutor {
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let coord_2 = FederationCoordinator::try_new(cfg.clone())
            .unwrap()
            .with_seam_s7_prereg_refutation_hash([0x55; 32])
            .with_seam_s7_publisher(publisher_2.clone())
            .with_seam_s7_authority_store(wal_2.clone());
        let (intent_2, telemetry_2) =
            build_signed_s7_test_intent_and_telemetry(&gateway_key, &telemetry_key, 0x20);
        let err_2 = coord_2
            .execute_federated_work(
                &gate,
                &evidence_store,
                &executor_2,
                &policy,
                intent_2,
                &telemetry_2,
                &telemetry_key.verifying_key(),
            )
            .await
            .expect_err("falha no publisher on-chain deve retornar SeamS7PublicationFailed");
        assert!(
            matches!(
                err_2,
                FederationError::SeamS7PublicationFailed { ref reason }
                    if reason.contains("falha simulada de RPC on-chain")
            ),
            "esperado SeamS7PublicationFailed por RPC on-chain, obtido: {err_2:?}"
        );
        assert!(
            wal_2.list_active().unwrap().is_empty(),
            "abort_pending deve limpar registro Pending quando o publisher falha"
        );
        let reopened_2 = WalSeamS7AuthorityStore::open(wal_path_2.clone()).unwrap();
        assert!(reopened_2.list_active().unwrap().is_empty());

        // Caso 3: falha de WAL em record_published após publicação on-chain (e falha transitória
        // na revogação compensatória) -> token permanece Pending no WAL e é revogado em cascata.
        let wal_path_3 = std::env::temp_dir().join(format!(
            "arkhe-s7-wal-fail-confirm-{}-{}.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let inner_wal_3 = Arc::new(WalSeamS7AuthorityStore::open(wal_path_3.clone()).unwrap());
        let failing_confirm_store = Arc::new(FaultInjectingSeamS7AuthorityStore {
            inner: inner_wal_3,
            fail_pending: false,
            fail_published: true,
        });
        let publisher_3 = Arc::new(SeamS7MockPublisher::new());
        // Simula falha transitória na revogação compensatória imediata para provar que o WAL
        // Pending sobrevive e permite revogação em cascata sem token órfão.
        publisher_3.fail_revoke_remaining.store(1, Ordering::SeqCst);
        let executor_3 = SeamS7TestExecutor {
            calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        };
        let coord_3 = FederationCoordinator::try_new(cfg.clone())
            .unwrap()
            .with_seam_s7_prereg_refutation_hash([0x55; 32])
            .with_seam_s7_publisher(publisher_3.clone())
            .with_seam_s7_authority_store(failing_confirm_store);
        let (intent_3, telemetry_3) =
            build_signed_s7_test_intent_and_telemetry(&gateway_key, &telemetry_key, 0x30);
        let err_3 = coord_3
            .execute_federated_work(
                &gate,
                &evidence_store,
                &executor_3,
                &policy,
                intent_3,
                &telemetry_3,
                &telemetry_key.verifying_key(),
            )
            .await
            .expect_err("falha em record_published deve falhar fechado");
        assert!(
            matches!(
                err_3,
                FederationError::SeamS7PublicationFailed { ref reason }
                    if reason.contains("falha simulada de disco em record_published")
            ),
            "esperado SeamS7PublicationFailed por record_published, obtido: {err_3:?}"
        );
        assert_eq!(
            publisher_3.active_count(),
            1,
            "token publicado on-chain antes da falha em record_published está ativo aguardando cascata"
        );
        // Reidrata o WAL em disco e executa revogação em cascata: zero tokens órfãos remanescentes.
        let reopened_wal_3 = Arc::new(WalSeamS7AuthorityStore::open(wal_path_3.clone()).unwrap());
        assert_eq!(
            reopened_wal_3.list_active().unwrap().len(),
            1,
            "registro Pending deve estar duravelmente presente no WAL após falha em record_published"
        );
        let recovery_coord = FederationCoordinator::try_new(cfg)
            .unwrap()
            .with_seam_s7_publisher(publisher_3.clone())
            .with_seam_s7_authority_store(reopened_wal_3.clone());
        let revoked_txs = recovery_coord
            .cascade_revoke_seam_s7_authorities(
                "corr-s7-wal-recovery",
                [0xAA; 32],
                "l10_cascade_after_confirm_failure",
            )
            .await
            .expect("cascade_revoke_seam_s7_authorities deve revogar o token Pending");
        assert_eq!(revoked_txs.len(), 1);
        assert_eq!(
            publisher_3.active_count(),
            0,
            "nenhum token órfão pode permanecer ativo on-chain após revogação em cascata"
        );
        assert_eq!(publisher_3.revoked_count(), 1);
        assert!(reopened_wal_3.list_active().unwrap().is_empty());

        let _ = std::fs::remove_file(&wal_path_1);
        let _ = std::fs::remove_file(&wal_path_2);
        let _ = std::fs::remove_file(&wal_path_3);
    }

    /// Guardrail #1 (teste consumidor/integração): simula crash exatamente entre a publicação
    /// on-chain (`register_authority_token_with_envelope`) e a confirmação (`record_published`),
    /// garantindo que após reinício/reabertura do `WalSeamS7AuthorityStore` tanto
    /// `cascade_revoke_seam_s7_authorities` (L10) quanto `revoke_l9_authority` (L9) encontrem e
    /// revoguem o token `Pending` sem deixar autoridade órfã.
    #[tokio::test]
    async fn cascade_revoke_revokes_pending_seam_s7_authority_after_crash_between_publish_and_confirm(
    ) {
        let wal_path = std::env::temp_dir().join(format!(
            "arkhe-s7-crash-pending-{}-{}.wal.ndjson",
            std::process::id(),
            Uuid::now_v7()
        ));
        let publisher = Arc::new(SeamS7MockPublisher::new());

        let pending_l10 = PublishedSeamS7Authority {
            token_id: "tok-pending-crash-l10".into(),
            proposal_hash: [0xA1; 32],
            model_id: [0xB1; 32],
            message_hash: [0xC1; 32],
            signer_key: [0xD1; 32],
            commit_certificate_digest: [0xE1; 32],
            expires_at: u64::MAX,
            prereg_refutation_hash: [0xF1; 32],
            envelope: OnChainOperationalEnvelope {
                model_id: [0xB1; 32],
                chain_id: 421_614,
                max_latency_ms: 250,
                hardware_profile_hash: [0x77; 32],
            },
            tx_hash: String::new(),
        };
        let pending_l9 = PublishedSeamS7Authority {
            token_id: "tok-pending-crash-l9".into(),
            proposal_hash: [0xA2; 32],
            model_id: [0xB2; 32],
            message_hash: [0xC2; 32],
            signer_key: [0xD2; 32],
            commit_certificate_digest: [0xE2; 32],
            expires_at: u64::MAX,
            prereg_refutation_hash: [0xF2; 32],
            envelope: OnChainOperationalEnvelope {
                model_id: [0xB2; 32],
                chain_id: 421_614,
                max_latency_ms: 250,
                hardware_profile_hash: [0x78; 32],
            },
            tx_hash: String::new(),
        };

        // 1. Fase pré-crash: Write-Ahead record_pending + publicação on-chain sem record_published.
        {
            let store = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
            store.record_pending(pending_l10.clone()).unwrap();
            store.record_pending(pending_l9.clone()).unwrap();

            for auth in [&pending_l10, &pending_l9] {
                let grant = OnChainAuthorityGrant {
                    proposal_hash: auth.proposal_hash,
                    model_id: auth.model_id,
                    message_hash: auth.message_hash,
                    signer_key: auth.signer_key,
                    token_digest: auth.commit_certificate_digest,
                    expires_at: auth.expires_at,
                    prereg_refutation_hash: auth.prereg_refutation_hash,
                };
                publisher
                    .register_authority_token_with_envelope(&grant, &auth.envelope)
                    .await
                    .unwrap();
            }
            // Processo "cai" aqui antes de chamar record_published().
        }
        assert_eq!(publisher.active_count(), 2);

        // 2. Pós-reinício: reabre WAL em disco e acopla a um novo FederationCoordinator.
        let reopened_store = Arc::new(WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap());
        let cfg = sample_durability_federation_config(None, Some(DurabilityProfile::SingleNodeDev));
        let coordinator = FederationCoordinator::try_new(cfg)
            .unwrap()
            .with_seam_s7_publisher(publisher.clone())
            .with_seam_s7_authority_store(reopened_store.clone());

        let active_after_restart = coordinator.active_seam_s7_authorities().unwrap();
        assert_eq!(
            active_after_restart.len(),
            2,
            "ambos os tokens Pending devem sobreviver ao reinício via WAL"
        );

        // 3. Revogação seletiva L9 revoga apenas o token Pending correspondente à proposta L9.
        let l9_txs = coordinator
            .revoke_l9_authority(pending_l9.proposal_hash, "l9_revoke_pending_after_crash")
            .await
            .expect("revoke_l9_authority deve revogar token Pending");
        assert_eq!(l9_txs.len(), 1);
        assert_eq!(publisher.active_count(), 1);
        assert_eq!(coordinator.active_seam_s7_authorities().unwrap().len(), 1);

        // 4. Revogação em cascata L10 revoga o token Pending restante.
        let l10_txs = coordinator
            .cascade_revoke_seam_s7_authorities(
                "corr-l10-pending-crash",
                [0xBB; 32],
                "l10_quarantine_after_crash",
            )
            .await
            .expect("cascade_revoke_seam_s7_authorities deve revogar token Pending restante");
        assert_eq!(l10_txs.len(), 1);
        assert_eq!(
            publisher.active_count(),
            0,
            "nenhum token órfão deve restar on-chain após revogação L9 + L10"
        );
        assert_eq!(publisher.revoked_count(), 2);
        assert!(coordinator.active_seam_s7_authorities().unwrap().is_empty());

        // 5. Reabertura final confirma WAL limpo.
        let final_store = WalSeamS7AuthorityStore::open(wal_path.clone()).unwrap();
        assert!(final_store.list_active().unwrap().is_empty());

        let _ = std::fs::remove_file(&wal_path);
    }
}
